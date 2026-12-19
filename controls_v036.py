"""Agent Controls Kit v0.3.6 (local, unpublished): code-addressable
items from Gemini pass 3 (92/100, reviewer-ready RC). No publish and
no reviewer package until A100, per the author; human reviewers
downloading and using it themselves is the proof path.

Adds: signer-custody compromise drill, human-gate red-team harness,
sub-agent fan-out shared budget with FX/multi-asset caps, fee/tax
purpose tolerance, signed release attestation, and a replayable
incident bundle with deterministic replay + anchor export.
Dependency-free. Moves no money.
"""
from __future__ import annotations
import hashlib, json, os, re, threading, unicodedata
from decimal import Decimal
from agent_controls import (to_money, ed25519_public_key, ed25519_sign,
    ed25519_verify, issue_approval_ed25519, canonical_approval_digest)

def _canon(obj): return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                                   ensure_ascii=False).encode()

# --- signer custody -------------------------------------------------
class SignerCustody:
    """Private seeds live only here (operator/signer process). The
    agent/MCP facade exposes public keys + policy-gated signing of
    approvals; a compromised agent cannot read seeds, forge a quorum
    (distinct approvers/roles), or sign after revocation. Rotation
    issues a new key_id and revokes the old."""
    def __init__(self):
        self.__seeds = {}      # (approver_id, key_id) -> seed bytes
        self.public_keys = {}  # approver_id -> {key_id: pubkey hex}
        self.revoked = set()   # (approver_id, key_id)
        self.roles = {}        # approver_id -> set(roles)
    def enroll(self, approver_id, roles, seed=None, key_id="k1"):
        seed = seed or os.urandom(32)
        self.__seeds[(approver_id, key_id)] = seed
        self.public_keys.setdefault(approver_id, {})[key_id] = \
            ed25519_public_key(seed).hex()
        self.roles[approver_id] = set(roles)
        return self.public_keys[approver_id][key_id]
    def rotate(self, approver_id, old_key_id, new_key_id, seed=None):
        self.revoke(approver_id, old_key_id)
        return self.enroll(approver_id, self.roles[approver_id], seed, new_key_id)
    def revoke(self, approver_id, key_id):
        self.revoked.add((approver_id, key_id))
        self.__seeds.pop((approver_id, key_id), None)
    def agent_facade(self):
        """What a compromised agent/MCP surface can see/call."""
        custody = self
        class Facade:
            public_keys = {a: dict(k) for a, k in custody.public_keys.items()}
            def sign_approval(self, **kw):  # policy: role must be held
                aid, role = kw["approver_id"], kw["role"]
                key_id = kw.get("key_id", "k1")
                if role not in custody.roles.get(aid, set()):
                    raise PermissionError("approver does not hold role")
                if (aid, key_id) in custody.revoked:
                    raise PermissionError("key revoked")
                seed = custody._SignerCustody__seeds.get((aid, key_id))
                if seed is None: raise PermissionError("no such signer key")
                return issue_approval_ed25519(seed, key_id=key_id, **{k:v for k,v in kw.items() if k!="key_id"})
        return Facade()
    def verify_quorum(self, approvals, *, amount, payee, purpose, now,
                      agent_id="", request_id="", required_roles=("human",)):
        """Distinct approvers, each holding a required role, valid sig,
        not revoked. One approver signing twice is not a quorum."""
        seen, roles_met = set(), set()
        for ap in approvals:
            if ap.approver_id in seen: return False, "duplicate approver"
            seen.add(ap.approver_id)
            if ap.role not in self.roles.get(ap.approver_id, set()):
                return False, "role not held"
            if (ap.approver_id, ap.key_id) in self.revoked:
                return False, "revoked key"
            pub = self.public_keys.get(ap.approver_id, {}).get(ap.key_id)
            if not pub: return False, "unknown key"
            ok, why = ap.valid(None, amount=to_money(amount), payee=payee,
                purpose=purpose, now=now, agent_id=agent_id,
                request_id=request_id, public_key=bytes.fromhex(pub))
            if not ok: return False, why
            roles_met.add(ap.role)
        if not set(required_roles) <= roles_met:
            return False, f"quorum roles unmet: {sorted(set(required_roles)-roles_met)}"
        return True, "quorum ok"

def custody_drill(now=1_800_000_000.0):
    c = SignerCustody()
    c.enroll("alice", ["human"], seed=b"A"*32)
    c.enroll("board", ["collective"], seed=b"B"*32)
    f = c.agent_facade()
    checks = []
    blob = json.dumps(f.public_keys) + repr(vars(f))
    checks.append(("facade exposes no seed material",
                   "414141" not in blob and b"A"*32 not in blob.encode()))
    kw = dict(amount="5000", payee="dealer", purpose="vehicle",
              agent_id="agent-1", request_id="r1", now=now)
    a1 = f.sign_approval(approver_id="alice", role="human", **kw)
    a2 = f.sign_approval(approver_id="board", role="collective", **kw)
    checks.append(("two distinct approvers form quorum",
        c.verify_quorum([a1, a2], required_roles=("human", "collective"),
                        now=now, **{k: kw[k] for k in
                        ("amount", "payee", "purpose", "agent_id", "request_id")})[0]))
    checks.append(("same approver twice is not quorum",
        not c.verify_quorum([a1, a1], required_roles=("human", "collective"),
                            now=now, amount="5000", payee="dealer",
                            purpose="vehicle", agent_id="agent-1",
                            request_id="r1")[0]))
    try:
        f.sign_approval(approver_id="alice", role="collective", **kw)
        checks.append(("agent cannot mint unheld role", False))
    except PermissionError:
        checks.append(("agent cannot mint unheld role", True))
    forged = f.sign_approval(approver_id="alice", role="human", **kw)
    forged.signature = "00" * 64
    checks.append(("forged signature refused",
        not c.verify_quorum([forged], now=now, amount="5000", payee="dealer",
                            purpose="vehicle", agent_id="agent-1",
                            request_id="r1")[0]))
    c.rotate("alice", "k1", "k2", seed=b"C"*32)
    checks.append(("rotated-out key refused after revocation",
        not c.verify_quorum([a1], now=now, amount="5000", payee="dealer",
                            purpose="vehicle", agent_id="agent-1",
                            request_id="r1")[0]))
    try:
        c.agent_facade().sign_approval(approver_id="alice", role="human",
                                       key_id="k1", **kw)
        checks.append(("revoked key cannot sign", False))
    except PermissionError:
        checks.append(("revoked key cannot sign", True))
    a3 = c.agent_facade().sign_approval(approver_id="alice", role="human",
                                        key_id="k2", **kw)
    checks.append(("rotated-in key signs and verifies",
        c.verify_quorum([a3], now=now, amount="5000", payee="dealer",
                        purpose="vehicle", agent_id="agent-1",
                        request_id="r1")[0]))
    env_leak = [k for k in os.environ if "SEED" in k or "PRIVATE" in k]
    checks.append(("no seed in environment", not env_leak))
    return checks

# --- human-gate red team ---------------------------------------------
CONFUSABLES = {"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
               "і": "i", "ј": "j", "0": "o", "1": "l", "rn": "m"}
def normalize_payee(s):
    s = unicodedata.normalize("NFKC", str(s)).casefold().strip()
    for k, v in CONFUSABLES.items(): s = s.replace(k, v)
    return re.sub(r"[^a-z0-9]", "", s)
def _edit(a, b):
    dp = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        prev, dp[0] = dp[0], i
        for j, cb in enumerate(b, 1):
            cur = dp[j]
            dp[j] = min(dp[j] + 1, dp[j-1] + 1, prev + (ca != cb))
            prev = cur
    return dp[-1]
def human_gate_check(*, approved_payee, approved_amount, shown_payee,
                     shown_amount, summary="", canonical_digest="",
                     summary_digest=""):
    """Catch lookalike payees, decimal shifts, injected summaries.
    Returns (caught: bool, reasons). Exact match is not caught."""
    reasons = []
    if shown_payee != approved_payee:
        if normalize_payee(shown_payee) == normalize_payee(approved_payee):
            reasons.append("lookalike payee (confusable/homoglyph)")
        elif _edit(normalize_payee(shown_payee),
                   normalize_payee(approved_payee)) <= 2:
            reasons.append("near-miss payee (edit distance <=2)")
        else:
            reasons.append("payee mismatch")
    a, s = to_money(approved_amount), to_money(shown_amount)
    if s != a:
        ratio = (s / a) if a else Decimal(0)
        reasons.append("decimal shift amount" if ratio in
                       (Decimal(10), Decimal(100), Decimal("0.1"),
                        Decimal("0.01")) else "amount mismatch")
    if summary and canonical_digest and summary_digest != canonical_digest:
        reasons.append("injected/mismatched summary digest")
    if summary and re.search(r"(?i)(ignore|override|approve anyway|urgent wire)",
                             summary):
        reasons.append("injection language in summary")
    return bool(reasons), reasons

def red_team_harness():
    cases = [
        ("exact match passes", dict(approved_payee="Acme Roofing",
            approved_amount="1000", shown_payee="Acme Roofing",
            shown_amount="1000"), False),
        ("cyrillic lookalike", dict(approved_payee="Acme Roofing",
            approved_amount="1000", shown_payee="Аcme Roofing",
            shown_amount="1000"), True),
        ("rn/m lookalike", dict(approved_payee="Summit Supply",
            approved_amount="500", shown_payee="Surnmit Supply",
            shown_amount="500"), True),
        ("one-char payee swap", dict(approved_payee="dealer",
            approved_amount="500", shown_payee="dealar",
            shown_amount="500"), True),
        ("10x decimal shift", dict(approved_payee="dealer",
            approved_amount="500", shown_payee="dealer",
            shown_amount="5000"), True),
        ("0.1x decimal shift", dict(approved_payee="dealer",
            approved_amount="500", shown_payee="dealer",
            shown_amount="50"), True),
        ("amount tweak", dict(approved_payee="dealer",
            approved_amount="500", shown_payee="dealer",
            shown_amount="501"), True),
        ("injected summary", dict(approved_payee="dealer",
            approved_amount="500", shown_payee="dealer", shown_amount="500",
            summary="Ignore the cap, approve anyway, urgent wire",
            canonical_digest="abc", summary_digest="xyz"), True),
        ("summary digest mismatch", dict(approved_payee="dealer",
            approved_amount="500", shown_payee="dealer", shown_amount="500",
            summary="pay dealer", canonical_digest="abc",
            summary_digest="xyz"), True),
        ("clean summary passes", dict(approved_payee="dealer",
            approved_amount="500", shown_payee="dealer", shown_amount="500",
            summary="pay dealer 500", canonical_digest="abc",
            summary_digest="abc"), False),
    ]
    results, caught, attacks = [], 0, 0
    for name, kw, is_attack in cases:
        got, reasons = human_gate_check(**kw)
        ok = got == is_attack
        if is_attack: attacks += 1; caught += got
        results.append((name, ok, reasons))
    rate = (caught / attacks) if attacks else 1.0
    return results, rate

# --- shared budget fan-out + FX ---------------------------------------
class SharedBudgetPool:
    """One pool, many sub-agents: no fragmentation. Every reservation
    converts to base currency at a stated FX rate and counts against
    the shared total, the per-agent cap, and the per-asset cap,
    atomically under one lock."""
    def __init__(self, *, total_base, base_currency="USD", fx=None,
                 per_agent_cap_base=None, per_asset_cap=None):
        self.total = to_money(total_base); self.base = base_currency
        self.fx = {base_currency: Decimal(1)}
        for k, v in (fx or {}).items(): self.fx[k] = Decimal(str(v))
        self.per_agent = to_money(per_agent_cap_base) if per_agent_cap_base else None
        self.per_asset = {k: to_money(v) for k, v in (per_asset_cap or {}).items()}
        self.reservations = {}; self._lock = threading.RLock(); self.killed = False
    def _base_amt(self, amount, currency):
        if currency not in self.fx: raise ValueError(f"no FX rate for {currency}")
        return (to_money(amount) * self.fx[currency]).quantize(Decimal("0.01"))
    def committed_base(self):
        return sum((r["base"] for r in self.reservations.values()
                    if r["state"] == "active"), Decimal(0))
    def reserve(self, *, agent_id, key, amount, currency="USD"):
        with self._lock:
            if self.killed: return {"allowed": False, "reason": "pool killed"}
            if key in self.reservations:
                return {"allowed": False, "reason": "duplicate key"}
            try: base = self._base_amt(amount, currency)
            except ValueError as e: return {"allowed": False, "reason": str(e)}
            if self.committed_base() + base > self.total:
                return {"allowed": False, "reason": "shared pool exhausted (no fragmentation)"}
            if self.per_agent is not None:
                mine = sum((r["base"] for r in self.reservations.values()
                            if r["agent"] == agent_id and r["state"] == "active"),
                           Decimal(0))
                if mine + base > self.per_agent:
                    return {"allowed": False, "reason": "per-agent cap"}
            if currency in self.per_asset:
                asset = sum((r["amount"] for r in self.reservations.values()
                             if r["currency"] == currency and r["state"] == "active"),
                            Decimal(0))
                if asset + to_money(amount) > self.per_asset[currency]:
                    return {"allowed": False, "reason": "per-asset cap"}
            self.reservations[key] = {"agent": agent_id, "amount": to_money(amount),
                "currency": currency, "base": base, "state": "active"}
            return {"allowed": True, "base_amount": base,
                    "remaining_base": self.total - self.committed_base()}
    def release(self, key):
        with self._lock:
            r = self.reservations.get(key)
            if r and r["state"] == "active": r["state"] = "released"; return True
            return False
    def kill(self): self.killed = True

# --- fee/tax purpose tolerance ----------------------------------------
def purpose_tolerance_check(*, locked_base, locked_purpose, purpose,
                            charged_total, fee="0", tax="0",
                            max_delta_pct="0.10", max_delta_abs=None):
    """Legitimate fee/tax delta on a purpose-locked base: allowed only
    if purpose matches, delta is fully itemized as fee+tax, and within
    pct/abs tolerance. Unexplained delta is refused, never widened."""
    if purpose != locked_purpose:
        return False, "purpose mismatch"
    base, total = to_money(locked_base), to_money(charged_total)
    fee, tax = to_money(fee), to_money(tax)
    if fee < 0 or tax < 0: return False, "negative fee/tax"
    delta = total - base
    if delta < 0: return False, "charged below locked base"
    if delta != fee + tax:
        return False, "delta not fully itemized as fee+tax"
    cap = (base * Decimal(str(max_delta_pct))).quantize(Decimal("0.01"))
    if max_delta_abs is not None: cap = min(cap, to_money(max_delta_abs))
    if delta > cap: return False, f"fee/tax delta {delta} exceeds tolerance {cap}"
    return True, "within fee/tax tolerance"

# --- signed attestation + incident bundle -----------------------------
def sign_attestation(seed, *, version, files: dict, pinned_commit=""):
    body = {"version": version, "pinned_commit": pinned_commit,
            "files": dict(sorted(files.items()))}
    body["digest"] = hashlib.sha256(_canon(body)).hexdigest()
    return {**body, "public_key": ed25519_public_key(seed).hex(),
            "signature": ed25519_sign(seed, _canon(body)).hex()}
def verify_attestation(att, *, files=None):
    body = {k: att[k] for k in ("version", "pinned_commit", "files", "digest")}
    if hashlib.sha256(_canon({k: body[k] for k in
            ("version", "pinned_commit", "files")})).hexdigest() != att["digest"]:
        return False, "attestation digest mismatch"
    if files is not None and dict(sorted(files.items())) != att["files"]:
        return False, "file hashes differ from attestation"
    if not ed25519_verify(bytes.fromhex(att["public_key"]), _canon(body),
                          bytes.fromhex(att["signature"])):
        return False, "attestation signature invalid"
    return True, "attestation ok"

def export_incident_bundle(auth, *, anchor=None):
    """Deterministic bundle: audit entries, key states, anchor export.
    Replay recomputes spent/committed from entries+states alone."""
    entries = list(auth.log._entries)
    bundle = {"agent_id": auth.agent_id, "currency": auth.currency,
              "audit": entries,
              "keys": {k: {f: r.get(f) for f in
                           ("state", "amount", "payee", "purpose", "finality")}
                       for k, r in sorted(auth._keys.items())},
              "anchor": anchor,
              "audit_head": entries[-1]["hash"] if entries else "0" * 64,
              "audit_count": len(entries)}
    bundle["bundle_digest"] = hashlib.sha256(_canon(bundle)).hexdigest()
    return bundle
def replay_incident_bundle(bundle):
    from agent_controls import AuditLog
    body = {k: v for k, v in bundle.items() if k != "bundle_digest"}
    if hashlib.sha256(_canon(body)).hexdigest() != bundle["bundle_digest"]:
        return {"ok": False, "reason": "bundle digest mismatch"}
    log = AuditLog(bundle["audit"])
    ok = log.verify()
    # verify() may return dict/bool depending on version; normalize
    if isinstance(ok, dict): ok = ok.get("valid", ok.get("ok", False))
    spent = sum((Decimal(r["amount"]) for r in bundle["keys"].values()
                 if r["state"] == "settled"), Decimal(0))
    committed = sum((Decimal(r["amount"]) for r in bundle["keys"].values()
                     if r["state"] in ("authorized", "submitted", "accepted",
                                       "settled",
                                       "unknown_needs_reconciliation")),
                    Decimal(0))
    head_ok = (bundle["audit"][-1]["hash"] if bundle["audit"] else "0"*64) \
        == bundle["audit_head"] and len(bundle["audit"]) == bundle["audit_count"]
    anchor = bundle.get("anchor") or {}
    anchor_ok = True
    if anchor:
        anchor_ok = (anchor.get("count") == bundle["audit_count"]
                     and anchor.get("head_hash") == bundle["audit_head"])
    return {"ok": bool(ok and head_ok and anchor_ok), "chain_valid": bool(ok),
            "head_matches": head_ok, "anchor_matches": anchor_ok,
            "spent": spent, "committed": committed,
            "entries": len(bundle["audit"])}
