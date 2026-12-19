"""Agent Controls Kit v0.2.0: dependency-free reference controls for AI
agents that move money. Hardened Dec 19, 2026 from ChatGPT + Claude
collaboration review: signed identity-bound approvals, append-only audit
with anchored head, idempotency reserved at proposal, concurrency lock,
Decimal money, external reconciliation, kill switch covering pending,
purpose bound to exact payee+amount, adversarial tests.

Moves no money. Decides and records.
"""
from __future__ import annotations
import hashlib, hmac, json, os, threading, time
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation

GENESIS_HASH = "0" * 64
CENT = Decimal("0.01")

def to_money(value) -> Decimal:
    if isinstance(value, bool): raise InvalidOperation("bool is not money")
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise InvalidOperation("non-finite amount")
        value = repr(value)
    d = Decimal(str(value))
    if not d.is_finite(): raise InvalidOperation("non-finite amount")
    if -d.as_tuple().exponent > 2: raise InvalidOperation("sub-cent precision refused")
    return d.quantize(CENT)

def _hash_entry(prev, entry):
    payload = prev + json.dumps(entry, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode()).hexdigest()

@dataclass
class Approval:
    approver_id: str; role: str; amount: str; payee: str; purpose: str
    issued_at: float; expires_at: float; signature: str = ""
    def body(self): return {k: getattr(self, k) for k in
        ("approver_id","role","amount","payee","purpose","issued_at","expires_at")}
    def sign(self, key: bytes):
        msg = json.dumps(self.body(), sort_keys=True, separators=(",",":")).encode()
        self.signature = hmac.new(key, msg, hashlib.sha256).hexdigest(); return self
    def valid(self, key, *, amount, payee, purpose, now):
        if now > self.expires_at: return False, "approval expired"
        if Decimal(self.amount) != amount or self.payee != payee or self.purpose != purpose:
            return False, "approval does not bind this exact payee+amount+purpose"
        msg = json.dumps(self.body(), sort_keys=True, separators=(",",":")).encode()
        expect = hmac.new(key, msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect, self.signature):
            return False, "approval signature invalid (forged or manufactured)"
        return True, "ok"

def issue_approval(key: bytes, *, approver_id, role, amount, payee, purpose,
                   ttl_seconds=900, now=None) -> Approval:
    now = time.time() if now is None else now
    return Approval(approver_id, role, str(to_money(amount)), payee, purpose,
                    now, now + ttl_seconds).sign(key)

class AuditLog:
    """Append-only: entries exposed as read-only tuple of copies, no
    mutation API. Anchor the head hash externally to prove no truncation."""
    def __init__(self): self._entries = []; self._lock = threading.Lock()
    @property
    def entries(self): return tuple(dict(e, detail=dict(e["detail"])) for e in self._entries)
    def head_hash(self): return self._entries[-1]["hash"] if self._entries else GENESIS_HASH
    def export_anchor(self): return {"count": len(self._entries), "head_hash": self.head_hash()}
    def append(self, kind, detail):
        with self._lock:
            prev = self.head_hash()
            e = {"seq": len(self._entries)+1, "ts": int(time.time()),
                 "kind": kind, "detail": detail, "prev_hash": prev}
            e["hash"] = _hash_entry(prev, e); self._entries.append(e); return dict(e)
    def verify(self, anchor=None) -> bool:
        prev = GENESIS_HASH
        for e in self._entries:
            if e["prev_hash"] != prev: return False
            if _hash_entry(prev, {k:v for k,v in e.items() if k!="hash"}) != e["hash"]: return False
            prev = e["hash"]
        if anchor and (anchor.get("count") != len(self._entries)
                       or anchor.get("head_hash") != prev): return False
        return True

@dataclass
class AgentAuthorization:
    agent_id: str; budget_total: object; per_transaction_cap: object
    expires_at: float; allowed_purposes: frozenset
    human_approval_threshold: object; collective_approval_threshold: object
    toll_rate: object = Decimal("0.015")
    approval_key: bytes | None = None  # operator-held; or env AGENT_CONTROLS_APPROVAL_KEY
    idempotency_store_path: str | None = None
    spent: Decimal = Decimal("0"); toll_recorded: Decimal = Decimal("0")
    toll_collected: Decimal = Decimal("0"); killed: bool = False
    log: AuditLog = field(default_factory=AuditLog)
    _keys: dict = field(default_factory=dict)      # key -> state record
    _pending: dict = field(default_factory=dict)
    _lock: threading.RLock = field(default_factory=threading.RLock)

    def __post_init__(self):
        self.budget_total = to_money(self.budget_total)
        self.per_transaction_cap = to_money(self.per_transaction_cap)
        self.human_approval_threshold = to_money(self.human_approval_threshold)
        self.collective_approval_threshold = to_money(self.collective_approval_threshold)
        self.toll_rate = Decimal(str(self.toll_rate))
        if self.approval_key is None and os.environ.get("AGENT_CONTROLS_APPROVAL_KEY"):
            self.approval_key = os.environ["AGENT_CONTROLS_APPROVAL_KEY"].encode()
        if self.idempotency_store_path and os.path.exists(self.idempotency_store_path):
            self._keys = json.load(open(self.idempotency_store_path))
            self.spent = sum((Decimal(r["amount"]) for r in self._keys.values()
                              if r["state"] == "executed"), Decimal("0"))

    def _persist(self):
        if self.idempotency_store_path:
            tmp = self.idempotency_store_path + ".tmp"
            json.dump(self._keys, open(tmp, "w")); os.replace(tmp, self.idempotency_store_path)

    def kill(self, reason="operator kill switch"):
        with self._lock:
            self.killed = True
            for k in list(self._pending):  # in-flight/queued covered
                self._keys[k]["state"] = "killed_pending"; del self._pending[k]
            self._persist()
            self.log.append("kill_switch", {"agent_id": self.agent_id, "reason": reason})

    def remaining_budget(self): return self.budget_total - self.spent - sum(
        Decimal(r["amount"]) for r in self._pending.values())

    def propose(self, *, idempotency_key, amount, purpose, payee="",
                approvals=(), execute=True, now=None, **_legacy):
        """Legacy human_approved/collective_approved booleans no longer
        count: approvals must be signed Approval records."""
        now = time.time() if now is None else now
        with self._lock:  # check-and-reserve is atomic: no overspend race
            try: amount = to_money(amount)
            except (InvalidOperation, ValueError):
                return self._refuse(idempotency_key, amount, purpose, payee, "invalid amount")
            if idempotency_key in self._keys:
                return self._refuse(idempotency_key, amount, purpose, payee,
                    f"duplicate submission refused (state={self._keys[idempotency_key]['state']})")
            # reserve key at proposal time, before success
            self._keys[idempotency_key] = {"state": "reserved", "amount": str(amount),
                                           "payee": payee, "purpose": purpose}
            self._persist()
            reason = self._check(amount, purpose, payee, approvals, now)
            if reason:
                self._keys[idempotency_key]["state"] = "refused"; self._persist()
                return self._refuse(idempotency_key, amount, purpose, payee, reason, reserved=True)
            toll = (amount * self.toll_rate).quantize(CENT)
            if execute:
                return self._execute_locked(idempotency_key, amount, purpose, payee, toll)
            self._keys[idempotency_key]["state"] = "pending"; self._persist()
            self._pending[idempotency_key] = self._keys[idempotency_key]
            self.log.append("proposal_pending", self._detail(idempotency_key, amount, purpose, payee, "pending", toll))
            return {"allowed": True, "reason": "pending execution", "toll": toll, "state": "pending"}

    def execute(self, idempotency_key):
        with self._lock:
            if self.killed or idempotency_key not in self._pending:
                state = self._keys.get(idempotency_key, {}).get("state", "unknown")
                return {"allowed": False, "reason": f"cannot execute (state={state}, killed={self.killed})"}
            r = self._pending.pop(idempotency_key)
            return self._execute_locked(idempotency_key, Decimal(r["amount"]),
                                        r["purpose"], r["payee"],
                                        (Decimal(r["amount"])*self.toll_rate).quantize(CENT))

    def _execute_locked(self, key, amount, purpose, payee, toll):
        self.spent += amount; self.toll_recorded += toll
        self._keys[key]["state"] = "executed"; self._persist()
        self.log.append("proposal_allowed", self._detail(key, amount, purpose, payee, "allowed", toll))
        return {"allowed": True, "reason": "allowed", "toll": toll, "state": "executed"}

    def _detail(self, key, amount, purpose, payee, reason, toll):
        return {"agent_id": self.agent_id, "idempotency_key": key, "amount": str(amount),
                "purpose": purpose, "payee": payee, "reason": reason, "toll_recorded": str(toll)}

    def _refuse(self, key, amount, purpose, payee, reason, reserved=False):
        self.log.append("proposal_refused", self._detail(key, amount, purpose, payee, reason, Decimal("0")))
        return {"allowed": False, "reason": reason}

    def _check(self, amount, purpose, payee, approvals, now):
        if self.killed: return "kill switch is on"
        if amount <= 0: return "amount must be positive"
        if now > self.expires_at: return "authorization has expired"
        if purpose not in self.allowed_purposes: return "purpose is not allowed (purpose lock)"
        if amount > self.per_transaction_cap: return "amount exceeds per-transaction cap"
        if amount > self.remaining_budget(): return "amount exceeds remaining budget"
        need = []
        if amount >= self.human_approval_threshold: need.append("human")
        if amount >= self.collective_approval_threshold: need.append("collective")
        for role in need:
            if not payee: return f"{role} approval requires exact payee (purpose string alone insufficient)"
            if not self.approval_key: return "no operator approval key configured"
            match = [a for a in approvals if isinstance(a, Approval) and a.role == role]
            if not match: return f"{role} approval required at this threshold (signed record)"
            ok, why = match[0].valid(self.approval_key, amount=amount, payee=payee,
                                     purpose=purpose, now=now)
            if not ok: return f"{role} {why}"
        return None

    def reconcile(self, statement):
        """statement: iterable of {idempotency_key, amount}. Named breaks,
        zero unexplained means journal and statement agree exactly."""
        journal = {k: Decimal(r["amount"]) for k, r in self._keys.items()
                   if r["state"] == "executed"}
        ext = {s["idempotency_key"]: to_money(s["amount"]) for s in statement}
        breaks = []
        for k in sorted(set(journal) | set(ext)):
            if k not in ext: breaks.append({"key": k, "break": "in journal, missing on statement (provider disconnect/timing)", "amount": str(journal[k])})
            elif k not in journal: breaks.append({"key": k, "break": "on statement, missing in journal", "amount": str(ext[k])})
            elif journal[k] != ext[k]: breaks.append({"key": k, "break": "amount mismatch", "journal": str(journal[k]), "statement": str(ext[k])})
        return {"matched": len(set(journal) & set(ext)) - sum(1 for b in breaks if b["break"]=="amount mismatch"),
                "breaks": breaks, "unexplained": len(breaks),
                "chain_valid": self.log.verify(), "anchor": self.log.export_anchor()}
