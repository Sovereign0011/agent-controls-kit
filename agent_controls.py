"""Agent Controls Kit v0.3.5: dependency-free reference controls for AI
agents that move money.

Local unpublished build (Dec 19, 2026): ChatGPT pass 6 rated the
published v0.3.4 commit 5545783c provisional 92/100 (A-, strong
reference); Gemini rated it 82/100 without reading the diff. v0.3.5
closes their code-addressable findings locally: anchor-history
cross-process locking with seq validation and a separately retained
signed latest checkpoint, atomic compare-and-set execution claiming,
reservation TTL/reaper, canonical approval-digest rendering, rail
finality (provisional/final/returned) bound in provider confirmations,
configurable clock-skew tolerance, and SBOM generation. Independent
human review, a real sandbox rail, and a restricted live pilot remain
external gates; no A100/live rating is claimed.

AI collaboration review, Dec 2026 (see REVIEWS.md for exactly what
each reviewer read: ChatGPT read published commits/source; Claude
reviewed authors' descriptions in passes 1-3 after fetch rate-limits,
then the README/file list in its fourth and final pass; the ChatGPT
loop is continuing). AI review, not independent human assurance —
see INDEPENDENT_REVIEW.md. v0.3.1 closes the anchor trust boundary
(ChatGPT pass-4 release blocker): anchors must be signed records from an
operator-registered, separately controlled anchor source; an unsigned or
agent-supplied self-anchor is refused in reconcile. Provider transaction
ids are immutable once set, and provider registry entries bind identity,
permitted states, key ids, and schemes. v0.3.0 separates execution-state authority from
the agent: transitions require a signed provider/execution-service
confirmation, the agent-facing MCP surface can only propose, check,
audit, and reconcile-read, unknown-state re-sends are refused, and
signature canonical encoding is strict. v0.2.1 added: recovery correctness
(pending reservations, kill state, and audit history survive restart),
execution-state separation (authorization is not execution), approval
provenance binding (agent + unique request id + scope + transaction
fingerprint, one-time consumption, approver registry), an asymmetric
Ed25519 approval option beside HMAC with key rotation/revocation,
below-threshold exposure controls (cumulative-per-payee cap, velocity
limit, payee allowlist, first-time-payee escalation), durable integrity
(external anchor enforced in verify/reconcile, log written before state
advances), fuller reconciliation, and cross-process file-locked storage.

Moves no money. Decides and records.
"""
from __future__ import annotations
import fcntl, hashlib, hmac, json, os, threading, time, unicodedata, uuid
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation

GENESIS_HASH = "0" * 64
CENT = Decimal("0.01")
ACTIVE_STATES = ("authorized", "submitted", "accepted", "settled",
                 "unknown_needs_reconciliation")
EXECUTION_STATES = ("authorized", "submitted", "accepted", "settled",
                    "reversed", "failed", "unknown_needs_reconciliation",
                    "expired")
# Rail finality is distinct from execution state: a settled ACH credit
# can still return, a card settlement can charge back, a chain transfer
# can reorg. Confirmations bind finality in their signature.
FINALITY_STATES = ("provisional", "final", "returned")
FINALITY_BY_STATE = {
    "authorized": {"provisional"},
    "submitted": {"provisional"},
    "accepted": {"provisional"},
    "settled": {"provisional", "final"},
    "reversed": {"returned"},
    "failed": {"final"},
    "unknown_needs_reconciliation": {"provisional"},
    "expired": {"final"},
}
def default_finality(new_state):
    return {"settled": "provisional", "reversed": "returned",
            "failed": "final", "expired": "final"}.get(new_state,
                                                       "provisional")
# Legal forward transitions. Terminal: settled (may reverse, or upgrade
# provisional->final finality), reversed, failed, expired (reaper only).
TRANSITIONS = {
    "authorized": {"submitted", "failed", "unknown_needs_reconciliation"},
    "submitted": {"accepted", "failed", "unknown_needs_reconciliation"},
    "accepted": {"settled", "failed", "unknown_needs_reconciliation"},
    "settled": {"settled", "reversed"},
    "unknown_needs_reconciliation": {"submitted", "accepted", "settled",
                                     "reversed", "failed"},
    "reversed": set(), "failed": set(), "expired": set(),
}
DEFAULT_CLOCK_SKEW_SECONDS = 300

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

def transaction_fingerprint(*, agent_id, request_id, amount, payee, purpose,
                            scope="spend", currency="USD", account_id=""):
    body = {"agent_id": agent_id, "request_id": request_id, "amount": str(to_money(amount)),
            "payee": payee, "purpose": purpose, "scope": scope,
            "currency": currency, "account_id": account_id}
    return hashlib.sha256(json.dumps(body, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()

def _canonical_text(value):
    """NFC-normalize display text so visually identical payloads digest
    identically, while control characters stay escaped in rendering."""
    return unicodedata.normalize("NFC", str(value))

def canonical_approval_payload(*, agent_id, request_id, amount, payee,
                               purpose, scope="spend", currency="USD",
                               account_id="", approver_id="", role="",
                               issued_at=None, expires_at=None):
    """The exact payload an approver UI must render. One canonical form:
    NFC text, canonical Decimal amount, sorted keys. Any payload drift
    (payee, amount, purpose, account, expiry) changes the digest."""
    return {
        "account_id": _canonical_text(account_id),
        "agent_id": _canonical_text(agent_id),
        "amount": str(to_money(amount)),
        "approver_id": _canonical_text(approver_id),
        "currency": _canonical_text(currency),
        "expires_at": expires_at,
        "issued_at": issued_at,
        "payee": _canonical_text(payee),
        "purpose": _canonical_text(purpose),
        "request_id": _canonical_text(request_id),
        "role": _canonical_text(role),
        "scope": _canonical_text(scope),
        "transaction_fingerprint": transaction_fingerprint(
            agent_id=agent_id, request_id=request_id, amount=amount,
            payee=payee, purpose=purpose, scope=scope, currency=currency,
            account_id=account_id),
    }

def canonical_approval_digest(**kw):
    payload = canonical_approval_payload(**kw)
    return hashlib.sha256(json.dumps(
        payload, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()

def render_approval_digest(approval=None, **kw):
    """Deterministic approver-UI rendering bound to the signed payload.

    Accepts an Approval or the same fields as canonical_approval_payload.
    Strings are JSON-escaped in the rendering, so a payee containing a
    newline or terminal escape cannot spoof an extra UI line. The digest
    line is grouped for human comparison; approving anything whose
    rendered digest differs from the signed approval is payload drift.
    """
    if approval is not None:
        kw = dict(agent_id=approval.agent_id, request_id=approval.request_id,
                  amount=approval.amount, payee=approval.payee,
                  purpose=approval.purpose, scope=approval.scope,
                  currency=approval.currency, account_id=approval.account_id,
                  approver_id=approval.approver_id, role=approval.role,
                  issued_at=approval.issued_at,
                  expires_at=approval.expires_at)
    payload = canonical_approval_payload(**kw)
    digest = canonical_approval_digest(**kw)
    grouped = "-".join(digest[i:i + 8] for i in range(0, 64, 8))
    lines = ["APPROVAL PAYLOAD (canonical, digest-bound)"]
    for key in sorted(payload):
        lines.append(f"{key}: {json.dumps(payload[key], ensure_ascii=False)}")
    lines.append(f"approval_digest: {grouped}")
    return "\n".join(lines)

# --- Ed25519 (RFC 8032) ------------------------------------------------------
# Approver holds the private seed; the wrapper holds only the public key,
# so the verifier cannot forge. Backend selection, in order:
#   AGENT_CONTROLS_ED25519_BACKEND=vetted  -> require PyNaCl or
#       cryptography; refuse to sign/verify if neither is installed.
#   AGENT_CONTROLS_ED25519_BACKEND=pure    -> always the built-in
#       pure-Python implementation below (dependency-free fallback).
#   unset / auto (default)                 -> vetted library when one is
#       installed, otherwise the pure-Python fallback.
# The pure-Python path is correct against RFC 8032 vectors but slow and
# unaudited; it is a fallback, not the production recommendation.
# Production deployments should install a vetted library (pip extra:
# agent-controls-kit[crypto]) or use HSM/KMS custody. Strict canonical
# checks (signature length, S < L, canonical subgroup points) run before
# either backend verifies, so the vetted path never weakens them.
# ed25519_backend_name() reports which backend is actually in use.
_ED_Q = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)
def _ed_xrecover(y):
    xx = (y*y - 1) * pow(_ED_D*y*y + 1, _ED_Q - 2, _ED_Q)
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x*x - xx) % _ED_Q != 0: x = (x * _ED_I) % _ED_Q
    if x % 2 != 0: x = _ED_Q - x
    return x
_ED_BY = (4 * pow(5, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_B = (_ed_xrecover(_ED_BY), _ED_BY)
def _ed_add(P, Q):
    x1, y1 = P; x2, y2 = Q
    t = _ED_D * x1 * x2 * y1 * y2 % _ED_Q
    return ((x1*y2 + x2*y1) * pow(1 + t, _ED_Q - 2, _ED_Q) % _ED_Q,
            (y1*y2 + x1*x2) * pow(1 - t, _ED_Q - 2, _ED_Q) % _ED_Q)
def _ed_mul(P, e):
    Q = (0, 1)
    while e > 0:
        if e & 1: Q = _ed_add(Q, P)
        P = _ed_add(P, P); e >>= 1
    return Q
def _ed_encode_point(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i*8+j] << j for j in range(8)) for i in range(32))
def _ed_decode_point(s):
    if len(s) != 32: raise ValueError("bad point length")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    sign = (s[31] >> 7) & 1
    if y >= _ED_Q: raise ValueError("point out of range")
    x = _ed_xrecover(y)
    if x & 1 != sign: x = _ED_Q - x
    if _ed_encode_point((x, y)) != s: raise ValueError("non-canonical point encoding")
    return (x, y)
def _ed_hint(m): return int.from_bytes(hashlib.sha512(m).digest(), "little")
def _ed25519_public_key_pure(seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little"); a &= (1 << 254) - 8; a |= (1 << 254)
    return _ed_encode_point(_ed_mul(_ED_B, a))
def _ed25519_sign_pure(seed: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little"); a &= (1 << 254) - 8; a |= (1 << 254)
    pk = _ed_encode_point(_ed_mul(_ED_B, a))
    r = _ed_hint(h[32:] + msg) % _ED_L
    R = _ed_encode_point(_ed_mul(_ED_B, r))
    S = (r + _ed_hint(R + pk + msg) * a) % _ED_L
    return R + S.to_bytes(32, "little")
def _ed25519_verify_pure(public_key: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        if len(sig) != 64 or len(public_key) != 32: return False
        R = _ed_decode_point(sig[:32]); A = _ed_decode_point(public_key)
        S = int.from_bytes(sig[32:], "little")
        if S >= _ED_L: return False  # malleable S+L refused
        if _ed_mul(A, _ED_L) != (0, 1) or _ed_mul(R, _ED_L) != (0, 1):
            return False  # small-order / non-subgroup point refused
        h = _ed_hint(sig[:32] + public_key + msg) % _ED_L
        return _ed_mul(_ED_B, S) == _ed_add(R, _ed_mul(A, h))
    except Exception:
        return False

_ED_BACKEND_CACHE = "unset"
def _vetted_ed25519():
    """Return (name, public_key_fn, sign_fn, verify_fn) for an installed
    vetted Ed25519 library, or None. PyNaCl first, then cryptography."""
    global _ED_BACKEND_CACHE
    if _ED_BACKEND_CACHE != "unset":
        return _ED_BACKEND_CACHE
    found = None
    try:
        from nacl.signing import SigningKey, VerifyKey
        from nacl.exceptions import BadSignatureError
        def _pk(seed): return bytes(SigningKey(seed).verify_key)
        def _sign(seed, msg): return SigningKey(seed).sign(msg).signature
        def _verify(pk, msg, sig):
            try:
                VerifyKey(pk).verify(msg, sig); return True
            except (BadSignatureError, ValueError):
                return False
        found = ("pynacl", _pk, _sign, _verify)
    except ImportError:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey, Ed25519PublicKey)
            from cryptography.hazmat.primitives import serialization
            from cryptography.exceptions import InvalidSignature
            def _pk(seed):
                return Ed25519PrivateKey.from_private_bytes(seed).public_key(
                    ).public_bytes(serialization.Encoding.Raw,
                                   serialization.PublicFormat.Raw)
            def _sign(seed, msg):
                return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
            def _verify(pk, msg, sig):
                try:
                    Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
                    return True
                except (InvalidSignature, ValueError):
                    return False
            found = ("cryptography", _pk, _sign, _verify)
        except ImportError:
            found = None
    _ED_BACKEND_CACHE = found
    return found

def _ed_backend_pref():
    return os.environ.get("AGENT_CONTROLS_ED25519_BACKEND", "auto").lower()

def ed25519_backend_name() -> str:
    """Which Ed25519 backend will actually run: 'pynacl', 'cryptography',
    'pure-python-fallback', or 'vetted-required-but-unavailable'."""
    pref = _ed_backend_pref()
    if pref == "pure":
        return "pure-python-fallback"
    vetted = _vetted_ed25519()
    if vetted:
        return vetted[0]
    return ("vetted-required-but-unavailable" if pref == "vetted"
            else "pure-python-fallback")

def ed25519_public_key(seed: bytes) -> bytes:
    pref = _ed_backend_pref()
    vetted = None if pref == "pure" else _vetted_ed25519()
    if vetted:
        return vetted[1](seed)
    if pref == "vetted":
        raise RuntimeError("AGENT_CONTROLS_ED25519_BACKEND=vetted but "
                           "neither PyNaCl nor cryptography is installed")
    return _ed25519_public_key_pure(seed)

def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    pref = _ed_backend_pref()
    vetted = None if pref == "pure" else _vetted_ed25519()
    if vetted:
        return vetted[2](seed, msg)
    if pref == "vetted":
        raise RuntimeError("AGENT_CONTROLS_ED25519_BACKEND=vetted but "
                           "neither PyNaCl nor cryptography is installed")
    return _ed25519_sign_pure(seed, msg)

def ed25519_verify(public_key: bytes, msg: bytes, sig: bytes) -> bool:
    # Strict canonical checks first, whichever backend verifies.
    try:
        if len(sig) != 64 or len(public_key) != 32: return False
        R = _ed_decode_point(sig[:32]); A = _ed_decode_point(public_key)
        if int.from_bytes(sig[32:], "little") >= _ED_L: return False
        if _ed_mul(A, _ED_L) != (0, 1) or _ed_mul(R, _ED_L) != (0, 1):
            return False
    except Exception:
        return False
    pref = _ed_backend_pref()
    vetted = None if pref == "pure" else _vetted_ed25519()
    if vetted:
        return vetted[3](public_key, msg, sig)
    if pref == "vetted":
        return False  # fail closed: vetted required, none installed
    return _ed25519_verify_pure(public_key, msg, sig)

def _canonical_hex(value, length):
    return (isinstance(value, str) and len(value) == length
            and all(c in "0123456789abcdef" for c in value))

@dataclass
class Approval:
    approver_id: str; role: str; amount: str; payee: str; purpose: str
    issued_at: float; expires_at: float; signature: str = ""
    agent_id: str = ""; request_id: str = ""; scope: str = "spend"
    key_id: str = "default"; scheme: str = "hmac-sha256"; fingerprint: str = ""
    currency: str = "USD"; account_id: str = ""
    def body(self): return {k: getattr(self, k) for k in
        ("approver_id","role","amount","payee","purpose","issued_at","expires_at",
         "agent_id","request_id","scope","key_id","scheme","fingerprint",
         "currency","account_id")}
    def _msg(self): return json.dumps(self.body(), sort_keys=True,
                                      separators=(",", ":")).encode()
    def sign(self, key: bytes):
        self.signature = hmac.new(key, self._msg(), hashlib.sha256).hexdigest(); return self
    def sign_ed25519(self, seed: bytes):
        self.scheme = "ed25519"
        self.signature = ed25519_sign(seed, self._msg()).hex(); return self
    def valid(self, key, *, amount, payee, purpose, now, agent_id="",
              request_id="", public_key=None, currency="USD", account_id="",
              clock_skew_seconds=DEFAULT_CLOCK_SKEW_SECONDS):
        # Strict canonical encoding: no uppercase/padded hex, canonical
        # decimal amount, exact signature length for the scheme.
        if self.scheme not in ("hmac-sha256", "ed25519"):
            return False, "approval scheme not allowed"
        if not _canonical_hex(self.signature, 128 if self.scheme == "ed25519" else 64):
            return False, "approval signature non-canonical encoding"
        if not _canonical_hex(self.fingerprint, 64):
            return False, "approval fingerprint non-canonical encoding"
        try:
            if str(to_money(self.amount)) != self.amount:
                return False, "approval amount non-canonical encoding"
        except Exception:
            return False, "approval amount non-canonical encoding"
        if self.currency != currency or self.account_id != account_id:
            return False, "approval does not bind this currency+account"
        if self.issued_at > now + max(0, clock_skew_seconds): return False, "approval issued in the future"
        if self.expires_at <= self.issued_at: return False, "approval expiry not after issue"
        if now > self.expires_at + max(0, clock_skew_seconds): return False, "approval expired"
        if Decimal(self.amount) != amount or self.payee != payee or self.purpose != purpose:
            return False, "approval does not bind this exact payee+amount+purpose"
        if agent_id and self.agent_id != agent_id:
            return False, "approval does not bind this agent"
        if request_id and self.request_id != request_id:
            return False, "approval does not bind this unique request id"
        expect_fp = transaction_fingerprint(agent_id=self.agent_id,
            request_id=self.request_id, amount=amount, payee=payee,
            purpose=purpose, scope=self.scope, currency=currency,
            account_id=account_id)
        if self.fingerprint != expect_fp:
            return False, "approval transaction fingerprint mismatch"
        if self.scheme == "ed25519":
            if not public_key: return False, "no approver public key registered"
            try: sig = bytes.fromhex(self.signature)
            except ValueError: return False, "approval signature invalid (forged or manufactured)"
            if not ed25519_verify(public_key, self._msg(), sig):
                return False, "approval signature invalid (forged or manufactured)"
            return True, "ok"
        if not key: return False, "no operator approval key configured"
        expect = hmac.new(key, self._msg(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect, self.signature):
            return False, "approval signature invalid (forged or manufactured)"
        return True, "ok"

def _new_approval(*, approver_id, role, amount, payee, purpose, agent_id,
                  request_id, scope, key_id, ttl_seconds, now,
                  currency="USD", account_id=""):
    now = time.time() if now is None else now
    amount = str(to_money(amount))
    return Approval(approver_id, role, amount, payee, purpose, now,
                    now + ttl_seconds, agent_id=agent_id,
                    request_id=request_id or uuid.uuid4().hex, scope=scope,
                    key_id=key_id, currency=currency, account_id=account_id,
                    fingerprint=transaction_fingerprint(
                        agent_id=agent_id, request_id=request_id or "",
                        amount=amount, payee=payee, purpose=purpose, scope=scope,
                        currency=currency, account_id=account_id))

def issue_approval(key: bytes, *, approver_id, role, amount, payee, purpose,
                   agent_id="", request_id=None, scope="spend", key_id="default",
                   ttl_seconds=900, now=None,
                   currency="USD", account_id="") -> Approval:
    a = _new_approval(approver_id=approver_id, role=role, amount=amount,
        payee=payee, purpose=purpose, agent_id=agent_id,
        request_id=request_id, scope=scope, key_id=key_id,
        ttl_seconds=ttl_seconds, now=now, currency=currency,
        account_id=account_id)
    if not request_id:  # fingerprint must cover the generated nonce
        a.fingerprint = transaction_fingerprint(agent_id=agent_id,
            request_id=a.request_id, amount=a.amount, payee=payee,
            purpose=purpose, scope=scope, currency=currency,
            account_id=account_id)
    return a.sign(key)

def issue_approval_ed25519(seed: bytes, *, approver_id, role, amount, payee,
                           purpose, agent_id="", request_id=None, scope="spend",
                           key_id="default", ttl_seconds=900, now=None,
                           currency="USD", account_id="") -> Approval:
    a = _new_approval(approver_id=approver_id, role=role, amount=amount,
        payee=payee, purpose=purpose, agent_id=agent_id,
        request_id=request_id, scope=scope, key_id=key_id,
        ttl_seconds=ttl_seconds, now=now, currency=currency,
        account_id=account_id)
    if not request_id:
        a.fingerprint = transaction_fingerprint(agent_id=agent_id,
            request_id=a.request_id, amount=a.amount, payee=payee,
            purpose=purpose, scope=scope, currency=currency,
            account_id=account_id)
    return a.sign_ed25519(seed)

@dataclass
class ProviderConfirmation:
    """Signed execution-state confirmation from a provider / execution
    service. This is the ONLY way execution state advances: the agent
    cannot certify its own outcome. Bound to request, amount, currency,
    account, provider transaction id, new state, and rail finality
    (provisional/final/returned); nonce one-time. Confirmation is not
    finality: settled+provisional can still return or charge back."""
    provider_id: str; request_id: str; amount: str; currency: str
    account_id: str; provider_transaction_id: str; new_state: str
    nonce: str; issued_at: float; expires_at: float; signature: str = ""
    key_id: str = "default"; scheme: str = "hmac-sha256"; fee: str = ""
    finality: str = "provisional"
    def body(self): return {k: getattr(self, k) for k in
        ("provider_id","request_id","amount","currency","account_id",
         "provider_transaction_id","new_state","nonce","issued_at",
         "expires_at","key_id","scheme","fee","finality")}
    def _msg(self): return json.dumps(self.body(), sort_keys=True,
                                      separators=(",", ":")).encode()
    def sign(self, key: bytes):
        self.signature = hmac.new(key, self._msg(), hashlib.sha256).hexdigest(); return self
    def sign_ed25519(self, seed: bytes):
        self.scheme = "ed25519"
        self.signature = ed25519_sign(seed, self._msg()).hex(); return self
    def valid(self, key, *, record, new_state, now, public_key=None,
              clock_skew_seconds=DEFAULT_CLOCK_SKEW_SECONDS):
        if self.scheme not in ("hmac-sha256", "ed25519"):
            return False, "confirmation scheme not allowed"
        if not _canonical_hex(self.signature, 128 if self.scheme == "ed25519" else 64):
            return False, "confirmation signature non-canonical encoding"
        try:
            if str(to_money(self.amount)) != self.amount:
                return False, "confirmation amount non-canonical encoding"
            if self.fee and str(to_money(self.fee)) != self.fee:
                return False, "confirmation fee non-canonical encoding"
        except Exception:
            return False, "confirmation amount non-canonical encoding"
        if self.issued_at > now + max(0, clock_skew_seconds): return False, "confirmation issued in the future"
        if self.expires_at <= self.issued_at: return False, "confirmation expiry not after issue"
        if now > self.expires_at + max(0, clock_skew_seconds): return False, "confirmation expired"
        if self.new_state != new_state:
            return False, "confirmation does not bind this state"
        if self.finality not in FINALITY_BY_STATE.get(new_state, set()):
            return False, (f"confirmation finality {self.finality!r} not "
                           f"allowed for state {new_state}")
        if (self.amount != record["amount"] or self.currency != record.get("currency")
                or self.account_id != record.get("account_id", "")):
            return False, "confirmation does not bind amount+currency+account"
        if not self.provider_transaction_id:
            return False, "confirmation missing provider transaction id"
        if self.scheme == "ed25519":
            if not public_key: return False, "no provider public key registered"
            if not ed25519_verify(public_key, self._msg(), bytes.fromhex(self.signature)):
                return False, "confirmation signature invalid (forged)"
            return True, "ok"
        if not key: return False, "no provider confirmation key configured"
        expect = hmac.new(key, self._msg(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect, self.signature):
            return False, "confirmation signature invalid (forged)"
        return True, "ok"

def _new_confirmation(*, provider_id, request_id, amount, currency, account_id,
                      provider_transaction_id, new_state, nonce, key_id,
                      ttl_seconds, now, fee, finality=None):
    now = time.time() if now is None else now
    return ProviderConfirmation(provider_id, request_id, str(to_money(amount)),
        currency, account_id, provider_transaction_id, new_state,
        nonce or uuid.uuid4().hex, now, now + ttl_seconds, key_id=key_id,
        fee=str(to_money(fee)) if fee != "" else "",
        finality=finality or default_finality(new_state))

def issue_provider_confirmation(key: bytes, **kw) -> ProviderConfirmation:
    kw.setdefault("nonce", None); kw.setdefault("key_id", "default")
    kw.setdefault("ttl_seconds", 900); kw.setdefault("now", None); kw.setdefault("fee", "")
    kw.setdefault("finality", None)
    return _new_confirmation(**kw).sign(key)

def issue_provider_confirmation_ed25519(seed: bytes, **kw) -> ProviderConfirmation:
    kw.setdefault("nonce", None); kw.setdefault("key_id", "default")
    kw.setdefault("ttl_seconds", 900); kw.setdefault("now", None); kw.setdefault("fee", "")
    kw.setdefault("finality", None)
    return _new_confirmation(**kw).sign_ed25519(seed)

@dataclass
class SignedAnchor:
    """Anchor record signed by a separately controlled anchor source.

    Trust boundary (v0.3.1): an anchor the agent can read from its own
    audit_log and hand back proves nothing -- the same journal would
    validate itself. Reconciliation therefore accepts only an anchor
    signed by an operator-registered anchor identity (see
    anchor_service.py, which runs outside the agent surface with its own
    credentials), verified against the registry before count/head are
    compared. Unsigned, self-supplied, unregistered-source, revoked-key,
    or expired anchors are refused."""
    source_id: str; count: int; head_hash: str; issued_at: float
    expires_at: float; signature: str = ""; key_id: str = "default"
    scheme: str = "hmac-sha256"; deployment_id: str = ""
    def body(self): return {k: getattr(self, k) for k in
        ("source_id","count","head_hash","issued_at","expires_at",
         "key_id","scheme","deployment_id")}
    def _msg(self): return json.dumps(self.body(), sort_keys=True,
                                      separators=(",", ":")).encode()
    def sign(self, key: bytes):
        self.signature = hmac.new(key, self._msg(), hashlib.sha256).hexdigest(); return self
    def sign_ed25519(self, seed: bytes):
        self.scheme = "ed25519"
        self.signature = ed25519_sign(seed, self._msg()).hex(); return self
    def valid(self, key, *, now, public_key=None,
              clock_skew_seconds=DEFAULT_CLOCK_SKEW_SECONDS):
        if self.scheme not in ("hmac-sha256", "ed25519"):
            return False, "anchor scheme not allowed"
        if not _canonical_hex(self.signature, 128 if self.scheme == "ed25519" else 64):
            return False, "anchor signature non-canonical encoding"
        if not _canonical_hex(self.head_hash, 64):
            return False, "anchor head hash non-canonical encoding"
        if not isinstance(self.count, int) or self.count < 0:
            return False, "anchor count invalid"
        if self.issued_at > now + max(0, clock_skew_seconds): return False, "anchor issued in the future"
        if self.expires_at <= self.issued_at: return False, "anchor expiry not after issue"
        if now > self.expires_at + max(0, clock_skew_seconds): return False, "anchor expired"
        if self.scheme == "ed25519":
            if not public_key: return False, "no anchor public key registered"
            if not ed25519_verify(public_key, self._msg(), bytes.fromhex(self.signature)):
                return False, "anchor signature invalid (forged or self-supplied)"
            return True, "ok"
        if not key: return False, "no anchor verification key configured"
        expect = hmac.new(key, self._msg(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect, self.signature):
            return False, "anchor signature invalid (forged or self-supplied)"
        return True, "ok"

def _new_anchor(*, source_id, count, head_hash, key_id, ttl_seconds, now,
                deployment_id):
    now = time.time() if now is None else now
    return SignedAnchor(source_id, int(count), head_hash, now,
                        now + ttl_seconds, key_id=key_id,
                        deployment_id=deployment_id)

def issue_signed_anchor(key: bytes, *, source_id, count, head_hash,
                        key_id="default", ttl_seconds=3600, now=None,
                        deployment_id="") -> SignedAnchor:
    return _new_anchor(source_id=source_id, count=count, head_hash=head_hash,
        key_id=key_id, ttl_seconds=ttl_seconds, now=now,
        deployment_id=deployment_id).sign(key)

def issue_signed_anchor_ed25519(seed: bytes, *, source_id, count, head_hash,
                                key_id="default", ttl_seconds=3600, now=None,
                                deployment_id="") -> SignedAnchor:
    return _new_anchor(source_id=source_id, count=count, head_hash=head_hash,
        key_id=key_id, ttl_seconds=ttl_seconds, now=now,
        deployment_id=deployment_id).sign_ed25519(seed)

def signed_anchor_from_dict(data):
    """Parse an anchor record; anything without a signature is not one."""
    if isinstance(data, SignedAnchor): return data
    if not isinstance(data, dict) or not data.get("signature") \
            or not data.get("source_id"):
        return None
    try:
        return SignedAnchor(
            source_id=str(data["source_id"]), count=int(data["count"]),
            head_hash=str(data["head_hash"]),
            issued_at=float(data["issued_at"]),
            expires_at=float(data["expires_at"]),
            signature=str(data["signature"]),
            key_id=str(data.get("key_id", "default")),
            scheme=str(data.get("scheme", "hmac-sha256")),
            deployment_id=str(data.get("deployment_id", "")))
    except (KeyError, TypeError, ValueError):
        return None


class AuditLog:
    """Append-only: entries exposed as read-only tuple of copies, no
    mutation API. export_anchor() is an UNSIGNED local snapshot for the
    anchor service to sign; it is never trusted by reconcile on its own
    (v0.3.1 anchor trust boundary)."""
    def __init__(self, entries=None):
        self._entries = list(entries or []); self._lock = threading.Lock()
        self._last_anchor_at = 0.0
    @property
    def entries(self): return tuple(dict(e, detail=dict(e["detail"])) for e in self._entries)
    def head_hash(self): return self._entries[-1]["hash"] if self._entries else GENESIS_HASH
    def export_anchor(self): return {"count": len(self._entries), "head_hash": self.head_hash()}
    def write_anchor(self, path):
        """Scheduled-helper: persist the anchor outside the log store."""
        anchor = {**self.export_anchor(), "anchored_at": int(time.time())}
        tmp = str(path) + ".tmp"
        with open(tmp, "w") as f: json.dump(anchor, f)
        os.replace(tmp, path); self._last_anchor_at = time.time(); return anchor
    def anchor_due(self, interval_seconds=3600, now=None):
        now = time.time() if now is None else now
        return now - self._last_anchor_at >= interval_seconds
    def append(self, kind, detail):
        with self._lock:
            prev = self.head_hash()
            e = {"seq": len(self._entries)+1, "ts": int(time.time()),
                 "kind": kind, "detail": detail, "prev_hash": prev}
            e["hash"] = _hash_entry(prev, e); self._entries.append(e); return dict(e)
    def verify(self, anchor=None) -> bool:
        """Chain check. `anchor` here is a local count/head comparison
        for the operator's own diagnostics only; trust decisions go
        through AgentAuthorization.verify_signed_anchor / reconcile,
        which require a registered signed anchor."""
        prev = GENESIS_HASH
        for e in self._entries:
            if e["prev_hash"] != prev: return False
            if _hash_entry(prev, {k:v for k,v in e.items() if k!="hash"}) != e["hash"]: return False
            prev = e["hash"]
        if anchor is not None:
            count = getattr(anchor, "count", None)
            head = getattr(anchor, "head_hash", None)
            if isinstance(anchor, dict):
                count, head = anchor.get("count"), anchor.get("head_hash")
            if count != len(self._entries) or head != prev: return False
        return True

@dataclass
class AgentAuthorization:
    agent_id: str; budget_total: object; per_transaction_cap: object
    expires_at: float; allowed_purposes: frozenset
    human_approval_threshold: object; collective_approval_threshold: object
    toll_rate: object = Decimal("0.015")
    approval_key: bytes | None = None   # operator-held; or env AGENT_CONTROLS_APPROVAL_KEY
    approval_keys: dict | None = None   # key_id -> bytes, for rotation
    revoked_key_ids: frozenset = frozenset()
    approver_public_keys: dict | None = None  # approver_id -> Ed25519 public key bytes/hex
    approver_registry: dict | None = None     # approver_id -> iterable of roles
    idempotency_store_path: str | None = None  # durable store (file-locked)
    store_path: str | None = None              # alias
    currency: str = "USD"; account_id: str = ""
    payee_cumulative_cap: object = None        # below-threshold splitting guard
    velocity_limit_count: int | None = None    # max authorized in window
    velocity_window_seconds: float = 3600
    payee_allowlist: frozenset | None = None
    first_time_payee_escalation: bool = False   # first payee needs human approval
    provider_registry: dict | None = None      # provider_id -> iterable of states it may confirm
    provider_keys: dict | None = None          # key_id -> HMAC bytes (execution service)
    provider_public_keys: dict | None = None   # provider_id -> Ed25519 public key bytes/hex
    revoked_provider_key_ids: frozenset = frozenset()
    # Anchor trust boundary: source_id -> {"key_ids": [...], "schemes": [...],
    # "deployment_id": "..."} (legacy: iterable of key ids). Verification
    # keys are operator-held; the anchor service holds the signing key.
    anchor_registry: dict | None = None
    anchor_keys: dict | None = None          # key_id -> HMAC bytes
    anchor_public_keys: dict | None = None   # source_id -> Ed25519 public key
    revoked_anchor_key_ids: frozenset = frozenset()
    unknown_resolution_timeout_seconds: float = 86400  # operator resolves unknown within this
    reservation_ttl_seconds: float | None = None  # authorized-but-unsubmitted expiry
    clock_skew_seconds: float = DEFAULT_CLOCK_SKEW_SECONDS
    toll_recorded: Decimal = Decimal("0"); toll_collected: Decimal = Decimal("0")
    killed: bool = False
    log: AuditLog = field(default_factory=AuditLog)
    _keys: dict = field(default_factory=dict)
    _consumed_nonces: set = field(default_factory=set)
    _consumed_confirmation_nonces: set = field(default_factory=set)
    _lock: threading.RLock = field(default_factory=threading.RLock)

    def __post_init__(self):
        self.budget_total = to_money(self.budget_total)
        self.per_transaction_cap = to_money(self.per_transaction_cap)
        self.human_approval_threshold = to_money(self.human_approval_threshold)
        self.collective_approval_threshold = to_money(self.collective_approval_threshold)
        self.toll_rate = Decimal(str(self.toll_rate))
        if self.payee_cumulative_cap is not None:
            self.payee_cumulative_cap = to_money(self.payee_cumulative_cap)
        if self.approval_key is None and os.environ.get("AGENT_CONTROLS_APPROVAL_KEY"):
            self.approval_key = os.environ["AGENT_CONTROLS_APPROVAL_KEY"].encode()
        self.approval_keys = dict(self.approval_keys or {})
        if self.approval_key and "default" not in self.approval_keys:
            self.approval_keys["default"] = self.approval_key
        self.store_path = self.store_path or self.idempotency_store_path
        self.idempotency_store_path = self.store_path
        if self.store_path:
            with self._file_lock():
                self._load_locked()

    # -- durable, cross-process store ---------------------------------------
    def _file_lock(self):
        class _FL:
            def __init__(s, path): s.path = path; s.f = None
            def __enter__(s):
                if s.path:
                    s.f = open(s.path + ".lock", "a+")
                    fcntl.flock(s.f, fcntl.LOCK_EX)
                return s
            def __exit__(s, *a):
                if s.f: fcntl.flock(s.f, fcntl.LOCK_UN); s.f.close()
        return _FL(self.store_path)

    def _load_locked(self):
        """Reload durable state. Caller holds the file lock."""
        if not self.store_path or not os.path.exists(self.store_path): return
        with open(self.store_path) as f: data = json.load(f)
        if isinstance(data, dict) and "keys" in data:
            self._keys = data["keys"]; self.killed = bool(data.get("killed"))
            self._consumed_nonces = set(data.get("consumed_nonces", []))
            self._consumed_confirmation_nonces = set(
                data.get("consumed_confirmation_nonces", []))
            self.toll_recorded = Decimal(data.get("toll_recorded", "0"))
            self.log = AuditLog(data.get("audit", []))
        else:  # v0.2.0 store: bare key map
            self._keys = data

    def _persist_locked(self):
        if not self.store_path: return
        data = {"keys": self._keys, "killed": self.killed,
                "consumed_nonces": sorted(self._consumed_nonces),
                "consumed_confirmation_nonces": sorted(self._consumed_confirmation_nonces),
                "toll_recorded": str(self.toll_recorded),
                "audit": list(self.log._entries)}
        tmp = self.store_path + f".tmp{os.getpid()}"
        with open(tmp, "w") as f:
            json.dump(data, f); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, self.store_path)
        dfd = os.open(os.path.dirname(os.path.abspath(self.store_path)),
                      os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)

    def _mutate(self, fn):
        """Thread lock + file lock + reload + persist: two processes
        sharing one store cannot overspend or lose state."""
        with self._lock:
            with self._file_lock():
                self._load_locked()
                result = fn()
                self._persist_locked()
                return result

    # -- accounting ----------------------------------------------------------
    @property
    def spent(self):  # settled only: authorization is not execution
        return sum((Decimal(r["amount"]) for r in self._keys.values()
                    if r["state"] == "settled"), Decimal("0"))
    @property
    def final_spent(self):  # settled AND rail-final (not returnable)
        return sum((Decimal(r["amount"]) for r in self._keys.values()
                    if r["state"] == "settled"
                    and r.get("finality") == "final"), Decimal("0"))
    @property
    def provisional_spent(self):  # settled but still returnable
        return self.spent - self.final_spent
    @property
    def committed(self):
        return sum((Decimal(r["amount"]) for r in self._keys.values()
                    if r["state"] in ACTIVE_STATES), Decimal("0"))
    def remaining_budget(self): return self.budget_total - self.committed

    def kill(self, reason="operator kill switch"):
        def _do():
            self.killed = True
            for r in self._keys.values():
                if r["state"] == "authorized": r["state"] = "killed_pending"
            self.log.append("kill_switch", {"agent_id": self.agent_id, "reason": reason})
            return {"killed": True}
        return self._mutate(_do)

    def reap_expired_reservations(self, *, now=None):
        """Expire authorized-but-unsubmitted reservations past their TTL,
        freeing committed budget. Orphan reservations (agent died,
        split-brain caller never submitted) must not lock budget forever.
        Only 'authorized' reaps: anything submitted is provider truth,
        never reaped locally. Returns reaped keys; each is audit-logged.
        Retry storms after reaping hit duplicate refusal on the same
        idempotency key, so a reaped key can never spend twice."""
        now = time.time() if now is None else now
        def _do():
            reaped = []
            for key, r in sorted(self._keys.items()):
                exp = r.get("reservation_expires_at")
                if (r["state"] == "authorized" and exp is not None
                        and now > exp
                        and not r.get("submission_started_at")):
                    r["state"] = "expired"; r["finality"] = "final"
                    r["state_ts"] = now
                    self.log.append("reservation_expired",
                        self._detail(key, Decimal(r["amount"]), r["purpose"],
                                     r["payee"], "reservation TTL expired",
                                     Decimal(r.get("toll", "0"))))
                    reaped.append(key)
            return {"reaped": reaped, "count": len(reaped)}
        return self._mutate(_do)

    def mark_submission_started(self, idempotency_key, *, now=None):
        """Atomically pin an authorized reservation against the reaper
        before the execution service touches a slow rail. If the TTL
        already reaped it (or it was killed), submission must not start:
        exactly one of reaper / submission-start wins."""
        now = time.time() if now is None else now
        def _do():
            r = self._keys.get(idempotency_key)
            if not r:
                return {"allowed": False, "reason": "unknown idempotency key"}
            if r["state"] != "authorized":
                return {"allowed": False, "reason":
                        f"cannot start submission from state {r['state']}"}
            exp = r.get("reservation_expires_at")
            if exp is not None and now > exp:
                return {"allowed": False, "reason":
                        "reservation TTL expired before submission started"}
            r["submission_started_at"] = now
            return {"allowed": True, "reason": "submission started"}
        return self._mutate(_do)

    def preview(self, *, amount, purpose, payee="", approvals=(),
                idempotency_key="", now=None):
        """Same rules as propose(), records and spends nothing."""
        now = time.time() if now is None else now
        with self._lock:
            with self._file_lock(): self._load_locked()
            try: amount = to_money(amount)
            except (InvalidOperation, ValueError):
                return {"allowed": False, "reason": "invalid amount", "preview": True}
            reason = self._check(amount, purpose, payee, approvals, now,
                                 idempotency_key or "preview")
            if reason: return {"allowed": False, "reason": reason, "preview": True}
            return {"allowed": True, "reason": "allowed", "preview": True,
                    "toll_would_record": (amount * self.toll_rate).quantize(CENT),
                    "remaining_budget": self.remaining_budget()}

    def propose(self, *, idempotency_key, amount, purpose, payee="",
                approvals=(), execute=False, now=None, **_legacy):
        """Authorize (default) or, with execute=True, also submit.
        Authorization alone never counts as execution or settlement.
        Legacy approval booleans never count."""
        now = time.time() if now is None else now
        def _do():
            try: amt = to_money(amount)
            except (InvalidOperation, ValueError):
                return self._refuse(idempotency_key, amount, purpose, payee, "invalid amount")
            if idempotency_key in self._keys:
                return self._refuse(idempotency_key, amt, purpose, payee,
                    f"duplicate submission refused (state={self._keys[idempotency_key]['state']})")
            self._keys[idempotency_key] = {"state": "reserved", "amount": str(amt),
                "payee": payee, "purpose": purpose, "ts": now,
                "currency": self.currency, "account_id": self.account_id,
                "finality": "provisional",
                "reservation_expires_at": (now + self.reservation_ttl_seconds
                    if self.reservation_ttl_seconds else None),
                "fingerprint": transaction_fingerprint(
                    agent_id=self.agent_id, request_id="", amount=amt,
                    payee=payee, purpose=purpose, currency=self.currency,
                    account_id=self.account_id)}
            reason = self._check(amt, purpose, payee, approvals, now, idempotency_key)
            if reason:
                self._keys[idempotency_key]["state"] = "refused"
                return self._refuse(idempotency_key, amt, purpose, payee, reason)
            for a in approvals:  # one-time consumption of approval nonces
                if isinstance(a, Approval): self._consumed_nonces.add(a.request_id)
            toll = (amt * self.toll_rate).quantize(CENT)
            self.toll_recorded += toll
            self._keys[idempotency_key].update(state="authorized", toll=str(toll))
            # log written before the state is persisted/advanced
            self.log.append("proposal_authorized",
                            self._detail(idempotency_key, amt, purpose, payee, "authorized", toll))
            # execute=True from the agent surface authorizes only: state
            # advances solely on a signed provider confirmation.
            return {"allowed": True, "reason": "authorized", "toll": toll,
                    "state": "authorized", "finality": "provisional",
                    "reservation_expires_at":
                        self._keys[idempotency_key]["reservation_expires_at"]}
        return self._mutate(_do)

    def transition(self, idempotency_key, new_state, *, confirmation=None,
                   provider_id=None, now=None):
        """Advance execution state. Requires a signed ProviderConfirmation
        from an operator-registered provider/execution-service identity,
        bound to request+amount+currency+account+provider transaction id
        +state, nonce one-time. The agent cannot certify its own outcome;
        an unsigned or agent-supplied state change is refused."""
        now = time.time() if now is None else now
        def _do():
            r = self._keys.get(idempotency_key)
            if not r: return {"allowed": False, "reason": "unknown idempotency key"}
            if new_state not in EXECUTION_STATES:
                return {"allowed": False, "reason": f"unknown state {new_state}"}
            if self.killed and new_state in ("submitted", "accepted"):
                return {"allowed": False, "reason": "kill switch is on (checked at execution)"}
            if new_state not in TRANSITIONS.get(r["state"], set()):
                return {"allowed": False,
                        "reason": f"illegal transition {r['state']} -> {new_state}"}
            if r["state"] == "settled" and new_state == "settled" and not (
                    r.get("finality") == "provisional"
                    and getattr(confirmation, "finality", None) == "final"):
                return {"allowed": False, "reason":
                    "settled self-transition only upgrades provisional->final finality"}
            c = confirmation
            if not isinstance(c, ProviderConfirmation):
                return {"allowed": False, "reason":
                    "signed provider confirmation required (agent cannot certify its own outcome)"}
            if c.request_id != idempotency_key:
                return {"allowed": False, "reason": "confirmation does not bind this request"}
            if c.nonce in self._consumed_confirmation_nonces:
                return {"allowed": False, "reason": "confirmation replay refused (nonce consumed)"}
            if self.provider_registry is not None:
                entry = self.provider_registry.get(c.provider_id)
                if isinstance(entry, dict):
                    states = entry.get("states") or []
                    key_ids = entry.get("key_ids")
                    schemes = entry.get("schemes")
                    if key_ids is not None and c.key_id not in key_ids:
                        return {"allowed": False, "reason":
                            "provider key id not bound to this provider identity"}
                    if schemes is not None and c.scheme not in schemes:
                        return {"allowed": False, "reason":
                            "provider scheme not bound to this provider identity"}
                else:
                    states = entry or []
                if not states or new_state not in states:
                    return {"allowed": False,
                            "reason": "provider not registered for this state"}
            # Provider transaction id is immutable once set: a successive
            # confirmation may advance state, never replace the id.
            if r.get("provider_id") and \
                    c.provider_transaction_id != r["provider_id"]:
                return {"allowed": False, "reason":
                    "provider transaction id immutable once set "
                    "(successive confirmation cannot replace it)"}
            if r.get("provider_identity") and \
                    c.provider_id != r["provider_identity"]:
                return {"allowed": False, "reason":
                    "provider identity immutable once set for this request"}
            if c.key_id in self.revoked_provider_key_ids:
                return {"allowed": False, "reason": "provider confirmation key revoked"}
            pub = None
            if c.scheme == "ed25519" and self.provider_public_keys:
                pub = self.provider_public_keys.get(c.provider_id)
                if isinstance(pub, str): pub = bytes.fromhex(pub)
            key = (self.provider_keys or {}).get(c.key_id)
            ok, why = c.valid(key, record=r, new_state=new_state, now=now,
                              public_key=pub,
                              clock_skew_seconds=self.clock_skew_seconds)
            if not ok: return {"allowed": False, "reason": why}
            self._consumed_confirmation_nonces.add(c.nonce)
            r["finality"] = c.finality
            r["provider_id"] = c.provider_transaction_id
            r["provider_identity"] = c.provider_id
            if c.fee: r["fee"] = c.fee
            if new_state == "unknown_needs_reconciliation":
                r["unknown_since"] = now
                r["unknown_resolution_owner"] = "operator"
                r["unknown_resolution_deadline"] = now + self.unknown_resolution_timeout_seconds
            return self._transition_locked(idempotency_key, new_state)
        return self._mutate(_do)

    def execute(self, idempotency_key, *, confirmation=None):
        """Submit an authorized proposal — only on signed provider
        confirmation, never on the agent's word."""
        return self.transition(idempotency_key, "submitted",
                               confirmation=confirmation)

    def _transition_locked(self, key, new_state):
        r = self._keys[key]; amount = Decimal(r["amount"])
        toll = Decimal(r.get("toll", "0"))
        self.log.append(f"execution_{new_state}",
                        self._detail(key, amount, r["purpose"], r["payee"], new_state, toll))
        r["state"] = new_state; r["state_ts"] = time.time()
        return {"allowed": True, "reason": new_state, "toll": toll,
                "state": new_state, "finality": r.get("finality")}

    def _detail(self, key, amount, purpose, payee, reason, toll):
        return {"agent_id": self.agent_id, "idempotency_key": key, "amount": str(amount),
                "purpose": purpose, "payee": payee, "reason": reason,
                "toll_recorded": str(toll), "currency": self.currency}

    def _refuse(self, key, amount, purpose, payee, reason):
        self.log.append("proposal_refused",
                        self._detail(key, amount, purpose, payee, reason, Decimal("0")))
        return {"allowed": False, "reason": reason}

    def _check(self, amount, purpose, payee, approvals, now, request_id):
        if self.killed: return "kill switch is on"
        fp = transaction_fingerprint(agent_id=self.agent_id, request_id="",
            amount=amount, payee=payee, purpose=purpose,
            currency=self.currency, account_id=self.account_id)
        for k, r in self._keys.items():
            if (r["state"] == "unknown_needs_reconciliation"
                    and r.get("fingerprint") == fp and k != request_id):
                return ("unknown outcome open for this fingerprint; re-send "
                        "refused until operator resolves it by authenticated "
                        "confirmation")
        if amount <= 0: return "amount must be positive"
        if now > self.expires_at: return "authorization has expired"
        if purpose not in self.allowed_purposes: return "purpose is not allowed (purpose lock)"
        if amount > self.per_transaction_cap: return "amount exceeds per-transaction cap"
        if amount > self.remaining_budget(): return "amount exceeds remaining budget"
        if self.payee_allowlist is not None and payee not in self.payee_allowlist:
            return "payee is not on the allowlist"
        if self.payee_cumulative_cap is not None:
            prior = sum((Decimal(r["amount"]) for r in self._keys.values()
                         if r.get("payee") == payee and r["state"] in ACTIVE_STATES),
                        Decimal("0"))
            if prior + amount > self.payee_cumulative_cap:
                return "cumulative per-payee cap exceeded (splitting guard)"
        if self.velocity_limit_count is not None:
            recent = sum(1 for r in self._keys.values()
                         if r["state"] in ACTIVE_STATES
                         and now - r.get("ts", 0) <= self.velocity_window_seconds)
            if recent >= self.velocity_limit_count:
                return "velocity limit exceeded"
        seen_payee = any(r.get("payee") == payee and r["state"] in ACTIVE_STATES
                         for r in self._keys.values())
        need = []
        if amount >= self.human_approval_threshold: need.append("human")
        elif self.first_time_payee_escalation and payee and not seen_payee:
            need.append("human")  # first-time payee escalates at any amount
        if amount >= self.collective_approval_threshold: need.append("collective")
        chosen = {}
        for role in need:
            if not payee: return f"{role} approval requires exact payee (purpose string alone insufficient)"
            match = [a for a in approvals if isinstance(a, Approval) and a.role == role]
            if not match: return f"{role} approval required at this threshold (signed record)"
            a = match[0]
            if role == "collective" and "human" in chosen and \
                    a.approver_id == chosen["human"].approver_id:
                return ("collective approval must come from a different "
                        "approver than human approval (quorum)")
            chosen[role] = a
            if a.request_id in self._consumed_nonces:
                return f"{role} approval already consumed (replay refused)"
            if self.approver_registry is not None:
                roles = self.approver_registry.get(a.approver_id)
                if not roles or role not in roles:
                    return f"{role} approver not in operator registry for this role"
            if a.key_id in self.revoked_key_ids:
                return f"{role} approval key revoked"
            pub = None
            if a.scheme == "ed25519" and self.approver_public_keys:
                pub = self.approver_public_keys.get(a.approver_id)
                if isinstance(pub, str): pub = bytes.fromhex(pub)
            key = self.approval_keys.get(a.key_id)
            ok, why = a.valid(key, amount=amount, payee=payee, purpose=purpose,
                              now=now, agent_id=self.agent_id,
                              request_id=request_id, public_key=pub,
                              currency=self.currency, account_id=self.account_id,
                              clock_skew_seconds=self.clock_skew_seconds)
            if not ok: return f"{role} {why}"
        return None

    def verify_signed_anchor(self, anchor, *, now=None):
        """(ok, reason). The anchor must be a signed record from an
        operator-registered anchor source, verified against registry
        key/scheme/deployment binding. Unsigned or agent-supplied
        self-anchors (e.g. audit_log export handed back) are refused."""
        now = time.time() if now is None else now
        a = signed_anchor_from_dict(anchor)
        if a is None:
            return False, ("unsigned or agent-supplied anchor refused "
                           "(signed anchor from registered anchor source required)")
        if self.anchor_registry is None:
            return False, "no anchor source registry configured (anchor untrusted)"
        entry = self.anchor_registry.get(a.source_id)
        if entry is None:
            return False, "anchor source not registered"
        if isinstance(entry, dict):
            key_ids, schemes = entry.get("key_ids"), entry.get("schemes")
            deployment = entry.get("deployment_id")
            if key_ids is not None and a.key_id not in key_ids:
                return False, "anchor key id not bound to this source"
            if schemes is not None and a.scheme not in schemes:
                return False, "anchor scheme not bound to this source"
            if deployment and a.deployment_id != deployment:
                return False, "anchor deployment identity mismatch"
        elif a.key_id not in entry:
            return False, "anchor key id not bound to this source"
        if a.key_id in self.revoked_anchor_key_ids:
            return False, "anchor key revoked"
        pub = None
        if a.scheme == "ed25519" and self.anchor_public_keys:
            pub = self.anchor_public_keys.get(a.source_id)
            if isinstance(pub, str): pub = bytes.fromhex(pub)
        key = (self.anchor_keys or {}).get(a.key_id)
        return a.valid(key, now=now, public_key=pub,
                       clock_skew_seconds=self.clock_skew_seconds)

    def reconcile(self, statement, *, anchor=None, period_start=None,
                  period_end=None, expected_count=None, expected_total=None):
        """Fuller reconciliation. Statement rows: {idempotency_key, amount,
        currency?, account_id?, provider_id?, state?, finality?, fee?,
        settled_amount?}. Named breaks; zero unexplained = exact agreement.
        An external anchor, when provided, is enforced."""
        with self._lock:
            with self._file_lock(): self._load_locked()
            journal = {k: r for k, r in self._keys.items()
                       if r["state"] in ACTIVE_STATES + ("reversed",)}
            breaks, seen, matched = [], {}, 0
            total = Decimal("0")
            for s in statement:
                k = s["idempotency_key"]; amt = to_money(s["amount"]); total += amt
                if k in seen:
                    breaks.append({"key": k, "break": "duplicate statement row",
                                   "amount": str(amt)}); continue
                seen[k] = s
                if k not in journal:
                    breaks.append({"key": k, "break": "on statement, missing in journal",
                                   "amount": str(amt)}); continue
                r = journal[k]; ok = True
                if Decimal(r["amount"]) != amt:
                    breaks.append({"key": k, "break": "amount mismatch",
                        "journal": r["amount"], "statement": str(amt)}); ok = False
                if s.get("currency") and s["currency"] != r.get("currency", self.currency):
                    breaks.append({"key": k, "break": "currency mismatch",
                        "journal": r.get("currency"), "statement": s["currency"]}); ok = False
                if s.get("account_id") and r.get("account_id") and s["account_id"] != r["account_id"]:
                    breaks.append({"key": k, "break": "account mismatch"}); ok = False
                if s.get("finality") and s["finality"] != r.get("finality"):
                    breaks.append({"key": k, "break": "finality mismatch",
                        "journal": r.get("finality"),
                        "statement": s["finality"]}); ok = False
                if s.get("state") and s["state"] != r["state"]:
                    breaks.append({"key": k, "break": "settlement state mismatch",
                        "journal": r["state"], "statement": s["state"]}); ok = False
                if s.get("settled_amount") is not None:
                    settled = to_money(s["settled_amount"])
                    fee = to_money(s.get("fee") or r.get("fee") or "0")
                    # Net-of-fee settlement is exact, not partial.
                    if settled != amt and settled != amt - fee:
                        breaks.append({"key": k, "break": "partial settlement",
                            "amount": str(amt),
                            "settled": str(s["settled_amount"])}); ok = False
                if (s.get("provider_id") or r.get("provider_id")) and \
                        s.get("provider_id") != r.get("provider_id"):
                    breaks.append({"key": k, "break": "provider id mismatch",
                        "journal": r.get("provider_id"),
                        "statement": s.get("provider_id")}); ok = False
                # Fee compared independently: a statement fee with no
                # journal fee is a named break, never silently skipped.
                if s.get("fee") is not None and \
                        to_money(s["fee"]) != to_money(r.get("fee", "0")):
                    breaks.append({"key": k, "break": "fee mismatch",
                        "journal": r.get("fee", "0.00"),
                        "statement": str(s["fee"])}); ok = False
                if ok: matched += 1
            for k, r in sorted(journal.items()):
                if period_start is not None and r.get("ts", 0) < period_start: continue
                if period_end is not None and r.get("ts", 0) > period_end: continue
                if k not in seen:
                    breaks.append({"key": k, "amount": r["amount"],
                        "break": "in journal, missing on statement (provider disconnect/timing)"})
            if expected_count is not None and len(seen) != expected_count:
                breaks.append({"key": "*", "break": "completeness: statement count mismatch",
                               "expected": expected_count, "seen": len(seen)})
            if expected_total is not None and total != to_money(expected_total):
                breaks.append({"key": "*", "break": "completeness: statement total mismatch",
                               "expected": str(expected_total), "seen": str(total)})
            anchor_trusted, anchor_reason = False, "no anchor supplied"
            chain_valid = self.log.verify()
            if anchor is None:
                breaks.append({"key": "*", "break":
                    "anchor trust boundary: signed anchor required "
                    "(anchorless reconcile refused, fail closed)"})
                chain_valid = False
            if anchor is not None:
                anchor_trusted, anchor_reason = self.verify_signed_anchor(anchor)
                a = signed_anchor_from_dict(anchor)
                if not anchor_trusted:
                    breaks.append({"key": "*", "break":
                        f"anchor trust boundary: {anchor_reason}"})
                    chain_valid = False
                elif not self.log.verify(a):
                    breaks.append({"key": "*", "break":
                        "audit anchor mismatch (truncation/tamper)"})
                    chain_valid = False
            # No self-anchor is handed back: the next anchor must come
            # from the separately controlled anchor service.
            return {"matched": matched, "breaks": breaks,
                    "unexplained": len(breaks), "chain_valid": chain_valid,
                    "anchor_trusted": anchor_trusted,
                    "anchor_reason": anchor_reason}
