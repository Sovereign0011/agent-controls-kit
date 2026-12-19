"""Execution service reference: the isolated submitter.

Separate process/deployment from the agent. It alone holds rail/provider
credentials and the provider-confirmation signing key. It submits ONLY
proposals already in state "authorized", with a deterministic provider
idempotency key, and advances execution state only from authenticated
provider events, which it turns into signed ProviderConfirmations.

Boundaries enforced here and in the core:
- Duplicate submission refused (same request submitted twice, or a
  request not in "authorized", never reaches the provider twice).
- Provider events must be authenticated (HMAC or Ed25519 signature from
  the provider) and bound to request + provider transaction id + state;
  forged or replayed events are refused.
- Provider transaction id is immutable once set (core refuses a
  successive confirmation that tries to replace it).
- This service cannot authorize, approve, or change budgets: it can only
  submit what the controls already authorized and report what the
  provider authenticatedly said.

Provider adapter interface (duck-typed):
  submit(provider_idempotency_key, *, request_id, amount, currency,
         account_id, payee) -> signed event dict
  A signed event dict: {provider_id, request_id,
    provider_transaction_id, new_state, amount, currency, account_id,
    fee, nonce, issued_at, signature, scheme}
Use sign_provider_event() on the provider side of a real integration
(or the provider's own webhook signature scheme, verified equivalently).
"""
from __future__ import annotations
import hashlib, hmac, json, time, uuid
try:
    from agent_controls import (ed25519_sign, ed25519_verify,
                                issue_provider_confirmation,
                                issue_provider_confirmation_ed25519)
except ImportError:
    from .agent_controls import (ed25519_sign, ed25519_verify,
                                 issue_provider_confirmation,
                                 issue_provider_confirmation_ed25519)

EVENT_FIELDS = ("provider_id", "request_id", "provider_transaction_id",
                "new_state", "amount", "currency", "account_id", "fee",
                "nonce", "issued_at", "scheme")


def _event_msg(event):
    body = {k: event.get(k, "") for k in EVENT_FIELDS}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def sign_provider_event(event, *, key=None, ed25519_seed=None):
    """Provider-side helper: authenticate an event before delivery."""
    event = dict(event)
    event.setdefault("nonce", uuid.uuid4().hex)
    event.setdefault("issued_at", time.time())
    event.setdefault("fee", "")
    if ed25519_seed:
        event["scheme"] = "ed25519"
        event["signature"] = ed25519_sign(ed25519_seed, _event_msg(event)).hex()
    else:
        event["scheme"] = "hmac-sha256"
        event["signature"] = hmac.new(key, _event_msg(event),
                                      hashlib.sha256).hexdigest()
    return event


class ExecutionService:
    """Isolated credentials: confirmation signing key + provider event
    verification key live here, never with the agent."""

    def __init__(self, auth, provider, *, provider_id, deployment_id="",
                 confirmation_key=None, confirmation_seed=None,
                 confirmation_key_id="default",
                 provider_event_key=None, provider_event_public_key=None):
        if not confirmation_key and not confirmation_seed:
            raise ValueError("execution service needs its own signing credential")
        self.auth = auth
        self.provider = provider
        self.provider_id = provider_id
        self.deployment_id = deployment_id
        self.confirmation_key = confirmation_key
        self.confirmation_seed = confirmation_seed
        self.confirmation_key_id = confirmation_key_id
        self.provider_event_key = provider_event_key
        self.provider_event_public_key = provider_event_public_key
        self._submitted = {}          # request_id -> provider idempotency key
        self._seen_event_nonces = set()

    def provider_idempotency_key(self, request_id):
        return f"{self.provider_id}:{request_id}"

    def submit_authorized(self, request_id):
        """Submit one authorized proposal. Anything else is refused
        before the provider is touched."""
        if request_id in self._submitted:
            return {"allowed": False,
                    "reason": "duplicate submission refused (already submitted)"}
        record = self.auth._keys.get(request_id)
        if not record:
            return {"allowed": False, "reason": "unknown request"}
        if record["state"] != "authorized":
            return {"allowed": False, "reason":
                    f"only authorized proposals submit (state={record['state']})"}
        idem = self.provider_idempotency_key(request_id)
        event = self.provider.submit(
            idem, request_id=request_id, amount=record["amount"],
            currency=record.get("currency", "USD"),
            account_id=record.get("account_id", ""),
            payee=record.get("payee", ""))
        self._submitted[request_id] = idem
        return self.handle_provider_event(event)

    def _event_authentic(self, event):
        scheme = event.get("scheme", "hmac-sha256")
        sig = event.get("signature", "")
        if scheme == "ed25519":
            if not self.provider_event_public_key:
                return False, "no provider event public key configured"
            try:
                ok = ed25519_verify(self.provider_event_public_key,
                                    _event_msg(event), bytes.fromhex(sig))
            except ValueError:
                ok = False
            return ok, "ok" if ok else "provider event signature invalid (forged)"
        if not self.provider_event_key:
            return False, "no provider event verification key configured"
        expect = hmac.new(self.provider_event_key, _event_msg(event),
                          hashlib.sha256).hexdigest()
        ok = hmac.compare_digest(expect, sig)
        return ok, "ok" if ok else "provider event signature invalid (forged)"

    def handle_provider_event(self, event):
        """Authenticated provider event -> signed confirmation -> core
        transition. Forged, replayed, or mis-bound events refused."""
        if not isinstance(event, dict):
            return {"allowed": False, "reason": "provider event malformed"}
        if event.get("provider_id") != self.provider_id:
            return {"allowed": False,
                    "reason": "event provider identity mismatch"}
        nonce = event.get("nonce", "")
        if not nonce or nonce in self._seen_event_nonces:
            return {"allowed": False,
                    "reason": "provider event replay refused"}
        ok, why = self._event_authentic(event)
        if not ok:
            return {"allowed": False, "reason": why}
        self._seen_event_nonces.add(nonce)
        kw = dict(provider_id=self.provider_id,
                  request_id=event["request_id"], amount=event["amount"],
                  currency=event.get("currency", "USD"),
                  account_id=event.get("account_id", ""),
                  provider_transaction_id=event["provider_transaction_id"],
                  new_state=event["new_state"],
                  key_id=self.confirmation_key_id,
                  fee=event.get("fee", ""))
        if self.confirmation_seed:
            confirmation = issue_provider_confirmation_ed25519(
                self.confirmation_seed, **kw)
        else:
            confirmation = issue_provider_confirmation(
                self.confirmation_key, **kw)
        return self.auth.transition(event["request_id"], event["new_state"],
                                    confirmation=confirmation)
