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
  the provider), bound to request + provider transaction id + state,
  and fresh: issued_at within max_event_age_seconds and not from the
  future. Forged, replayed, or stale events are refused.
- Provider transaction id is immutable once set (core refuses a
  successive confirmation that tries to replace it).
- This service cannot authorize, approve, or change budgets: it can only
  submit what the controls already authorized and report what the
  provider authenticatedly said.

Crash-safe idempotency (v0.3.4, claim-hardened v0.3.5): with ``state_path`` set, submission
reservations and provider-event nonces are durable (file-locked,
fsynced, atomic replace) BEFORE the provider is touched:
1. Reserve: {request_id, provider idempotency key, status=reserved}
   is persisted before provider.submit() is called.
2. If the process crashes after reserving (or after the provider
   accepted but before the event was journaled), recovery re-submits
   with the SAME provider idempotency key, so a provider honoring
   idempotency executes once. recover(request_id) reports the durable
   reservation; submit_authorized() on a reserved request performs
   this recovery path instead of a fresh submission.
3. Provider events are journaled durably (nonce + event, applied=false)
   before the core transition, then marked applied. A crash in between
   is recovered by replay_pending_events(); an already-applied event
   replay is refused. Event nonces therefore survive restart.
4. Atomic compare-and-set claiming (v0.3.5): the reservation claim is
   taken inside the file lock, so concurrent callers cannot both reach
   the provider -- one claims (status=submitting, claim_id, lease),
   the rest are refused as in-progress. If the claim holder terminates
   mid-submission, its lease expires and a recovery caller reclaims
   with the SAME provider idempotency key. If the provider call raises
   or returns an unusable event, the reservation is marked uncertain
   (provider may have accepted); recovery re-submits the same key and
   a provider honoring idempotency executes once.

Provider adapter interface (duck-typed):
  submit(provider_idempotency_key, *, request_id, amount, currency,
         account_id, payee) -> signed event dict
  A signed event dict: {provider_id, request_id,
    provider_transaction_id, new_state, amount, currency, account_id,
    fee, finality, nonce, issued_at, signature, scheme}
Use sign_provider_event() on the provider side of a real integration
(or the provider's own webhook signature scheme, verified equivalently).
"""
from __future__ import annotations
import fcntl, hashlib, hmac, json, os, threading, time, uuid
try:
    from agent_controls import (DEFAULT_CLOCK_SKEW_SECONDS, default_finality,
                                ed25519_sign, ed25519_verify,
                                issue_provider_confirmation,
                                issue_provider_confirmation_ed25519)
except ImportError:
    from .agent_controls import (DEFAULT_CLOCK_SKEW_SECONDS, default_finality,
                                 ed25519_sign, ed25519_verify,
                                 issue_provider_confirmation,
                                 issue_provider_confirmation_ed25519)

EVENT_FIELDS = ("provider_id", "request_id", "provider_transaction_id",
                "new_state", "amount", "currency", "account_id", "fee",
                "finality", "nonce", "issued_at", "scheme")


def _event_msg(event):
    body = {k: event.get(k, "") for k in EVENT_FIELDS}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def sign_provider_event(event, *, key=None, ed25519_seed=None):
    """Provider-side helper: authenticate an event before delivery."""
    event = dict(event)
    event.setdefault("nonce", uuid.uuid4().hex)
    event.setdefault("issued_at", time.time())
    event.setdefault("fee", "")
    event.setdefault("finality", default_finality(event.get("new_state", "")))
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
    verification key live here, never with the agent. With state_path,
    reservations and event nonces are durable across crashes."""

    def __init__(self, auth, provider, *, provider_id, deployment_id="",
                 confirmation_key=None, confirmation_seed=None,
                 confirmation_key_id="default",
                 provider_event_key=None, provider_event_public_key=None,
                 state_path=None, max_event_age_seconds=900,
                 submission_lease_seconds=300,
                 clock_skew_seconds=DEFAULT_CLOCK_SKEW_SECONDS):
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
        self.state_path = state_path
        self.max_event_age_seconds = max_event_age_seconds
        self.submission_lease_seconds = submission_lease_seconds
        self.clock_skew_seconds = clock_skew_seconds
        self._state = {"submitted": {}, "events": {}}
        self._thread_lock = threading.RLock()
        if state_path:
            with self._state_lock():
                self._load_state_locked()

    # -- durable execution state -------------------------------------------
    def _state_lock(self):
        path = self.state_path
        class _FL:
            def __enter__(s):
                s.f = open(path + ".lock", "a+") if path else None
                if s.f: fcntl.flock(s.f, fcntl.LOCK_EX)
                return s
            def __exit__(s, *a):
                if s.f: fcntl.flock(s.f, fcntl.LOCK_UN); s.f.close()
        return _FL()

    def _load_state_locked(self):
        if self.state_path and os.path.exists(self.state_path):
            with open(self.state_path) as f:
                data = json.load(f)
            if isinstance(data, dict):
                self._state = {"submitted": data.get("submitted", {}),
                               "events": data.get("events", {})}

    def _persist_state_locked(self):
        if not self.state_path:
            return
        tmp = self.state_path + f".tmp{os.getpid()}"
        with open(tmp, "w") as f:
            json.dump(self._state, f, sort_keys=True)
            f.flush(); os.fsync(f.fileno())
        os.replace(tmp, self.state_path)
        dfd = os.open(os.path.dirname(os.path.abspath(self.state_path)),
                      os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)

    def _durable(self, fn):
        with self._thread_lock, self._state_lock():
            self._load_state_locked()
            result = fn()
            self._persist_state_locked()
            return result

    @property
    def _submitted(self):
        return self._state["submitted"]

    @property
    def _seen_event_nonces(self):
        return set(self._state["events"].keys())

    def provider_idempotency_key(self, request_id):
        return f"{self.provider_id}:{request_id}"

    def recover(self, request_id):
        """Durable reservation for a request, or None. After a crash this
        is how an operator (or submit_authorized) finds the exact
        provider idempotency key to recover by."""
        with self._state_lock():
            self._load_state_locked()
            rec = self._state["submitted"].get(request_id)
            return dict(rec) if rec else None

    def _claim_submission(self, request_id, idem, *, now=None):
        """Atomic compare-and-set claim inside the file lock.

        Returns (outcome, record): outcome is 'claimed' (this caller may
        touch the provider), 'in_progress' (another live claim holds
        it), or 'confirmed' (already done). A reserved/uncertain record,
        or a submitting record whose lease expired (holder terminated),
        is reclaimable with the same provider idempotency key."""
        now = time.time() if now is None else now
        claim_id = uuid.uuid4().hex
        def _cas():
            rec = self._state["submitted"].get(request_id)
            if rec and rec.get("status") in ("confirmed", "abandoned"):
                return "confirmed", dict(rec)
            if (rec and rec.get("status") == "submitting"
                    and rec.get("claim_expires_at", 0) > now):
                return "in_progress", dict(rec)
            recovered = bool(rec)
            rec = dict(rec or {})
            rec.update(provider_idempotency_key=idem, status="submitting",
                       claim_id=claim_id, claimed_at=now,
                       claim_expires_at=now + self.submission_lease_seconds,
                       attempts=rec.get("attempts", 0) + 1)
            rec.setdefault("reserved_at", now)
            self._state["submitted"][request_id] = rec
            return ("recovered" if recovered else "claimed"), dict(rec)
        return self._durable(_cas)

    def _settle_claim(self, request_id, claim_id, status, **extra):
        """Compare-and-set the claim outcome: only the claim holder may
        move its own claim to confirmed/uncertain."""
        def _cas():
            rec = self._state["submitted"].get(request_id)
            if not rec or rec.get("claim_id") != claim_id:
                return False
            rec.update(status=status, **extra)
            rec.pop("claim_id", None); rec.pop("claim_expires_at", None)
            return True
        return self._durable(_cas)

    def submit_authorized(self, request_id):
        """Submit one authorized proposal. Exactly one concurrent caller
        claims the reservation (atomic CAS in the file lock) and touches
        the provider; others are refused in-progress. Termination of
        the claim holder is recovered after lease expiry, and provider
        uncertainty (raise/unusable event) is marked uncertain -- both
        recover by re-submitting the SAME provider idempotency key."""
        record = self.auth._keys.get(request_id)
        if not record:
            return {"allowed": False, "reason": "unknown request"}
        existing = self.recover(request_id)
        if existing and existing["status"] == "confirmed":
            return {"allowed": False,
                    "reason": "duplicate submission refused (already submitted)"}
        if record["state"] != "authorized" and not existing:
            return {"allowed": False, "reason":
                    f"only authorized proposals submit (state={record['state']})"}
        idem = self.provider_idempotency_key(request_id)
        if existing and record["state"] != "authorized":
            # Transition already landed; outcome is known, do not re-submit.
            def _confirm0():
                rec = self._state["submitted"].get(request_id)
                if rec and rec.get("status") != "submitting":
                    rec["status"] = "confirmed"
            self._durable(_confirm0)
            return {"allowed": True, "recovered": True,
                    "reason": f"recovered by idempotency key {idem}; "
                              f"state already {record['state']}"}
        outcome, claim = self._claim_submission(request_id, idem)
        if outcome == "confirmed":
            return {"allowed": False,
                    "reason": "duplicate submission refused (already submitted)"}
        if outcome == "in_progress":
            return {"allowed": False, "in_progress": True, "reason":
                    "submission already in progress (concurrent caller "
                    "holds the claim); provider not touched twice"}
        started = self.auth.mark_submission_started(request_id)
        if not started.get("allowed"):
            self._settle_claim(request_id, claim["claim_id"], "abandoned",
                               last_error=started.get("reason", ""))
            return {"allowed": False, "reason": started.get("reason",
                    "submission start refused (reservation no longer live)")}
        try:
            event = self.provider.submit(
                idem, request_id=request_id, amount=record["amount"],
                currency=record.get("currency", "USD"),
                account_id=record.get("account_id", ""),
                payee=record.get("payee", ""))
        except Exception as exc:  # provider uncertainty: may have accepted
            self._settle_claim(request_id, claim["claim_id"], "uncertain",
                               last_error=f"{type(exc).__name__}: {exc}",
                               uncertain_at=time.time())
            return {"allowed": False, "uncertain": True, "reason":
                    "provider uncertainty (submission may have been "
                    f"accepted): {exc}; recover by idempotency key {idem}"}
        result = self.handle_provider_event(event)
        if result.get("allowed"):
            self._settle_claim(request_id, claim["claim_id"], "confirmed",
                               confirmed_at=time.time())
            if outcome == "recovered":
                result = dict(result, recovered=True)
        else:
            self._settle_claim(request_id, claim["claim_id"], "uncertain",
                               last_error=result.get("reason", ""),
                               uncertain_at=time.time())
            result = dict(result, uncertain=True)
        return result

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

    def _journal_event(self, event):
        """Persist nonce + event (applied=false) BEFORE the transition.
        Returns False if the nonce is already journaled."""
        def _do():
            if event["nonce"] in self._state["events"]:
                return False
            self._state["events"][event["nonce"]] = {
                "event": event, "applied": False, "journaled_at": time.time()}
            return True
        return self._durable(_do)

    def _apply_event(self, event):
        kw = dict(provider_id=self.provider_id,
                  request_id=event["request_id"], amount=event["amount"],
                  currency=event.get("currency", "USD"),
                  account_id=event.get("account_id", ""),
                  provider_transaction_id=event["provider_transaction_id"],
                  new_state=event["new_state"],
                  key_id=self.confirmation_key_id,
                  fee=event.get("fee", ""),
                  finality=event.get("finality") or None)
        if self.confirmation_seed:
            confirmation = issue_provider_confirmation_ed25519(
                self.confirmation_seed, **kw)
        else:
            confirmation = issue_provider_confirmation(
                self.confirmation_key, **kw)
        result = self.auth.transition(event["request_id"], event["new_state"],
                                      confirmation=confirmation)
        if result.get("allowed"):
            def _mark():
                rec = self._state["events"].get(event["nonce"])
                if rec: rec["applied"] = True
            self._durable(_mark)
        return result

    def replay_pending_events(self):
        """Crash recovery: apply journaled-but-unapplied provider events.
        Returns list of (nonce, result)."""
        with self._state_lock():
            self._load_state_locked()
            pending = [dict(r["event"]) for r in self._state["events"].values()
                       if not r.get("applied")]
        return [(e["nonce"], self._apply_event(e)) for e in pending]

    def handle_provider_event(self, event, *, now=None):
        """Authenticated, fresh provider event -> durable journal ->
        signed confirmation -> core transition. Forged, replayed, or
        stale events refused; nonces survive restart."""
        now = time.time() if now is None else now
        if not isinstance(event, dict):
            return {"allowed": False, "reason": "provider event malformed"}
        if event.get("provider_id") != self.provider_id:
            return {"allowed": False,
                    "reason": "event provider identity mismatch"}
        nonce = event.get("nonce", "")
        if not nonce:
            return {"allowed": False, "reason": "provider event replay refused"}
        issued = event.get("issued_at")
        if not isinstance(issued, (int, float)):
            return {"allowed": False,
                    "reason": "provider event issued_at missing (freshness)"}
        if issued > now + max(0, self.clock_skew_seconds):
            return {"allowed": False,
                    "reason": "provider event issued in the future (freshness)"}
        if now - issued > self.max_event_age_seconds + max(0, self.clock_skew_seconds):
            return {"allowed": False,
                    "reason": "provider event stale (freshness window exceeded)"}
        ok, why = self._event_authentic(event)
        if not ok:
            return {"allowed": False, "reason": why}
        if not self._journal_event(event):
            return {"allowed": False,
                    "reason": "provider event replay refused"}
        return self._apply_event(event)
