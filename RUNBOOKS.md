# Operational runbooks — Agent Controls Kit

Operational readiness material (v0.3.4). These runbooks describe
how a deployment is operated; they do not by themselves make a deployment
production-ready. Independent review and a real sandbox-rail pilot remain
external gates (INDEPENDENT_REVIEW.md), and a restricted live pilot comes
only after those.

## Separation of duties (deployment identities)

Four identities, four credential sets, no overlap:

1. **Agent** — calls check/authorize/audit/reconcile-read only. Holds no
   rail credentials, no approval keys, no anchor key, no confirmation key.
2. **Approvers** — sign approvals on their own devices (Ed25519 seed
   preferred; HMAC only in HSM/KMS custody, because HMAC is symmetric and
   a verifier holding the key could forge). Approver UI shows ground-truth
   payee/amount from the proposal record, never agent-authored text.
3. **Execution service** (`execution_service.py` reference) — separate
   deployment, holds rail/provider credentials and the confirmation
   signing key. Submits only `authorized` proposals with deterministic
   provider idempotency keys; advances state only from authenticated
   provider events. Cannot authorize, approve, or change budgets.
4. **Anchor service** (`anchor_service.py`) — separate deployment, holds
   the anchor signing key/seed, reads the durable store read-only, signs
   count + head hash on a schedule. The agent surface never hands back an
   anchor; reconciliation trusts only signed anchors from registered
   anchor sources, bound to source, key id, scheme, and deployment id.

Provider registry entries bind provider identity to permitted states, key
ids, and schemes. Rotate by registering a new key id, issuing under it,
then revoking the old; revoke immediately on suspected compromise
(`revoked_provider_key_ids`, `revoked_anchor_key_ids`, `revoked_key_ids`).

## Monitoring

- Reconciliation runs continuously against the provider statement with a
  fresh signed anchor; any unexplained break pages the operator. Zero
  unexplained is the only healthy state.
- Alert on: unknown-state entries approaching their resolution deadline,
  anchor age past its TTL, kill-switch activation, refused forged/replayed
  approvals or confirmations (attack signal), velocity/cumulative-cap
  refusals clustering on one payee.
- Audit chain verification against the latest signed anchor runs with
  every reconciliation; anchor mismatch is a stop-the-line incident.

## Incident response

1. **Suspected compromise / runaway agent:** operator kill switch first
   (pending refused, execution checked at submit). Then revoke the
   affected key ids. Then reconcile to the last signed anchor to bound
   what moved.
2. **Unknown outcomes:** never re-send the same fingerprint while
   `unknown_needs_reconciliation` is open (the core refuses). Operator
   resolves with the provider, then an authenticated confirmation closes
   the state. Owner and deadline are recorded on the entry.
3. **Anchor mismatch / truncation:** stop submissions, preserve the store
   and anchor files byte-for-byte, compare against the anchor service's
   records, treat as potential tamper until explained.
4. **Provider disconnect:** submissions pause; authorized proposals wait;
   reconciliation names every missing row. No state is assumed.

## Rollback

- Code rollback: redeploy the previous tagged version; the durable store
  format is additive, and pending/kill/nonce/audit state restores across
  restart. Verify with the test suite for that version before reopening.
- Configuration rollback: registries and key ids are configuration;
  reverting a registry entry must never un-revoke a compromised key.
- A rollback never rewrites audit history. Corrections are new entries
  and explicit reversal states, never edits.

## Key custody

- Ed25519 seeds and HMAC keys live in HSM/KMS or equivalent custody, one
  identity per service, never in code, never in the agent's environment.
- Rotation cadence and revocation drills are scheduled; a revoked key id
  is refused even if its signatures verify.
- Pure-Python Ed25519 in this reference is correct but slow and
  unaudited; production uses a vetted library or HSM signing.

## Continuous reconciliation schedule

- Anchor service runs on a schedule (hourly is a sane default; anchor
  TTL must exceed the interval): signs the store head and appends to
  the durable monotonic anchor history. A rollback or fork refusal is
  a stop-the-line incident.
- Reconciliation runs after every anchor and on every provider
  statement cut, always with the latest signed anchor. Anchorless
  reconciliation fails closed in the core (v0.3.2); there is no clean
  result without one.
- Daily: verify the anchor history chain and monotonic counts
  (`AnchorService.verify_history`), review unknown-state entries
  against their resolution deadlines, and confirm zero unexplained
  breaks. Weekly: kill-switch and unknown-state drills in sandbox,
  key-rotation/revocation drill, restore-from-store drill.

## On-call and incident contacts (operator fills before launch)

- Primary operator: [name / phone / email]
- Secondary operator: [name / phone / email]
- Approver on call: [name / contact]
- Execution-service owner: [name / contact]
- Anchor-service owner: [name / contact]
- Provider support escalation: [provider / ticket path / phone]
- Counsel (regulatory/liability): [name / contact]
- Incident channel: [where pages land; who can declare stop-the-line]

A deployment with these placeholders unfilled is not launch-ready.

## v0.3.5 operations (local)

- **Anchor checkpoint retention.** The signed latest checkpoint lives
  in its own file (`ANCHOR_CHECKPOINT_PATH`, default
  `<history>.checkpoint.json`) and must be retained separately from
  the history file (different volume/backup set). A checkpoint/history
  mismatch, missing checkpoint over nonempty history, or sequence gap
  is a stop-the-line incident: do not append, preserve both files.
- **Execution claim leases.** A claim stuck in `submitting` blocks
  recovery until its lease expires (`submission_lease_seconds`,
  default 300); after expiry recovery reuses the same provider
  idempotency key. `uncertain` claims mean the provider may have
  executed: reconcile against the provider before any manual retry.
- **Reservation reaper.** Run `reap_expired_reservations()` on a
  schedule when a TTL is configured. Submitted and submission-started
  reservations are never reaped; a reaped key is dead forever.
- **Finality handling.** Treat provisional settlement as returnable:
  do not release goods/funds against `provisional_spent`; only
  `final_spent` is rail-final. A `returned` reversal after final
  settlement is a named break requiring operator review.
- **Clock skew.** Keep NTP healthy; `clock_skew_seconds` (default 300)
  is tolerance, not a substitute for synchronized clocks. Skew beyond
  tolerance refuses approvals/confirmations/anchors by design.
