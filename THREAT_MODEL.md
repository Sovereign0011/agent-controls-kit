# Threat model

Scope: the Agent Controls Kit decides and records; it moves no money.
The execution service and the bank rail are separate systems. This model
states what the kit defends, what it assumes, and what remains the
operator's responsibility.

## Assets

Budget authority, approval integrity, the audit record, and the
distinction between authorized, submitted, accepted, settled, reversed,
failed, and unknown states.

## Adversaries and defenses

- **Compromised or prompt-injected agent.** Purpose lock, exact
  payee+amount binding in signed approvals, payee allowlist,
  first-time-payee escalation, cumulative-per-payee cap and velocity
  limit against splitting, per-transaction cap, total budget.
- **Forged or manufactured approval.** Approvals are signed records
  (HMAC with an operator-held key, or Ed25519 where the approver holds
  the private seed and the wrapper holds only the public key), bound to
  agent identity, unique request id, scope, and transaction fingerprint,
  consumed once, checked against an operator approver registry, with key
  rotation and revocation. Booleans never count.
- **Replay.** One-time nonce consumption persisted in the store;
  fingerprint covers the request id, so reuse on another request fails.
- **Retry storms and races.** Idempotency reserved at proposal time;
  atomic check-and-reserve under thread lock and, with a store path,
  cross-process file lock with reload-before-write.
- **Crash and restart.** Pending reservations, kill-switch state,
  consumed nonces, toll record, and audit history persist and restore;
  provider timeouts land in `unknown_needs_reconciliation`, never assumed
  success or failure.
- **Log tampering or truncation.** Append-only hash chain, read-only
  entry exposure, external anchor (`write_anchor` on a schedule) enforced
  in `verify(anchor)` and `reconcile(anchor=...)`. Log entries are
  written before execution state advances.
- **Approver rubber-stamping.** The signed record proves exactly what
  the approver saw (payee, amount, purpose); allowlists and first-time
  escalation reduce what needs judgment. Approver UI must show
  ground-truth payee/amount, never agent-authored summaries — that UI is
  the operator's, outside this kit.

## Assumptions and non-goals

- The choke point is a deployment property, not a library property: the
  wrapper must be the sole path to money and credentials, with network
  and credential isolation (see README reference deployment). If the
  agent holds rail credentials directly, these controls are advisory.
- HMAC is symmetric: whoever holds the verification key can forge.
  Prefer Ed25519 approvals, or keep the HMAC key in HSM/KMS custody,
  rotate by key id, and revoke compromised ids. The pure-Python Ed25519
  here is correct but slow; production should use a vetted library.
- A compromised host or operator is out of scope; the anchor only helps
  if it is stored independently and actually checked.
- Regulatory mapping (money transmission, rail rules, accounting
  standards), liability terms, and support terms are the deployer's,
  with counsel. The open core is Apache 2.0; the full pipeline behind it
  is licensed separately.

- **Agent certifying its own outcome.** Execution state advances only
  on a signed provider/execution-service confirmation bound to request,
  amount, currency, account, provider transaction id, and state, nonce
  one-time, provider registered by the operator. The agent-facing MCP
  surface has no execution, decision-recording, or kill-switch tool.
- **Unknown outcome re-send.** While an outcome is unknown, the same
  fingerprint cannot be re-sent; resolution is by authenticated
  confirmation, owner and deadline recorded.
- **Self-attestation.** No independent review has been performed; see
  INDEPENDENT_REVIEW.md. That review, plus a sandbox-rail pilot, is
  the remaining adoption gate.

## Anchor trust boundary (v0.3.1)

An anchor the agent can read from its own audit log and hand back to
reconciliation self-validates the same journal; it proves nothing.
Reconciliation therefore trusts only signed anchor records from an
operator-registered, separately controlled anchor service
(`anchor_service.py`: own credentials, read-only store access, source +
key id + scheme + deployment binding, rotation/revocation). Unsigned or
agent-supplied anchors are refused, and the agent-facing `audit_log`
tool returns no anchor. Residual risk: if the anchor service and the
journal store are compromised together, anchoring cannot help; that is
why they are separate deployments with separate credentials, and why
independent review remains an external gate.
