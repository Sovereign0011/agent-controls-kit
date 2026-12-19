# Agent Controls Kit

Version 0.3.4. AI collaboration review history (Dec 2026), precisely:
ChatGPT read the published commits and source in its passes. Claude
could not fetch the repository in passes 1-3 (rate-limited) and reviewed
the authors' descriptions of each version; in its fourth and final pass
it read the README and file list. The Claude thread is closed at four
passes; the ChatGPT review loop is continuing. Neither review is
independent human assurance. See REVIEWS.md for pass-by-pass verdicts
and INDEPENDENT_REVIEW.md for the remaining adoption gate.

A small, dependency-free reference implementation of the controls an AI
agent should operate under before it is allowed to move money.

Agents are beginning to hold accounts, place trades, and pay for services.
Banks are drawing liability lines that place responsibility for an agent's
actions on the human account holder. This kit is the control shape that
makes that responsibility safe to carry: bounded, purpose-locked,
human-approved, and recorded so the record can be checked later.

This code moves no money. It decides whether a proposed action is
allowed, and it writes every decision to an append-only, hash-chained
audit log.

**New here? Start with [QUICKSTART.md](QUICKSTART.md)** — five minutes
to your first check / authorize / audit, runnable examples in
`examples/`, install with `pip install ./mcp`. Open core is Apache
2.0 free; the full pipeline and support are commercial
([LICENSING.md](LICENSING.md), [SUPPORT.md](SUPPORT.md) — direct
support/license inquiries on Cash App **$jonVASQUEZberg**, note field
for license/support; a payment alone does not grant a commercial
license until a written agreement is signed).

## The controls

- **Agent identity.** Every authorization names the agent it belongs to.
- **Total budget.** The agent can never spend past its budget.
- **Per-transaction cap.** No single spend can exceed the cap.
- **Expiry.** The authorization stops working at a set time.
- **Purpose lock.** Funds may only be spent for named purposes.
- **Human approval threshold.** Above a set amount, a human must approve.
- **Collective approval threshold.** At a high amount, a second,
  collective approval is required even when a human has approved.
- **Kill switch.** One call stops everything at once.
- **Duplicate refusal.** A repeated submission with the same idempotency
  key is refused, so a retry can never spend twice.
- **Toll accounting.** A percentage toll is recorded on each billable
  event. In this reference implementation the toll is recorded, never
  collected, so the accounting is visible before any collection exists.
- **Append-only audit log.** Every proposal, allowed or refused, is
  written to a hash-chained log. Entries are never edited; tampering with
  any entry breaks the chain and is detected by `verify()`.

## Run the tests

No dependencies. Python 3.10 or newer.

```bash
python3 test_agent_controls.py
python3 mcp/test_mcp_server.py
python3 reproduce.py
```

The tests cover each control: allowed spends, duplicate refusal, the
purpose lock, the cap, human and collective approval, the budget wall,
expiry, the kill switch, and tamper detection in the audit log.

## Use it

```python
import time
from decimal import Decimal
from agent_controls import AgentAuthorization

# Money is Decimal. Pass Decimal or string amounts, never float:
# binary floats cannot represent cents exactly.
auth = AgentAuthorization(
    agent_id="agent-1",
    budget_total=Decimal("10000.00"),
    per_transaction_cap=Decimal("2500.00"),
    expires_at=time.time() + 3600,
    allowed_purposes=frozenset({"housing", "vehicle", "operations"}),
    human_approval_threshold=Decimal("1000.00"),
    collective_approval_threshold=Decimal("100000.00"),
)

decision = auth.propose(
    idempotency_key="order-123",
    amount=Decimal("500.00"),
    purpose="housing",
)
print(decision)  # authorized; execution states advance separately
print(auth.log.verify()) # True
```

## Why this exists

The control shape in this kit is the shape now appearing across
agentic-finance systems: bounded budgets, per-payment caps, expiry,
isolated funds, human approval before execution, automatic suspension,
and a record that proves what was authorized. It is published small and
readable on purpose, so any builder can run it, test it, and build on it.

Author: Johnathon Lewis Vasquez-Berg.

## v0.2.0 hardening

- **Signed identity-bound approvals.** Caller-supplied approval booleans no
  longer count. Approvals are HMAC-signed records (`issue_approval`) carrying
  approver identity, role, exact amount, payee, purpose, issue and expiry
  time, verified against an operator-held key (constructor or
  `AGENT_CONTROLS_APPROVAL_KEY` environment variable, never in code). A
  recipient or amount change after approval invalidates it, and a purpose
  string alone is insufficient above threshold: exact payee is required.
- **Append-only audit.** Entries are exposed read-only as copies, there is
  no mutation API, and `export_anchor()` gives a count + head hash to anchor
  externally so truncation or deletion is detected by `verify(anchor)`.
- **Idempotency reserved at proposal.** Keys are reserved before success,
  with named states (reserved/pending/executed/refused/killed_pending), and
  an optional persisted store (`idempotency_store_path`) survives restart.
- **Concurrency.** Budget check-and-reserve is atomic under a lock;
  simultaneous requests cannot overspend.
- **Decimal money.** Amounts are `Decimal`; NaN, infinity, negative, zero,
  and sub-cent precision are refused.
- **Reconciliation.** `reconcile(statement)` compares the journal against
  external statement entries and names every break; zero unexplained means
  exact agreement.
- **Kill switch covers pending.** In-flight/queued proposals are refused
  after a kill, immediately.
- **Adversarial tests.** Forged approval, recipient change, prompt-injection
  purpose, simultaneous over-budget, retry storm, restart between
  authorization and execution, provider-disconnect reconciliation, and log
  tampering/deletion are all covered in `test_agent_controls.py`.

## v0.2.1 hardening

Second collaboration pass (ChatGPT + Claude) applied:

- **Recovery correctness.** With `store_path` set, pending reservations,
  kill-switch state, consumed approval nonces, toll record, and audit
  history persist and restore across restart; pending amounts count
  against remaining budget after recovery.
- **Execution-state separation.** `propose()` authorizes by default;
  authorization is not execution. States are distinct: authorized,
  submitted, accepted, settled, reversed, failed, and
  unknown_needs_reconciliation (provider timeouts never assume success
  or failure). `spent` counts settled only; `committed` counts every
  active state.
- **Approval provenance binding.** Signed approvals bind agent identity,
  unique request id, scope, and transaction fingerprint; nonces are
  consumed once (replay refused, even after restart), `issued_at` is
  validated, and approver roles are checked against an operator registry.
- **Asymmetric option.** Ed25519 approvals (`issue_approval_ed25519`,
  approver holds the private seed, wrapper holds only the public key)
  beside HMAC, which now supports key rotation by key id and revocation.
  HMAC remains symmetric: see THREAT_MODEL.md for custody guidance.
- **Below-threshold exposure.** Cumulative-per-payee cap and velocity
  limit against splitting, payee allowlist, and first-time-payee
  escalation to human approval at any amount.
- **Durable integrity.** External anchors are enforced in `verify()` and
  `reconcile()`; `write_anchor()`/`anchor_due()` support scheduled
  anchoring; log entries are written before execution state advances.
- **Fuller reconciliation.** Currency, account, provider id, settlement
  state, duplicate statement rows, partial settlements, fees, and
  completeness (expected count/total, period) all name breaks.
- **Cross-process safety.** The durable store is file-locked with
  reload-before-write, so two processes sharing one store cannot
  overspend. Crash/restart and cross-process tests included.
- **MCP parity.** The MCP schema advertises signed approvals and payee
  (no boolean approvals anywhere), environment config carries the
  approval key and store path, `check_spend` runs the core rules, and
  `reconcile` exposes reconciliation (superseded in v0.3.0:
  execution authority removed from the agent surface).
- **Threat model and disclosure.** See THREAT_MODEL.md and SECURITY.md.

## Reference deployment (the choke point)

The controls only bite if the wrapper is the sole path to money:

1. The agent can call only the MCP tools (or the library API). It holds
   no rail credentials, no approval keys, and no direct network route
   to the bank or payment provider.
2. A separate execution service, holding rail credentials in HSM/KMS
   custody, submits only proposals in state `authorized`, then advances
   submitted/accepted/settled from provider confirmations.
3. Approvers sign on their own devices (Ed25519 seed or HMAC key in
   custody); the approver UI shows ground-truth payee and amount from
   the proposal record, never agent-authored text.
4. The store and the external anchor live on independent storage; the
   anchor is written on a schedule and checked in reconciliation.
5. Reconciliation runs continuously against the provider statement with
   alerting on any unexplained break; the kill switch is drilled.

## v0.3.0 hardening (fourth Claude pass; ChatGPT loop continuing)

- **Execution authority separated from the agent.** `execute_pending`
  is removed from the agent-facing MCP surface, along with
  `record_decision` and `kill_switch`: the agent can only propose,
  check, audit, and reconcile-read. Execution state advances in the
  core only on a signed `ProviderConfirmation` from an
  operator-registered provider/execution-service identity, bound to
  request, amount, currency, account, provider transaction id, and new
  state, with a one-time nonce. Forged, unregistered, replayed, or
  agent-supplied state changes are refused; the agent cannot certify
  its own outcome.
- **Anchor required.** MCP `reconcile` refuses anchorless
  internal-only verification. Reconciliation compares statement
  provider id against the journal provider id, and a statement fee
  with no journal fee is a named break, never skipped.
- **Unknown-state guard.** While `unknown_needs_reconciliation` is open
  for a fingerprint, a re-send of the same fingerprint is refused
  until an authenticated confirmation resolves it. Resolution owner
  (operator) and deadline are recorded on the entry.
- **Canonical encoding strictness.** Signatures and fingerprints must
  be exact-length lowercase hex, amounts canonical decimal, Ed25519
  points canonically encoded and in-subgroup, malleable S+L refused.
  The transaction fingerprint binds currency and account as well as
  agent, request, amount, payee, purpose, and scope.
- **Independent review pending.** See INDEPENDENT_REVIEW.md. AI
  collaboration review is not independent assurance; independent
  security review and a sandbox-rail pilot remain the adoption gate
  before real money. Pass-by-pass reviewer verdicts: REVIEWS.md.
  Test coverage, honestly measured: COVERAGE.md (75 core checks and
  25 MCP checks passing twice shows stability, not coverage).

## v0.3.1 hardening (ChatGPT pass 4: 88/100, A- design maturity)

ChatGPT's fourth pass inspected commit `35a65b96`, rated design maturity
88/100 (A-), and ordered the road to live capability: (1) anchor trust
boundary — release blocker; (2) separate execution service; (3) provider
identity/key custody binding; (4) independent review; (5) sandbox-rail
pilot; (6) operational/legal readiness; (7) restricted live pilot.
v0.3.1 addresses 1-3 in code, 5 as a simulated-provider harness, and 6
as draft documents. Items 4 and 7 remain external gates, stated plainly:
no independent review has happened and no live pilot is claimed.

- **Anchor trust boundary.** An anchor read from the agent's own
  `audit_log` and handed back to `reconcile` would self-validate the
  same journal. Now `reconcile` accepts only a `SignedAnchor` signed by
  an operator-registered, separately controlled anchor source
  (`anchor_service.py`, own credentials, read-only store access),
  verified against registry binding of source, key id, scheme, and
  deployment id. Unsigned, self-supplied, unregistered, revoked-key, or
  expired anchors are refused, and `audit_log` no longer hands back an
  anchor at all.
- **Execution service reference** (`execution_service.py`). Isolated
  credentials; submits only `authorized` proposals with deterministic
  provider idempotency keys; duplicate submission refused before the
  provider is touched twice; state advances only from authenticated
  provider events turned into signed confirmations; forged/replayed
  events refused.
- **Provider identity binding.** Registry entries bind provider identity
  to permitted states, key ids, and schemes, with rotation/revocation.
  Provider transaction id and provider identity are immutable once set:
  a successive confirmation cannot replace them. HMAC remains symmetric
  (a verifier holding the key could forge) — prefer Ed25519 or HSM/KMS
  custody, per RUNBOOKS.md.
- **Sandbox-rail pilot harness** (`sandbox_pilot.py`, PILOT_REPORT.md).
  Simulated provider: success, failure, reversal, timeout to unknown to
  authenticated resolution, net-of-fee settlement, independent
  (simulated-provider) statement, signed-anchor reconciliation with
  zero unexplained breaks, kill/unknown drills. Honest boundary: no real
  rail, no real funds; a real sandbox-rail pilot remains an external
  gate.
- **Operational/legal readiness drafts.** RUNBOOKS.md (separation of
  duties, monitoring, incident response, rollback, key custody) and
  REGULATORY.md (mapping draft for attorney review, not legal advice).

## v0.3.2-v0.3.4: adoption-gate blockers + ChatGPT pass 5 (90/100)

ChatGPT's fifth pass reviewed commit `0c1e3885` and provisionally
rated the kit 90/100 (A-), up from 88, with three code findings. This
build closes all three, plus the code-addressable parts of Claude's
final adoption-gate blockers. What remains external is named plainly
below and in INDEPENDENT_REVIEW.md.

- **v0.3.2 anchor enforcement.** Core `reconcile()` now fails closed on
  every path: missing, unsigned, unregistered, revoked, expired, or
  mismatched anchors are named breaks, so a direct core call can never
  return a clean reconciliation without a signed anchor from a
  registered, separately controlled anchor source. Direct-core tests
  included.
- **v0.3.3 durable anchoring.** The anchor service appends every anchor
  to a durable, hash-chained, append-only anchor history with monotonic
  count enforcement: rollback (lower count) and fork (same count,
  different head) are refused, re-append is idempotent, and deleting
  or rewriting history breaks verification. Asymmetric Ed25519 signing
  is the default; the CLI refuses HMAC unless the operator explicitly
  accepts symmetric custody.
- **v0.3.4 crash-safe execution.** Submission reservations are durable
  (file-locked, fsynced) BEFORE the provider is touched; recovery
  re-submits the same provider idempotency key so the provider
  executes once. Provider events are journaled durably before the core
  transition and recovered by replay after a crash; event nonces
  survive restart; `issued_at` freshness is enforced (stale and
  future events refused). Crash-boundary tests included.
- **Vetted Ed25519 path.** `pip install "./mcp[crypto]"` installs
  PyNaCl; `cryptography` is also supported. Backend selection:
  `AGENT_CONTROLS_ED25519_BACKEND=vetted|pure|auto` (default auto:
  vetted when installed, otherwise the built-in pure-Python fallback,
  clearly labeled). Strict canonical checks run before either backend
  verifies. `ed25519_backend_name()` reports what is actually running.
- **Fuzz/property tests** (`test_fuzz_properties.py`, seeded):
  malformed money never accepted, fingerprint binds every material
  field, mutated approvals/signatures never validate, budget invariant
  under random proposal streams, unsigned transitions always refused.
- **30-day pilot evidence** (PILOT_EVIDENCE_LOG.md): 150 simulated
  proposals over 30 simulated days, continuous reconciliation, zero
  unexplained breaks, monotonic anchor history. Simulated boundary
  stated in the log; non-author reporting remains external.
- **Deployment evidence** (DEPLOYMENT_EVIDENCE.md,
  `deployment_check.py`): agent MCP, execution service, and anchor
  service stood up as three separate processes with separate
  credentials; the agent process environment was inspected live and
  holds none of the other services' keys.
- **Review-ready package.** RELEASE_MANIFEST.json pins sha256 hashes of
  every release file; `python3 reproduce.py` is the auditor one-command
  reproduction (suites + manifest verification, `--full` adds fuzz and
  the 30-day pilot). Engaging an independent reviewer remains the
  external step (INDEPENDENT_REVIEW.md).
- **Public usability.** QUICKSTART.md, runnable `examples/`, package
  install from `./mcp`, LICENSING.md, SUPPORT.md, RELEASE_NOTES.md.

Still external, not claimed: independent human security review, a real
sandbox-rail pilot reported by non-authors over weeks, HSM/KMS custody,
and a restricted live pilot. See INDEPENDENT_REVIEW.md.
