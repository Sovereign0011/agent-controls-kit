# Agent Controls Kit

<!-- mcp-name: io.github.Sovereign0011/agent-controls -->

A small, dependency-free reference implementation of the controls an AI
agent should operate under before it is allowed to move money, with an
MCP server so any Model Context Protocol client can ask, before a spend,
whether the spend is allowed, and receive a recorded decision.

Agents are beginning to hold accounts, place trades, and pay for
services. Banks are drawing liability lines that place responsibility
for an agent's actions on the human account holder. This kit is the
control shape that makes that responsibility safe to carry: bounded,
purpose-locked, human-approved, and recorded so the record can be
checked later.

This code moves no money. It decides whether a proposed action is
allowed, and it writes every decision to an append-only, hash-chained
audit log.

Review history, precisely: ChatGPT read the published commits and
source in its passes. Claude could not fetch the repository in passes
1-3 (rate-limited) and reviewed the authors' descriptions; in its
fourth and final pass it read the README and file list. The Claude
thread is closed at four passes; the ChatGPT loop is continuing.
Neither is independent human assurance. See REVIEWS.md, COVERAGE.md,
and INDEPENDENT_REVIEW.md.

## The controls

- **Agent identity.** Every authorization names the agent it belongs to.
- **Total budget.** The agent can never spend past its budget.
- **Per-transaction cap.** No single spend can exceed the cap.
- **Expiry.** The authorization ends at a named time.
- **Purpose lock.** Funds may only be spent for named purposes.
- **Human approval.** Above a threshold, a human must approve.
- **Collective approval.** At a high threshold, a second, collective
  approval is required.
- **Kill switch.** Everything stops at once.
- **Hash-chained audit log.** Append-only; tampering breaks the chain.
- **Duplicate refusal.** Idempotency keys refuse resubmission.
- **Toll accounting.** A percentage toll is recorded on each billable
  event. In this reference implementation it is recorded, never collected.

## MCP usage

Install and run the server over stdio:

```sh
pip install agent-controls-kit
agent-controls-mcp
```

Or run it without installing, through uvx:

```sh
uvx agent-controls-kit
```

Configure the authorization through environment variables set by the
operator who launches the server, never by the agent calling the tools:

```json
{
  "mcpServers": {
    "agent-controls": {
      "command": "uvx",
      "args": ["agent-controls-kit"],
      "env": {
        "AGENT_CONTROLS_AGENT_ID": "my-agent",
        "AGENT_CONTROLS_BUDGET_TOTAL": "10000",
        "AGENT_CONTROLS_PER_TRANSACTION_CAP": "1000",
        "AGENT_CONTROLS_ALLOWED_PURPOSES": "operations,hosting",
        "AGENT_CONTROLS_HUMAN_APPROVAL_THRESHOLD": "500",
        "AGENT_CONTROLS_COLLECTIVE_APPROVAL_THRESHOLD": "5000"
      }
    }
  }
}
```

### Tools

- `check_spend` previews a proposed spend. It records nothing and
  spends nothing.
- `authorize` decides a proposed spend and records the decision in the
  audit log. Authorization commits budget; it is not execution, and the
  agent cannot advance execution state. Duplicate idempotency keys are
  refused.
- `reconcile` compares the journal against an external statement and
  names every break. An external anchor is required; anchorless
  internal-only verification is refused.
- `audit_log` reads the hash-chained log, verifies the chain, and
  reports spent, remaining budget, and recorded toll.

Execution authority, operator decisions, and the kill switch are not
agent-facing tools. They belong to the operator and a separate
execution service (see the reference deployment below).

## Library usage

```python
import time
from decimal import Decimal
from agent_controls_kit import AgentAuthorization

# Money is Decimal. Pass Decimal or string amounts, never float.
auth = AgentAuthorization(
    agent_id="my-agent",
    budget_total=Decimal("10000.00"),
    per_transaction_cap=Decimal("1000.00"),
    expires_at=time.time() + 30 * 86400,
    allowed_purposes=frozenset({"operations"}),
    human_approval_threshold=Decimal("500.00"),
    collective_approval_threshold=Decimal("5000.00"),
)

decision = auth.propose(
    idempotency_key="invoice-001",
    amount=Decimal("250.00"),
    purpose="operations",
)
print(decision)  # allowed, state "authorized", toll Decimal("3.75")
print(auth.log.verify())  # True
```

## License

Apache 2.0. Author: Johnathon Lewis Vasquez-Berg.

A commercial license for the full pipeline, controls plus reconciliation
plus evidence records plus toll design, is available from the author.

## v0.2.1 hardening (MCP server included)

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
  before real money. Pass-by-pass verdicts: REVIEWS.md. Coverage:
  COVERAGE.md.
