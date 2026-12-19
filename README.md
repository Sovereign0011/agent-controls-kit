# Agent Controls Kit

Version 0.2.0. Hardened from independent AI collaboration review (ChatGPT + Claude, Dec 2026).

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
```

The tests cover each control: allowed spends, duplicate refusal, the
purpose lock, the cap, human and collective approval, the budget wall,
expiry, the kill switch, and tamper detection in the audit log.

## Use it

```python
import time
from agent_controls import AgentAuthorization

auth = AgentAuthorization(
    agent_id="agent-1",
    budget_total=10_000.0,
    per_transaction_cap=2_500.0,
    expires_at=time.time() + 3600,
    allowed_purposes=frozenset({"housing", "vehicle", "operations"}),
    human_approval_threshold=1_000.0,
    collective_approval_threshold=100_000.0,
)

decision = auth.propose(
    idempotency_key="order-123",
    amount=500.0,
    purpose="housing",
)
print(decision)          # {'allowed': True, 'reason': 'allowed', 'toll': 7.5}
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
