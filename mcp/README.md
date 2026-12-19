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
- `authorize` decides a proposed spend, records the decision in the
  audit log, and spends budget if allowed. Duplicate idempotency keys
  are refused.
- `record_decision` appends an operator decision to the audit log.
- `audit_log` reads the hash-chained log, verifies the chain, and
  reports spent, remaining budget, and recorded toll.
- `kill_switch` stops everything at once. All later proposals are
  refused.

## Library usage

```python
import time
from agent_controls_kit import AgentAuthorization

auth = AgentAuthorization(
    agent_id="my-agent",
    budget_total=10_000,
    per_transaction_cap=1_000,
    expires_at=time.time() + 30 * 86400,
    allowed_purposes=frozenset({"operations"}),
    human_approval_threshold=500,
    collective_approval_threshold=5_000,
)

decision = auth.propose(
    idempotency_key="invoice-001",
    amount=250,
    purpose="operations",
)
print(decision)  # {"allowed": True, "reason": "allowed", "toll": 3.75}
print(auth.log.verify())  # True
```

## License

Apache 2.0. Author: Johnathon Lewis Vasquez-Berg.

A commercial license for the full pipeline, controls plus reconciliation
plus evidence records plus toll design, is available from the author.
