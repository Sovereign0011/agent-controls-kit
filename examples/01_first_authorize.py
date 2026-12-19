"""Five-minute example: check, authorize, audit. Moves no money.

Run from the repository root:  python3 examples/01_first_authorize.py
Or after `pip install ./mcp`, from anywhere.
"""
import time
try:
    from agent_controls_kit.agent_controls import AgentAuthorization
except ImportError:
    import os, sys
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
    from agent_controls import AgentAuthorization

auth = AgentAuthorization(
    agent_id="demo-agent", budget_total="10000", per_transaction_cap="1000",
    expires_at=time.time() + 3600, allowed_purposes=frozenset({"operations"}),
    human_approval_threshold="500", collective_approval_threshold="5000")

print("check  $100 operations:", auth.preview(
    amount="100", purpose="operations", payee="vendor")["allowed"])
print("check  $100 gambling:  ", auth.preview(
    amount="100", purpose="gambling", payee="vendor")["allowed"],
    "(purpose lock)")
decision = auth.propose(idempotency_key="demo-1", amount="100",
                        purpose="operations", payee="vendor")
print("authorize demo-1:      ", decision["allowed"], decision["state"])
print("duplicate demo-1:      ", auth.propose(
    idempotency_key="demo-1", amount="100", purpose="operations",
    payee="vendor")["allowed"], "(idempotency)")
print("spent (settled only):  ", auth.spent)
print("committed:             ", auth.committed)
print("audit chain valid:     ", auth.log.verify(),
      f"({len(auth.log.entries)} entries)")
