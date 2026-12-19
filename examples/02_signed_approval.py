"""Signed human approval: above the threshold, a boolean never counts.
Only a signed record bound to the exact payee, amount, agent, and
request id does. The approval key here is a labeled test key; in a real
deployment the operator holds it outside the agent (RUNBOOKS.md).

Run: python3 examples/02_signed_approval.py
"""
import os, sys, time
try:
    from agent_controls_kit.agent_controls import (AgentAuthorization,
                                                   issue_approval)
except ImportError:
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
    from agent_controls import AgentAuthorization, issue_approval

OPERATOR_KEY = b"example-operator-test-key-not-a-secret"
auth = AgentAuthorization(
    agent_id="demo-agent", budget_total="10000", per_transaction_cap="5000",
    expires_at=time.time() + 3600, allowed_purposes=frozenset({"operations"}),
    human_approval_threshold="500", collective_approval_threshold="50000",
    approval_key=OPERATOR_KEY,
    approver_registry={"operator-1": ["human"]})

print("no approval:      ", auth.propose(
    idempotency_key="big-0", amount="1500", purpose="operations",
    payee="vendor")["reason"])
approval = issue_approval(OPERATOR_KEY, approver_id="operator-1",
                          role="human", amount="1500", payee="vendor",
                          purpose="operations", agent_id="demo-agent",
                          request_id="big-1")
print("signed approval:  ", auth.propose(
    idempotency_key="big-1", amount="1500", purpose="operations",
    payee="vendor", approvals=[approval])["allowed"])
print("replayed approval:", auth.propose(
    idempotency_key="big-2", amount="1500", purpose="operations",
    payee="vendor", approvals=[approval])["reason"])
