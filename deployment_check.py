"""Reference deployment evidence: three separate processes, three
credential sets, one shared durable store. No real funds, test keys
labeled non-secrets.

Stands up on this machine:
1. Agent process — the MCP server (stdio JSON-RPC) with only agent
   configuration. Its environment contains no execution-service key,
   no anchor seed, no provider event key. Its tool list has no
   execution authority.
2. Execution-service process — separate env holding the confirmation
   key + provider event key; submits the agent's authorized proposal
   to a simulated provider and advances state on the authenticated
   event. Durable execution state (crash-safe reservations).
3. Anchor-service process — separate env holding only the Ed25519
   anchor seed; signs the store head and appends to the durable
   monotonic anchor history.

Then the agent reconciles against the signed anchor + statement.
Credential isolation is demonstrated, not asserted: the agent process
environment is inspected and shown to lack the other services' keys,
and the agent surface cannot transition state.

Run: python3 deployment_check.py   (writes DEPLOYMENT_EVIDENCE.md)
"""
from __future__ import annotations
import json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from agent_controls import ed25519_public_key  # noqa: E402

# Test-only credentials, labeled non-secrets. Real deployments hold
# these in HSM/KMS custody, one identity per service (RUNBOOKS.md).
CONFIRM_KEY = "deploy-confirmation-test-key-not-a-secret"
EVENT_KEY = "deploy-provider-event-test-key-not-a-secret"
ANCHOR_SEED = bytes(range(96, 128))

EXEC_WORKER = r"""
import json, os, sys
sys.path.insert(0, os.environ["KIT_DIR"])
from agent_controls import AgentAuthorization
from execution_service import ExecutionService, sign_provider_event

class SimulatedProvider:
    def __init__(self): self._by_idem = {}
    def submit(self, idem, *, request_id, amount, currency, account_id, payee):
        if idem in self._by_idem: return self._by_idem[idem]
        ev = sign_provider_event(
            {"provider_id": "exec-service", "request_id": request_id,
             "provider_transaction_id": f"prov-{request_id}",
             "new_state": "submitted", "amount": amount,
             "currency": currency, "account_id": account_id, "fee": ""},
            key=os.environ["EXEC_EVENT_KEY"].encode())
        self._by_idem[idem] = ev
        return ev

auth = AgentAuthorization(
    agent_id="deploy-agent", budget_total="10000", per_transaction_cap="1000",
    expires_at=4102444800, allowed_purposes=frozenset({"operations"}),
    human_approval_threshold="100000", collective_approval_threshold="1000000",
    store_path=os.environ["STORE_PATH"],
    provider_registry={"exec-service": {
        "states": ["submitted", "accepted", "settled", "reversed",
                   "failed", "unknown_needs_reconciliation"],
        "key_ids": ["exec-2026"], "schemes": ["hmac-sha256"]}},
    provider_keys={"exec-2026": os.environ["EXEC_CONFIRM_KEY"].encode()})
svc = ExecutionService(auth, SimulatedProvider(), provider_id="exec-service",
    confirmation_key=os.environ["EXEC_CONFIRM_KEY"].encode(),
    confirmation_key_id="exec-2026",
    provider_event_key=os.environ["EXEC_EVENT_KEY"].encode(),
    state_path=os.environ["EXEC_STATE_PATH"])
result = svc.submit_authorized("deploy-1")
print(json.dumps({"submit": result,
                  "reservation": svc.recover("deploy-1")}, default=str))
"""


def rpc(proc, msg):
    proc.stdin.write(json.dumps(msg) + "\n"); proc.stdin.flush()
    if msg.get("method", "").startswith("notifications/"):
        return None
    return json.loads(proc.stdout.readline())


def tool(proc, name, args, msg_id):
    resp = rpc(proc, {"jsonrpc": "2.0", "id": msg_id, "method": "tools/call",
                      "params": {"name": name, "arguments": args}})
    return json.loads(resp["result"]["content"][0]["text"])


def main():
    work = tempfile.mkdtemp(prefix="agent-controls-deploy-")
    store = os.path.join(work, "store.json")
    anchor_out = os.path.join(work, "anchor.json")
    history = os.path.join(work, "anchor-history.jsonl")
    exec_state = os.path.join(work, "exec-state.json")
    results = []
    def record(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail else ""))
        assert ok, name

    base_env = {"PATH": os.environ.get("PATH", ""), "HOME": work,
                "PYTHONPATH": os.path.join(HERE, "mcp", "src")}
    agent_env = {**base_env,
        "AGENT_CONTROLS_AGENT_ID": "deploy-agent",
        "AGENT_CONTROLS_BUDGET_TOTAL": "10000",
        "AGENT_CONTROLS_PER_TRANSACTION_CAP": "1000",
        "AGENT_CONTROLS_ALLOWED_PURPOSES": "operations",
        "AGENT_CONTROLS_HUMAN_APPROVAL_THRESHOLD": "100000",
        "AGENT_CONTROLS_COLLECTIVE_APPROVAL_THRESHOLD": "1000000",
        "AGENT_CONTROLS_STORE_PATH": store,
        "AGENT_CONTROLS_ANCHOR_REGISTRY": json.dumps(
            {"anchor-1": {"key_ids": ["anchor-2026"],
                          "schemes": ["ed25519"],
                          "deployment_id": "deploy-1"}}),
        "AGENT_CONTROLS_ANCHOR_PUBLIC_KEYS": json.dumps(
            {"anchor-1": ed25519_public_key(ANCHOR_SEED).hex()})}
    agent = subprocess.Popen(
        [sys.executable, "-m", "agent_controls_kit.server"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        env=agent_env, cwd=work)
    try:
        init = rpc(agent, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                           "params": {"protocolVersion": "2025-06-18"}})
        record("agent MCP process up",
               init["result"]["serverInfo"]["name"] == "agent-controls")
        tools = rpc(agent, {"jsonrpc": "2.0", "id": 2,
                            "method": "tools/list"})["result"]["tools"]
        names = [t["name"] for t in tools]
        record("agent surface has no execution authority",
               names == ["check_spend", "authorize", "reconcile", "audit_log"],
               ", ".join(names))
        # Credential isolation, inspected from the live agent process.
        with open(f"/proc/{agent.pid}/environ", "rb") as f:
            agent_environ = f.read().decode(errors="replace")
        record("agent process env holds no execution/anchor credentials",
               CONFIRM_KEY not in agent_environ
               and EVENT_KEY not in agent_environ
               and ANCHOR_SEED.hex() not in agent_environ)
        check = tool(agent, "check_spend",
                     {"amount": "100", "purpose": "operations",
                      "payee": "vendor"}, 3)
        record("agent check_spend previews", check.get("allowed") is True)
        authz = tool(agent, "authorize",
                     {"idempotency_key": "deploy-1", "amount": "100",
                      "purpose": "operations", "payee": "vendor"}, 4)
        record("agent authorize commits budget, executes nothing",
               authz.get("allowed") is True and float(authz.get("spent", "1")) == 0)
        # Execution service: separate process, separate credentials.
        exec_env = {**base_env, "KIT_DIR": HERE, "STORE_PATH": store,
                    "EXEC_STATE_PATH": exec_state,
                    "EXEC_CONFIRM_KEY": CONFIRM_KEY,
                    "EXEC_EVENT_KEY": EVENT_KEY}
        out = subprocess.run([sys.executable, "-c", EXEC_WORKER],
                             capture_output=True, text=True, env=exec_env,
                             cwd=work, timeout=120)
        assert out.returncode == 0, out.stderr
        exec_result = json.loads(out.stdout.strip().splitlines()[-1])
        record("execution-service process submitted authorized proposal",
               exec_result["submit"]["allowed"]
               and exec_result["reservation"]["status"] == "confirmed")
        # Anchor service: separate process, seed only in its env.
        anchor_env = {**base_env, "ANCHOR_SOURCE_ID": "anchor-1",
                      "ANCHOR_DEPLOYMENT_ID": "deploy-1",
                      "ANCHOR_KEY_ID": "anchor-2026",
                      "ANCHOR_ED25519_SEED_HEX": ANCHOR_SEED.hex(),
                      "ANCHOR_STORE_PATH": store,
                      "ANCHOR_OUT_PATH": anchor_out,
                      "ANCHOR_HISTORY_PATH": history}
        out = subprocess.run([sys.executable,
                              os.path.join(HERE, "anchor_service.py")],
                             capture_output=True, text=True, env=anchor_env,
                             cwd=work, timeout=120)
        assert out.returncode == 0, out.stderr
        anchor_result = json.loads(out.stdout.strip().splitlines()[-1])
        record("anchor-service process signed + history verified",
               anchor_result["scheme"] == "ed25519"
               and anchor_result["history_ok"], anchor_result["history"])
        with open(anchor_out) as f:
            anchor = json.load(f)
        stmt = [{"idempotency_key": "deploy-1", "amount": "100",
                 "currency": "USD", "account_id": "",
                 "provider_id": "prov-deploy-1", "state": "submitted"}]
        rec = tool(agent, "reconcile",
                   {"statement": stmt, "anchor": anchor,
                    "expected_count": 1, "expected_total": "100"}, 5)
        record("agent reconcile vs signed anchor: zero unexplained",
               rec.get("unexplained") == 0 and rec.get("anchor_trusted"))
        rec2 = tool(agent, "reconcile", {"statement": stmt}, 6)
        record("agent anchorless reconcile refused",
               rec2.get("allowed") is False)
        audit = tool(agent, "audit_log", {}, 7)
        record("agent audit chain valid, no anchor handed back",
               audit.get("chain_valid") is True and audit.get("anchor") is None)
    finally:
        agent.terminate()
        try:
            agent.wait(timeout=10)
        except subprocess.TimeoutExpired:
            agent.kill()

    lines = [
        "# Deployment evidence — reference deployment, three processes",
        "",
        "Dec 19, 2026. Harness: `deployment_check.py`. **Boundary,",
        "plainly:** stood up on one VM as three separate processes with",
        "separate environments/credentials and a simulated provider; no",
        "real funds, test keys labeled non-secrets. This demonstrates the",
        "credential-isolation shape; it is not a production deployment,",
        "not HSM/KMS custody, and not independent assurance.",
        "",
        "## Processes",
        "",
        "1. **Agent** — `python3 -m agent_controls_kit.server` (MCP stdio),",
        "   agent configuration only; environment inspected live and shown",
        "   to contain no execution-service key, provider event key, or",
        "   anchor seed. Tools: check_spend, authorize, reconcile,",
        "   audit_log — no execution authority, no kill switch.",
        "2. **Execution service** — separate process/env holding the",
        "   confirmation + provider-event keys; durable crash-safe",
        "   reservation state; submitted the authorized proposal to the",
        "   simulated provider and advanced state on the authenticated",
        "   event.",
        "3. **Anchor service** — `python3 anchor_service.py`, seed only in",
        "   its env; signed the store head (Ed25519) and appended to the",
        "   durable monotonic anchor history.",
        "",
        "## Results",
        "",
    ]
    lines += [f"- {'PASS' if ok else 'FAIL'} {name}"
              + (f" — {detail}" if detail else "")
              for name, ok, detail in results]
    lines += ["", f"{sum(ok for _, ok, _ in results)}/{len(results)} "
              "deployment checks passed.", ""]
    with open(os.path.join(HERE, "DEPLOYMENT_EVIDENCE.md"), "w") as f:
        f.write("\n".join(lines))
    print(f"\n{sum(ok for _, ok, _ in results)}/{len(results)} deployment "
          "checks passed; DEPLOYMENT_EVIDENCE.md written")


if __name__ == "__main__":
    main()
