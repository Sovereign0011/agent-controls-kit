"""Protocol tests for the Agent Controls MCP server.

Runs the server as a subprocess over stdio, exactly as an MCP client
would, and checks initialize, tools/list, and tools/call for allowed,
refused, duplicate, and kill-switch decisions. Run: python3 test_mcp_server.py
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "src")

CHECKS = []


def check(name, condition):
    CHECKS.append((name, bool(condition)))
    print(("PASS " if condition else "FAIL ") + name)


def rpc(proc, msg_id, method, params=None):
    proc.stdin.write(
        json.dumps(
            {"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params or {}}
        )
        + "\n"
    )
    proc.stdin.flush()
    return json.loads(proc.stdout.readline())


def call_tool(proc, msg_id, name, arguments):
    response = rpc(proc, msg_id, "tools/call", {"name": name, "arguments": arguments})
    return response["result"]


def payload(result):
    return json.loads(result["content"][0]["text"])


def main():
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC
    env["AGENT_CONTROLS_BUDGET_TOTAL"] = "10000"
    env["AGENT_CONTROLS_PER_TRANSACTION_CAP"] = "1000"
    env["AGENT_CONTROLS_ALLOWED_PURPOSES"] = "operations"
    env["AGENT_CONTROLS_HUMAN_APPROVAL_THRESHOLD"] = "500"
    env["AGENT_CONTROLS_COLLECTIVE_APPROVAL_THRESHOLD"] = "5000"
    env["AGENT_CONTROLS_AGENT_ID"] = "mcp-agent"
    env["AGENT_CONTROLS_APPROVAL_KEY"] = "operator-test-key-not-a-secret"
    import tempfile
    store_path = os.path.join(tempfile.mkdtemp(), "store.json")
    env["AGENT_CONTROLS_STORE_PATH"] = store_path
    env["AGENT_CONTROLS_ANCHOR_REGISTRY"] = json.dumps(
        {"anchor-1": {"key_ids": ["anchor-2026"], "schemes": ["hmac-sha256"],
                      "deployment_id": "test-1"}})
    env["AGENT_CONTROLS_ANCHOR_KEYS"] = json.dumps(
        {"anchor-2026": "anchor-test-key-not-a-secret"})
    sys.path.insert(0, SRC)
    from dataclasses import asdict
    from agent_controls_kit.agent_controls import issue_approval, issue_signed_anchor
    def signed(req, amount, payee="vendor"):
        return asdict(issue_approval(b"operator-test-key-not-a-secret",
            approver_id="mai", role="human", amount=amount, payee=payee,
            purpose="operations", agent_id="mcp-agent", request_id=req))
    proc = subprocess.Popen(
        [sys.executable, "-m", "agent_controls_kit"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        init = rpc(
            proc,
            1,
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test-client", "version": "0.1.0"},
            },
        )
        check("initialize returns protocol version",
              init["result"]["protocolVersion"] == "2025-06-18")
        check("initialize names the server",
              init["result"]["serverInfo"]["name"] == "agent-controls")
        check("initialize declares tools capability",
              "tools" in init["result"]["capabilities"])

        proc.stdin.write(json.dumps(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        proc.stdin.flush()

        listed = rpc(proc, 2, "tools/list")
        names = [t["name"] for t in listed["result"]["tools"]]
        check("tools/list exposes only propose/check/audit/reconcile-read",
              names == ["check_spend", "authorize", "reconcile", "audit_log"])
        check("no execution authority on agent surface",
              "execute_pending" not in names and "kill_switch" not in names
              and "record_decision" not in names)
        schema_text = json.dumps(listed["result"]["tools"])
        check("no boolean approvals in any schema",
              "human_approved" not in schema_text
              and "collective_approved" not in schema_text)
        check("schema advertises signed approvals + payee",
              "approvals" in schema_text and "payee" in schema_text)
        check("every tool carries an input schema",
              all("inputSchema" in t for t in listed["result"]["tools"]))

        preview = payload(call_tool(proc, 3, "check_spend",
                                    {"amount": 250, "purpose": "operations"}))
        check("check_spend previews an allowed spend",
              preview["allowed"] is True and preview["preview"] is True)

        allowed = payload(call_tool(proc, 4, "authorize", {
            "idempotency_key": "invoice-001", "amount": 250,
            "purpose": "operations"}))
        check("authorize allows within controls",
              allowed["allowed"] is True and allowed["toll"] == "3.75")
        check("authorize commits budget, not execution",
              allowed["remaining_budget"] == "9750.00"
              and allowed["state"] == "authorized" and allowed["spent"] == "0")

        refused = payload(call_tool(proc, 5, "authorize", {
            "idempotency_key": "invoice-002", "amount": 250,
            "purpose": "gambling"}))
        check("authorize refuses a purpose outside the lock",
              refused["allowed"] is False and "purpose" in refused["reason"])

        needs_human = payload(call_tool(proc, 6, "authorize", {
            "idempotency_key": "invoice-003", "amount": 750,
            "purpose": "operations", "payee": "vendor",
            "human_approved": True}))
        check("boolean approval refused above threshold",
              needs_human["allowed"] is False
              and "human approval" in needs_human["reason"])
        preview_signed = payload(call_tool(proc, 60, "check_spend", {
            "idempotency_key": "invoice-004a", "amount": 750,
            "purpose": "operations", "payee": "vendor",
            "approvals": [signed("invoice-004a", "750")]}))
        check("check_spend same rules: signed approval previews allowed",
              preview_signed["allowed"] is True)
        signed_ok = payload(call_tool(proc, 61, "authorize", {
            "idempotency_key": "invoice-004a", "amount": 750,
            "purpose": "operations", "payee": "vendor",
            "approvals": [signed("invoice-004a", "750")]}))
        check("signed approval authorizes (preview consumed nothing)",
              signed_ok["allowed"] is True)
        replay = payload(call_tool(proc, 62, "authorize", {
            "idempotency_key": "invoice-004b", "amount": 750,
            "purpose": "operations", "payee": "vendor",
            "approvals": [signed("invoice-004a", "750")]}))
        check("approval replay refused", replay["allowed"] is False)
        certify = call_tool(proc, 63, "execute_pending", {
            "idempotency_key": "invoice-001", "state": "settled",
            "provider_id": "prov-1"})
        check("agent certifying own settlement refused (no such tool)",
              certify["isError"] is True)
        anchorless = payload(call_tool(proc, 64, "reconcile", {"statement": [
            {"idempotency_key": "invoice-001", "amount": "250",
             "state": "authorized"}]}))
        check("anchorless reconcile refused",
              anchorless.get("allowed") is False
              and "anchor" in anchorless.get("error", ""))
        log0 = payload(call_tool(proc, 65, "audit_log", {}))
        check("audit_log hands back no self-anchor", log0.get("anchor") is None)
        self_anchor = payload(call_tool(proc, 67, "reconcile", {
            "anchor": {"count": len(log0["entries"]),
                       "head_hash": log0["entries"][-1]["hash"]},
            "statement": []}))
        check("unsigned self-anchor refused via MCP",
              self_anchor.get("allowed") is False
              and "anchor" in self_anchor.get("error", ""))
        # Signed anchor from the separate anchor-service identity: the
        # test reads the durable store read-only, as anchor_service.py
        # would, and signs with a key the agent surface never holds.
        with open(store_path) as f:
            audit = json.load(f)["audit"]
        signed_anchor = asdict(issue_signed_anchor(
            b"anchor-test-key-not-a-secret", source_id="anchor-1",
            count=len(audit), head_hash=audit[-1]["hash"],
            key_id="anchor-2026", deployment_id="test-1"))
        rec = payload(call_tool(proc, 66, "reconcile", {
            "anchor": signed_anchor, "statement": [
            {"idempotency_key": "invoice-001", "amount": "250",
             "state": "authorized"},
            {"idempotency_key": "invoice-004a", "amount": "750",
             "state": "authorized"}]}))
        check("reconcile clean via MCP with signed anchor", rec["unexplained"] == 0 and rec["anchor_trusted"] is True
              and rec["matched"] == 2)

        duplicate = payload(call_tool(proc, 7, "authorize", {
            "idempotency_key": "invoice-001", "amount": 250,
            "purpose": "operations"}))
        check("authorize refuses a duplicate idempotency key",
              duplicate["allowed"] is False
              and "duplicate" in duplicate["reason"])

        log = payload(call_tool(proc, 9, "audit_log", {}))
        check("audit_log chain verifies", log["chain_valid"] is True)
        check("audit_log reports spent and toll recorded, none collected",
              log["spent"] == "0" and log["toll_recorded_total"] == "15.00"
              and log["toll_collected_total"] == "0")

        kill_try = call_tool(proc, 10, "kill_switch", {"reason": "test"})
        check("kill switch is operator-only, not agent-facing",
              kill_try["isError"] is True)

        unknown = call_tool(proc, 12, "no_such_tool", {})
        check("unknown tool returns an error result",
              unknown["isError"] is True)

        bad_method = rpc(proc, 13, "no/such/method")
        check("unknown method returns JSON-RPC error",
              bad_method["error"]["code"] == -32601)
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)

    failed = [name for name, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(failed)}/{len(CHECKS)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
