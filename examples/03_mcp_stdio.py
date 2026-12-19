"""Talk to the MCP server over stdio, the way an MCP client does.

Run from the repository root:  python3 examples/03_mcp_stdio.py
"""
import json, os, subprocess, sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
env = {**os.environ, "PYTHONPATH": os.path.join(ROOT, "mcp", "src"),
       "AGENT_CONTROLS_BUDGET_TOTAL": "10000",
       "AGENT_CONTROLS_PER_TRANSACTION_CAP": "1000"}
proc = subprocess.Popen([sys.executable, "-m", "agent_controls_kit.server"],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                        text=True, env=env)

def rpc(msg):
    proc.stdin.write(json.dumps(msg) + "\n"); proc.stdin.flush()
    return json.loads(proc.stdout.readline())

print(rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize",
           "params": {"protocolVersion": "2025-06-18"}})["result"]["serverInfo"])
tools = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
print("tools:", [t["name"] for t in tools])
resp = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
    "name": "authorize",
    "arguments": {"idempotency_key": "mcp-1", "amount": "100",
                  "purpose": "operations", "payee": "vendor"}}})
print("authorize:", resp["result"]["content"][0]["text"])
proc.terminate()
