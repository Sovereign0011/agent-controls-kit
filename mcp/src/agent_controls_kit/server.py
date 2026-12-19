"""MCP server wrapper for the Agent Controls Kit.

Dependency-free Model Context Protocol server over stdio (newline-delimited
JSON-RPC 2.0). It exposes the control shape in agent_controls.py as tools any
MCP client can call before an agent moves money:

- check_spend: preview a proposed spend without recording or spending.
- authorize: decide a proposed spend, record it, and spend budget if allowed.
- record_decision: append an operator decision to the audit log.
- audit_log: read the hash-chained audit log and verify it.
- kill_switch: stop everything at once.

This server moves no money. It decides whether a proposed action is allowed
and records the decision so the record can be checked later.

Configuration is by environment variable, set by the operator who launches
the server (never by the agent calling the tools):

- AGENT_CONTROLS_AGENT_ID (default "mcp-agent")
- AGENT_CONTROLS_BUDGET_TOTAL (default 10000)
- AGENT_CONTROLS_PER_TRANSACTION_CAP (default 1000)
- AGENT_CONTROLS_ALLOWED_PURPOSES (comma-separated, default "operations")
- AGENT_CONTROLS_HUMAN_APPROVAL_THRESHOLD (default 500)
- AGENT_CONTROLS_COLLECTIVE_APPROVAL_THRESHOLD (default 5000)
- AGENT_CONTROLS_EXPIRES_AT (unix timestamp; default 30 days from start)
- AGENT_CONTROLS_TOLL_RATE (default 0.015, recorded never collected)
"""

from __future__ import annotations

import json
import os
import sys
import time

from decimal import Decimal
from .agent_controls import AgentAuthorization, Approval, to_money

PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
SERVER_NAME = "agent-controls"
SERVER_VERSION = "0.2.0"

TOOLS = [
    {
        "name": "check_spend",
        "description": (
            "Preview whether a proposed spend would be allowed under the "
            "agent's budget, cap, expiry, purpose lock, and approval "
            "thresholds. Records nothing and spends nothing."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "amount": {"type": "number", "description": "Proposed amount."},
                "purpose": {"type": "string", "description": "Named purpose."},
                "human_approved": {"type": "boolean", "default": False},
                "collective_approved": {"type": "boolean", "default": False},
            },
            "required": ["amount", "purpose"],
        },
    },
    {
        "name": "authorize",
        "description": (
            "Decide a proposed spend and record the decision in the "
            "hash-chained audit log. If allowed, budget is spent and the "
            "toll is recorded (never collected). Duplicate idempotency "
            "keys are refused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "idempotency_key": {
                    "type": "string",
                    "description": "Unique key for this proposal.",
                },
                "amount": {"type": "number", "description": "Proposed amount."},
                "purpose": {"type": "string", "description": "Named purpose."},
                "human_approved": {"type": "boolean", "default": False},
                "collective_approved": {"type": "boolean", "default": False},
            },
            "required": ["idempotency_key", "amount", "purpose"],
        },
    },
    {
        "name": "record_decision",
        "description": (
            "Append an operator decision to the audit log. The log is "
            "append-only; a correction is a new entry naming what it corrects."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "decision": {"type": "string", "description": "The decision."},
                "detail": {"type": "object", "description": "Optional detail."},
            },
            "required": ["decision"],
        },
    },
    {
        "name": "audit_log",
        "description": (
            "Read the append-only, hash-chained audit log, verify the "
            "chain, and report spent, remaining budget, and recorded toll."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "kill_switch",
        "description": "Stop everything at once. All later proposals are refused.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "reason": {"type": "string", "default": "operator kill switch"}
            },
        },
    },
]


def authorization_from_env(env=None) -> AgentAuthorization:
    env = os.environ if env is None else env
    purposes = env.get("AGENT_CONTROLS_ALLOWED_PURPOSES", "operations")
    return AgentAuthorization(
        agent_id=env.get("AGENT_CONTROLS_AGENT_ID", "mcp-agent"),
        budget_total=float(env.get("AGENT_CONTROLS_BUDGET_TOTAL", "10000")),
        per_transaction_cap=float(
            env.get("AGENT_CONTROLS_PER_TRANSACTION_CAP", "1000")
        ),
        expires_at=float(
            env.get("AGENT_CONTROLS_EXPIRES_AT", str(time.time() + 30 * 86400))
        ),
        allowed_purposes=frozenset(
            p.strip() for p in purposes.split(",") if p.strip()
        ),
        human_approval_threshold=float(
            env.get("AGENT_CONTROLS_HUMAN_APPROVAL_THRESHOLD", "500")
        ),
        collective_approval_threshold=float(
            env.get("AGENT_CONTROLS_COLLECTIVE_APPROVAL_THRESHOLD", "5000")
        ),
        toll_rate=float(env.get("AGENT_CONTROLS_TOLL_RATE", "0.015")),
    )


class AgentControlsServer:
    """One authorization, exposed over MCP. State lives for the process."""

    def __init__(self, authorization: AgentAuthorization):
        self.auth = authorization

    # -- tools -------------------------------------------------------------

    def check_spend(self, args: dict) -> dict:
        amount = to_money(args["amount"])
        purpose = str(args["purpose"])
        human = bool(args.get("human_approved", False))
        collective = bool(args.get("collective_approved", False))
        auth = self.auth
        checks = [
            (auth.killed, "kill switch is on"),
            (amount <= 0, "amount must be positive"),
            (time.time() > auth.expires_at, "authorization has expired"),
            (
                purpose not in auth.allowed_purposes,
                "purpose is not allowed (purpose lock)",
            ),
            (
                amount > auth.per_transaction_cap,
                "amount exceeds per-transaction cap",
            ),
            (
                amount > auth.remaining_budget(),
                "amount exceeds remaining budget",
            ),
            (
                amount >= auth.collective_approval_threshold and not collective,
                "collective (second) approval required at this threshold",
            ),
            (
                amount >= auth.human_approval_threshold and not human,
                "human approval required at this threshold",
            ),
        ]
        for failed, reason in checks:
            if failed:
                return {"allowed": False, "reason": reason, "preview": True}
        return {
            "allowed": True,
            "reason": "allowed",
            "preview": True,
            "toll_would_record": str((amount * auth.toll_rate).quantize(Decimal("0.01"))),
            "remaining_budget": str(auth.remaining_budget()),
        }

    def authorize(self, args: dict) -> dict:
        approvals = [Approval(**a) for a in args.get("approvals", [])]
        decision = self.auth.propose(
            idempotency_key=str(args["idempotency_key"]),
            amount=str(args["amount"]), purpose=str(args["purpose"]),
            payee=str(args.get("payee", "")), approvals=approvals)
        if "toll" in decision: decision = {**decision, "toll": str(decision["toll"])}
        return {
            **decision,
            "spent": str(self.auth.spent),
            "remaining_budget": str(self.auth.remaining_budget()),
            "toll_recorded_total": str(self.auth.toll_recorded),
            "toll_collected_total": str(self.auth.toll_collected),
        }

    def record_decision(self, args: dict) -> dict:
        entry = self.auth.log.append(
            "recorded_decision",
            {
                "agent_id": self.auth.agent_id,
                "decision": str(args["decision"]),
                "detail": args.get("detail", {}),
            },
        )
        return {"recorded": True, "seq": entry["seq"], "hash": entry["hash"]}

    def audit_log(self, args: dict) -> dict:
        return {
            "agent_id": self.auth.agent_id,
            "killed": self.auth.killed,
            "spent": str(self.auth.spent),
            "remaining_budget": str(self.auth.remaining_budget()),
            "toll_recorded_total": str(self.auth.toll_recorded),
            "toll_collected_total": str(self.auth.toll_collected),
            "chain_valid": self.auth.log.verify(),
            "entries": list(self.auth.log.entries),
            "anchor": self.auth.log.export_anchor(),
        }

    def kill_switch(self, args: dict) -> dict:
        self.auth.kill(str(args.get("reason", "operator kill switch")))
        return {"killed": True, "agent_id": self.auth.agent_id}

    # -- JSON-RPC ----------------------------------------------------------

    def handle(self, message: dict) -> dict | None:
        method = message.get("method", "")
        msg_id = message.get("id")
        params = message.get("params") or {}

        if method.startswith("notifications/"):
            return None
        if method == "initialize":
            requested = params.get("protocolVersion", PROTOCOL_VERSIONS[0])
            version = (
                requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
            )
            return self._result(
                msg_id,
                {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            )
        if method == "ping":
            return self._result(msg_id, {})
        if method == "tools/list":
            return self._result(msg_id, {"tools": TOOLS})
        if method == "tools/call":
            return self._call_tool(msg_id, params)
        return self._error(msg_id, -32601, f"method not found: {method}")

    def _call_tool(self, msg_id, params: dict) -> dict:
        name = params.get("name", "")
        args = params.get("arguments") or {}
        handlers = {
            "check_spend": self.check_spend,
            "authorize": self.authorize,
            "record_decision": self.record_decision,
            "audit_log": self.audit_log,
            "kill_switch": self.kill_switch,
        }
        if name not in handlers:
            return self._tool_result(msg_id, {"error": f"unknown tool: {name}"}, True)
        try:
            payload = handlers[name](args)
        except (KeyError, TypeError, ValueError) as exc:
            return self._tool_result(
                msg_id, {"error": f"invalid arguments: {exc}"}, True
            )
        return self._tool_result(msg_id, payload, False)

    @staticmethod
    def _tool_result(msg_id, payload: dict, is_error: bool) -> dict:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "content": [
                    {"type": "text", "text": json.dumps(payload, sort_keys=True, default=str)}
                ],
                "structuredContent": payload,
                "isError": is_error,
            },
        }

    @staticmethod
    def _result(msg_id, result: dict) -> dict:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    @staticmethod
    def _error(msg_id, code: int, message: str) -> dict:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": code, "message": message},
        }

    def serve(self, stdin=None, stdout=None) -> None:
        stdin = sys.stdin if stdin is None else stdin
        stdout = sys.stdout if stdout is None else stdout
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                response = self._error(None, -32700, "parse error")
                stdout.write(json.dumps(response) + "\n")
                stdout.flush()
                continue
            response = self.handle(message)
            if response is not None:
                stdout.write(json.dumps(response) + "\n")
                stdout.flush()


def main() -> None:
    AgentControlsServer(authorization_from_env()).serve()


if __name__ == "__main__":
    main()
