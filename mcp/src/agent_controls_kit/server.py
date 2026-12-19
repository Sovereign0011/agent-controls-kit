"""MCP server wrapper for the Agent Controls Kit.

Dependency-free Model Context Protocol server over stdio (newline-delimited
JSON-RPC 2.0). It exposes the control shape in agent_controls.py as tools any
MCP client can call before an agent moves money:

- check_spend: preview a proposed spend (same rules as authorize)
  without recording or spending. Signed approvals only; no booleans.
- authorize: decide and record a proposal. Authorization is not
  execution: an allowed proposal is state "authorized", budget committed.
- execute_pending: advance execution state (submitted/accepted/settled/
  reversed/failed/unknown_needs_reconciliation), kill-checked.
- reconcile: compare the journal against external statement rows.
- record_decision: append an operator decision to the audit log.
- audit_log: read the hash-chained audit log and verify it.
- kill_switch: stop everything at once (persists across restart).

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
- AGENT_CONTROLS_APPROVAL_KEY (operator-held HMAC key, never in code)
- AGENT_CONTROLS_APPROVAL_KEYS (JSON object key_id -> key, rotation)
- AGENT_CONTROLS_REVOKED_KEY_IDS (comma-separated)
- AGENT_CONTROLS_APPROVER_REGISTRY (JSON object approver_id -> [roles])
- AGENT_CONTROLS_APPROVER_PUBLIC_KEYS (JSON approver_id -> Ed25519 hex)
- AGENT_CONTROLS_STORE_PATH (durable file-locked store; recovery)
- AGENT_CONTROLS_PAYEE_CUMULATIVE_CAP / AGENT_CONTROLS_VELOCITY_LIMIT_COUNT
- AGENT_CONTROLS_PAYEE_ALLOWLIST (comma-separated)
- AGENT_CONTROLS_FIRST_TIME_PAYEE_ESCALATION (1/true)
- AGENT_CONTROLS_CURRENCY / AGENT_CONTROLS_ACCOUNT_ID
"""

from __future__ import annotations

import json
import os
import sys
import time

from decimal import Decimal
from .agent_controls import AgentAuthorization, Approval

PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
SERVER_NAME = "agent-controls"
SERVER_VERSION = "0.2.1"

APPROVAL_SCHEMA = {
    "type": "array",
    "description": "Signed approval records (HMAC or Ed25519). Booleans never count.",
    "items": {"type": "object", "properties": {
        "approver_id": {"type": "string"}, "role": {"type": "string"},
        "amount": {"type": "string"}, "payee": {"type": "string"},
        "purpose": {"type": "string"}, "issued_at": {"type": "number"},
        "expires_at": {"type": "number"}, "signature": {"type": "string"},
        "agent_id": {"type": "string"}, "request_id": {"type": "string"},
        "scope": {"type": "string"}, "key_id": {"type": "string"},
        "scheme": {"type": "string"}, "fingerprint": {"type": "string"}},
        "required": ["approver_id", "role", "amount", "payee", "purpose",
                     "issued_at", "expires_at", "signature", "agent_id",
                     "request_id", "fingerprint"]},
}
SPEND_PROPS = {
    "amount": {"type": "string", "description": "Proposed amount (decimal string)."},
    "purpose": {"type": "string", "description": "Named purpose."},
    "payee": {"type": "string", "description": "Exact payee."},
    "approvals": APPROVAL_SCHEMA,
}
TOOLS = [
    {"name": "check_spend",
     "description": "Preview whether a proposed spend would be allowed, under exactly the same rules as authorize (signed approvals, payee, caps, velocity, allowlist). Records nothing, spends nothing, consumes no approval.",
     "inputSchema": {"type": "object", "properties": {
         "idempotency_key": {"type": "string"}, **SPEND_PROPS},
         "required": ["amount", "purpose"]}},
    {"name": "authorize",
     "description": "Decide a proposed spend and record it. Allowed means state authorized and budget committed; it is not execution or settlement. Duplicate idempotency keys and replayed approvals are refused.",
     "inputSchema": {"type": "object", "properties": {
         "idempotency_key": {"type": "string"}, **SPEND_PROPS},
         "required": ["idempotency_key", "amount", "purpose"]}},
    {"name": "execute_pending",
     "description": "Advance an authorized proposal through execution states: submitted, accepted, settled, reversed, failed, unknown_needs_reconciliation. Kill switch is checked at execution time.",
     "inputSchema": {"type": "object", "properties": {
         "idempotency_key": {"type": "string"},
         "state": {"type": "string", "enum": ["submitted", "accepted", "settled",
                   "reversed", "failed", "unknown_needs_reconciliation"]},
         "provider_id": {"type": "string"}},
         "required": ["idempotency_key", "state"]}},
    {"name": "reconcile",
     "description": "Reconcile the journal against external statement rows; every break is named, zero unexplained means exact agreement. An external anchor, when provided, is enforced.",
     "inputSchema": {"type": "object", "properties": {
         "statement": {"type": "array", "items": {"type": "object"}},
         "anchor": {"type": "object"},
         "expected_count": {"type": "integer"},
         "expected_total": {"type": "string"}},
         "required": ["statement"]}},
    {"name": "record_decision",
     "description": "Append an operator decision to the audit log. Append-only; a correction is a new entry naming what it corrects.",
     "inputSchema": {"type": "object", "properties": {
         "decision": {"type": "string"}, "detail": {"type": "object"}},
         "required": ["decision"]}},
    {"name": "audit_log",
     "description": "Read the append-only hash-chained audit log, verify the chain, and report committed, settled, remaining budget, and recorded toll.",
     "inputSchema": {"type": "object", "properties": {
         "anchor": {"type": "object"}}}},
    {"name": "kill_switch",
     "description": "Stop everything at once, including pending proposals. Persists across restart when a store path is configured.",
     "inputSchema": {"type": "object", "properties": {
         "reason": {"type": "string", "default": "operator kill switch"}}}},
]


def authorization_from_env(env=None) -> AgentAuthorization:
    env = os.environ if env is None else env
    purposes = env.get("AGENT_CONTROLS_ALLOWED_PURPOSES", "operations")
    def _json(name):
        raw = env.get(name)
        return json.loads(raw) if raw else None
    keys = _json("AGENT_CONTROLS_APPROVAL_KEYS")
    return AgentAuthorization(
        agent_id=env.get("AGENT_CONTROLS_AGENT_ID", "mcp-agent"),
        budget_total=env.get("AGENT_CONTROLS_BUDGET_TOTAL", "10000"),
        per_transaction_cap=env.get("AGENT_CONTROLS_PER_TRANSACTION_CAP", "1000"),
        expires_at=float(env.get(
            "AGENT_CONTROLS_EXPIRES_AT", str(time.time() + 30 * 86400))),
        allowed_purposes=frozenset(
            p.strip() for p in purposes.split(",") if p.strip()),
        human_approval_threshold=env.get(
            "AGENT_CONTROLS_HUMAN_APPROVAL_THRESHOLD", "500"),
        collective_approval_threshold=env.get(
            "AGENT_CONTROLS_COLLECTIVE_APPROVAL_THRESHOLD", "5000"),
        toll_rate=env.get("AGENT_CONTROLS_TOLL_RATE", "0.015"),
        approval_key=(env["AGENT_CONTROLS_APPROVAL_KEY"].encode()
                      if env.get("AGENT_CONTROLS_APPROVAL_KEY") else None),
        approval_keys=({k: v.encode() for k, v in keys.items()} if keys else None),
        revoked_key_ids=frozenset(
            k.strip() for k in env.get("AGENT_CONTROLS_REVOKED_KEY_IDS", "").split(",") if k.strip()),
        approver_registry=_json("AGENT_CONTROLS_APPROVER_REGISTRY"),
        approver_public_keys=_json("AGENT_CONTROLS_APPROVER_PUBLIC_KEYS"),
        store_path=env.get("AGENT_CONTROLS_STORE_PATH") or None,
        currency=env.get("AGENT_CONTROLS_CURRENCY", "USD"),
        account_id=env.get("AGENT_CONTROLS_ACCOUNT_ID", ""),
        payee_cumulative_cap=env.get("AGENT_CONTROLS_PAYEE_CUMULATIVE_CAP") or None,
        velocity_limit_count=(int(env["AGENT_CONTROLS_VELOCITY_LIMIT_COUNT"])
                              if env.get("AGENT_CONTROLS_VELOCITY_LIMIT_COUNT") else None),
        payee_allowlist=(frozenset(p.strip() for p in
            env["AGENT_CONTROLS_PAYEE_ALLOWLIST"].split(",") if p.strip())
            if env.get("AGENT_CONTROLS_PAYEE_ALLOWLIST") else None),
        first_time_payee_escalation=env.get(
            "AGENT_CONTROLS_FIRST_TIME_PAYEE_ESCALATION", "").lower() in ("1", "true", "yes"),
    )


class AgentControlsServer:
    """One authorization, exposed over MCP. State lives for the process."""

    def __init__(self, authorization: AgentAuthorization):
        self.auth = authorization

    # -- tools -------------------------------------------------------------

    def _approvals(self, args):
        return [Approval(**a) for a in args.get("approvals", [])]

    def check_spend(self, args: dict) -> dict:
        # Same rules as the core propose(); records/consumes nothing.
        result = self.auth.preview(
            amount=str(args["amount"]), purpose=str(args["purpose"]),
            payee=str(args.get("payee", "")), approvals=self._approvals(args),
            idempotency_key=str(args.get("idempotency_key", "")))
        return {k: (str(v) if isinstance(v, Decimal) else v)
                for k, v in result.items()}

    def authorize(self, args: dict) -> dict:
        decision = self.auth.propose(
            idempotency_key=str(args["idempotency_key"]),
            amount=str(args["amount"]), purpose=str(args["purpose"]),
            payee=str(args.get("payee", "")), approvals=self._approvals(args))
        if "toll" in decision:
            decision = {**decision, "toll": str(decision["toll"])}
        return {**decision, "spent": str(self.auth.spent),
                "committed": str(self.auth.committed),
                "remaining_budget": str(self.auth.remaining_budget()),
                "toll_recorded_total": str(self.auth.toll_recorded),
                "toll_collected_total": str(self.auth.toll_collected)}

    def execute_pending(self, args: dict) -> dict:
        decision = self.auth.transition(
            str(args["idempotency_key"]), str(args["state"]),
            provider_id=args.get("provider_id"))
        if "toll" in decision:
            decision = {**decision, "toll": str(decision["toll"])}
        return {**decision, "spent": str(self.auth.spent),
                "committed": str(self.auth.committed),
                "remaining_budget": str(self.auth.remaining_budget())}

    def reconcile(self, args: dict) -> dict:
        return self.auth.reconcile(
            args["statement"], anchor=args.get("anchor"),
            expected_count=args.get("expected_count"),
            expected_total=args.get("expected_total"))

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
            "committed": str(self.auth.committed),
            "chain_valid": self.auth.log.verify(args.get("anchor")),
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
            "execute_pending": self.execute_pending,
            "reconcile": self.reconcile,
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
