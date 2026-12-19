"""Agent Controls Kit: a small, dependency-free reference implementation
of the control shape now appearing across agentic-finance systems.

The shape, in plain language:

- An agent has an identity.
- The agent works inside a total budget.
- Each single transaction has a cap.
- The authorization expires.
- Funds are purpose-locked: they may only be spent for named purposes.
- A human must approve above a threshold.
- A second, collective approval is required at a high threshold.
- A kill switch stops everything at once.
- Every decision is written to an append-only, hash-chained audit log.
- Duplicate submissions are refused by idempotency key.
- A toll (a percentage fee) is recorded on each billable event.
  In this reference implementation the toll is recorded, never collected.

This module moves no money. It decides whether a proposed action is
allowed, and it records the decision so the record can be checked later.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field


GENESIS_HASH = "0" * 64


def _hash_entry(prev_hash: str, entry: dict) -> str:
    payload = prev_hash + json.dumps(entry, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class AuditLog:
    """Append-only, hash-chained log. Entries are never edited or removed;
    a correction is a new entry that names the entry it corrects."""

    entries: list = field(default_factory=list)

    def append(self, kind: str, detail: dict) -> dict:
        prev_hash = self.entries[-1]["hash"] if self.entries else GENESIS_HASH
        entry = {
            "seq": len(self.entries) + 1,
            "ts": int(time.time()),
            "kind": kind,
            "detail": detail,
            "prev_hash": prev_hash,
        }
        entry["hash"] = _hash_entry(prev_hash, entry)
        self.entries.append(entry)
        return entry

    def verify(self) -> bool:
        prev_hash = GENESIS_HASH
        for entry in self.entries:
            if entry["prev_hash"] != prev_hash:
                return False
            body = {k: v for k, v in entry.items() if k != "hash"}
            if _hash_entry(prev_hash, body) != entry["hash"]:
                return False
            prev_hash = entry["hash"]
        return True


@dataclass
class AgentAuthorization:
    """The standing permission an agent operates under.

    Amounts are plain numbers in whatever unit the caller uses
    (dollars, credits, tokens). The controls do not care about the unit;
    they care about the limits.
    """

    agent_id: str
    budget_total: float
    per_transaction_cap: float
    expires_at: float  # unix timestamp
    allowed_purposes: frozenset
    human_approval_threshold: float
    collective_approval_threshold: float
    toll_rate: float = 0.015  # 1.5 percent, recorded never collected here

    spent: float = 0.0
    toll_recorded: float = 0.0
    toll_collected: float = 0.0
    killed: bool = False
    _seen_keys: set = field(default_factory=set)
    log: AuditLog = field(default_factory=AuditLog)

    # -- operator controls -------------------------------------------------

    def kill(self, reason: str = "operator kill switch") -> None:
        self.killed = True
        self.log.append("kill_switch", {"agent_id": self.agent_id, "reason": reason})

    def remaining_budget(self) -> float:
        return self.budget_total - self.spent

    # -- the decision ------------------------------------------------------

    def propose(
        self,
        *,
        idempotency_key: str,
        amount: float,
        purpose: str,
        human_approved: bool = False,
        collective_approved: bool = False,
        now: float | None = None,
    ) -> dict:
        """Decide whether one proposed spend is allowed.

        Returns a decision dict with `allowed` (bool), `reason` (str),
        and, when allowed, the recorded `toll`. Every proposal, allowed
        or refused, is written to the audit log.
        """
        now = time.time() if now is None else now
        decision = self._decide(
            idempotency_key=idempotency_key,
            amount=amount,
            purpose=purpose,
            human_approved=human_approved,
            collective_approved=collective_approved,
            now=now,
        )
        self.log.append(
            "proposal_allowed" if decision["allowed"] else "proposal_refused",
            {
                "agent_id": self.agent_id,
                "idempotency_key": idempotency_key,
                "amount": amount,
                "purpose": purpose,
                "human_approved": human_approved,
                "collective_approved": collective_approved,
                "reason": decision["reason"],
                "toll_recorded": decision.get("toll", 0.0),
            },
        )
        return decision

    def _decide(self, *, idempotency_key, amount, purpose,
                human_approved, collective_approved, now) -> dict:
        if self.killed:
            return {"allowed": False, "reason": "kill switch is on"}
        if idempotency_key in self._seen_keys:
            return {"allowed": False, "reason": "duplicate submission refused"}
        if amount <= 0:
            return {"allowed": False, "reason": "amount must be positive"}
        if now > self.expires_at:
            return {"allowed": False, "reason": "authorization has expired"}
        if purpose not in self.allowed_purposes:
            return {"allowed": False, "reason": "purpose is not allowed (purpose lock)"}
        if amount > self.per_transaction_cap:
            return {"allowed": False, "reason": "amount exceeds per-transaction cap"}
        if amount > self.remaining_budget():
            return {"allowed": False, "reason": "amount exceeds remaining budget"}
        if amount >= self.collective_approval_threshold and not collective_approved:
            return {
                "allowed": False,
                "reason": "collective (second) approval required at this threshold",
            }
        if amount >= self.human_approval_threshold and not human_approved:
            return {"allowed": False, "reason": "human approval required at this threshold"}

        # Allowed. Record the spend and the toll. The toll is recorded
        # for accounting; this reference implementation never collects it.
        toll = round(amount * self.toll_rate, 10)
        self.spent += amount
        self.toll_recorded += toll
        self._seen_keys.add(idempotency_key)
        return {"allowed": True, "reason": "allowed", "toll": toll}
