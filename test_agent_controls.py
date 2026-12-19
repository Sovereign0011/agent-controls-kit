"""Tests for the Agent Controls Kit. Run with: python3 test_agent_controls.py"""

import time

from agent_controls import AgentAuthorization


def make_auth(**overrides):
    base = dict(
        agent_id="agent-demo-1",
        budget_total=10_000.0,
        per_transaction_cap=2_500.0,
        expires_at=time.time() + 3600,
        allowed_purposes=frozenset({"housing", "vehicle", "operations"}),
        human_approval_threshold=1_000.0,
        collective_approval_threshold=100_000.0,
    )
    base.update(overrides)
    return AgentAuthorization(**base)


def check(name, condition):
    status = "PASS" if condition else "FAIL"
    print(f"{status} {name}")
    assert condition, name


def main():
    # 1. A small, in-purpose spend inside every limit is allowed,
    #    and the toll is recorded but not collected.
    auth = make_auth()
    d = auth.propose(idempotency_key="k1", amount=500.0, purpose="housing")
    check("small spend allowed", d["allowed"])
    check("toll recorded at 1.5%", d["toll"] == 7.5 and auth.toll_recorded == 7.5)
    check("toll never collected", auth.toll_collected == 0.0)
    check("budget drawn down", auth.remaining_budget() == 9_500.0)

    # 2. A duplicate submission with the same idempotency key is refused.
    d = auth.propose(idempotency_key="k1", amount=500.0, purpose="housing")
    check("duplicate refused", not d["allowed"] and "duplicate" in d["reason"])

    # 3. The purpose lock refuses a purpose that was never authorized.
    d = auth.propose(idempotency_key="k2", amount=100.0, purpose="gambling")
    check("purpose lock refuses", not d["allowed"] and "purpose" in d["reason"])

    # 4. The per-transaction cap refuses an oversized single spend.
    d = auth.propose(idempotency_key="k3", amount=2_600.0, purpose="vehicle",
                     human_approved=True)
    check("per-transaction cap refuses", not d["allowed"] and "cap" in d["reason"])

    # 5. Above the human threshold, no approval means no spend;
    #    with approval, the same spend is allowed.
    d = auth.propose(idempotency_key="k4", amount=1_500.0, purpose="vehicle")
    check("human approval required", not d["allowed"] and "human" in d["reason"])
    d = auth.propose(idempotency_key="k5", amount=1_500.0, purpose="vehicle",
                     human_approved=True)
    check("human approval allows", d["allowed"])

    # 6. The total budget is a hard wall.
    auth2 = make_auth(budget_total=1_000.0, per_transaction_cap=1_000.0,
                      human_approval_threshold=10_000.0)
    auth2.propose(idempotency_key="b1", amount=800.0, purpose="operations")
    d = auth2.propose(idempotency_key="b2", amount=300.0, purpose="operations")
    check("budget wall refuses", not d["allowed"] and "budget" in d["reason"])

    # 7. An expired authorization refuses everything.
    auth3 = make_auth(expires_at=time.time() - 1)
    d = auth3.propose(idempotency_key="e1", amount=10.0, purpose="housing")
    check("expiry refuses", not d["allowed"] and "expired" in d["reason"])

    # 8. At the high threshold, a second collective approval is required
    #    even when a human has approved.
    auth4 = make_auth(budget_total=500_000.0, per_transaction_cap=500_000.0)
    d = auth4.propose(idempotency_key="c1", amount=150_000.0, purpose="housing",
                      human_approved=True)
    check("collective approval required",
          not d["allowed"] and "collective" in d["reason"])
    d = auth4.propose(idempotency_key="c2", amount=150_000.0, purpose="housing",
                      human_approved=True, collective_approved=True)
    check("collective approval allows", d["allowed"])

    # 9. The kill switch stops everything, including valid spends.
    auth.kill("test")
    d = auth.propose(idempotency_key="k9", amount=10.0, purpose="housing")
    check("kill switch refuses", not d["allowed"] and "kill" in d["reason"])

    # 10. The audit log is hash-chained and tamper-evident.
    check("audit log verifies", auth.log.verify())
    auth.log.entries[0]["detail"]["amount"] = 999_999.0
    check("tampering is detected", not auth.log.verify())

    # 11. Non-positive amounts are refused.
    auth5 = make_auth()
    d = auth5.propose(idempotency_key="z1", amount=0.0, purpose="housing")
    check("zero amount refused", not d["allowed"])

    print("ALL TESTS PASSED")


if __name__ == "__main__":
    main()
