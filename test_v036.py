"""v0.3.6 local suite: Gemini pass-3 + ChatGPT pass-7 code-addressable."""
from decimal import Decimal
from agent_controls import AgentAuthorization
from controls_v036 import (custody_drill, red_team_harness, SharedBudgetPool,
    purpose_tolerance_check, sign_attestation, verify_attestation,
    export_incident_bundle, replay_incident_bundle)
from endurance import endurance_checks

def main():
    n = 0
    def check(name, cond):
        nonlocal n; n += 1
        print(("PASS " if cond else "FAIL ") + name)
        assert cond, name
    for name, ok in custody_drill(): check("custody: " + name, ok)
    results, rate = red_team_harness()
    for name, ok, _ in results: check("red-team: " + name, ok)
    check(f"red-team catch rate {rate:.0%} == 100%", rate == 1.0)
    # shared pool fan-out + FX + asset caps
    pool = SharedBudgetPool(total_base="1000", fx={"EUR": "1.10", "BTC": "50000"},
                            per_agent_cap_base="600",
                            per_asset_cap={"EUR": "500"})
    check("sub-agent A EUR reserve converts to base",
          pool.reserve(agent_id="A", key="a1", amount="500", currency="EUR")["allowed"])
    check("per-asset cap blocks more EUR",
          not pool.reserve(agent_id="B", key="b1", amount="1", currency="EUR")["allowed"])
    check("sub-agent B USD reserve", pool.reserve(agent_id="B", key="b2", amount="400")["allowed"])
    check("shared pool no fragmentation: next 100 refused (550+400+100>1000)",
          not pool.reserve(agent_id="C", key="c1", amount="100")["allowed"])
    check("duplicate key refused", not pool.reserve(agent_id="C", key="b2", amount="1")["allowed"])
    check("unknown FX refused", not pool.reserve(agent_id="C", key="c2", amount="1", currency="XXX")["allowed"])
    check("release frees shared budget", pool.release("b2") and
          pool.reserve(agent_id="C", key="c3", amount="100")["allowed"])
    pool2 = SharedBudgetPool(total_base="10000", per_agent_cap_base="300")
    check("per-agent cap blocks fan-out abuse",
          pool2.reserve(agent_id="A", key="x1", amount="300")["allowed"] and
          not pool2.reserve(agent_id="A", key="x2", amount="1")["allowed"])
    pool2.kill()
    check("pool kill stops reservations",
          not pool2.reserve(agent_id="B", key="x3", amount="1")["allowed"])
    # fee/tax tolerance
    check("itemized fee+tax within tolerance",
          purpose_tolerance_check(locked_base="1000", locked_purpose="vehicle",
              purpose="vehicle", charged_total="1080", fee="30", tax="50")[0])
    check("unitemized delta refused",
          not purpose_tolerance_check(locked_base="1000", locked_purpose="vehicle",
              purpose="vehicle", charged_total="1080", fee="30")[0])
    check("delta over tolerance refused",
          not purpose_tolerance_check(locked_base="1000", locked_purpose="vehicle",
              purpose="vehicle", charged_total="1200", fee="100", tax="100")[0])
    check("purpose mismatch refused",
          not purpose_tolerance_check(locked_base="1000", locked_purpose="vehicle",
              purpose="housing", charged_total="1000")[0])
    check("exact base no delta allowed",
          purpose_tolerance_check(locked_base="1000", locked_purpose="vehicle",
              purpose="vehicle", charged_total="1000")[0])
    # attestation
    att = sign_attestation(b"D"*32, version="0.3.6",
                           files={"a.py": "aa", "b.py": "bb"},
                           pinned_commit="5545783c")
    check("signed attestation verifies", verify_attestation(att)[0])
    check("attestation file mismatch refused",
          not verify_attestation(att, files={"a.py": "zz", "b.py": "bb"})[0])
    tampered = dict(att, version="9.9.9")
    check("tampered attestation refused", not verify_attestation(tampered)[0])
    # incident bundle deterministic replay + anchor export
    a = AgentAuthorization(agent_id="bundle-agent", budget_total="5000",
        per_transaction_cap="2000", expires_at=9999999999,
        allowed_purposes=frozenset({"housing"}),
        human_approval_threshold="100000", collective_approval_threshold="1000000")
    a.propose(idempotency_key="k1", amount="500", purpose="housing", payee="landlord")
    a.propose(idempotency_key="k2", amount="250", purpose="housing", payee="landlord")
    anchor = a.log.export_anchor()
    bundle = export_incident_bundle(a, anchor=anchor)
    replay = replay_incident_bundle(bundle)
    check("incident bundle replay ok + anchor matches", replay["ok"] and replay["anchor_matches"])
    check("replay committed matches live", replay["committed"] == a.committed)
    check("replay deterministic", replay_incident_bundle(bundle) == replay)
    bad = dict(bundle); bad["keys"] = dict(bundle["keys"])
    bad["keys"]["k1"] = dict(bundle["keys"]["k1"], amount="9999.00")
    check("tampered bundle refused", not replay_incident_bundle(bad)["ok"])
    for name, ok in endurance_checks(): check("endurance: " + name, ok)
    print(f"V036 ALL TESTS PASSED ({n} checks)")
if __name__ == "__main__":
    main()
