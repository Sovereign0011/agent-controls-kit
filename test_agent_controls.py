"""Tests v0.2.0 incl adversarial. python3 test_agent_controls.py"""
import os, tempfile, threading, time
from decimal import Decimal
from agent_controls import AgentAuthorization, Approval, issue_approval

KEY = b"operator-test-key-not-a-secret"
def make_auth(**o):
    base = dict(agent_id="agent-demo-1", budget_total="10000", per_transaction_cap="2500",
        expires_at=time.time()+3600, allowed_purposes=frozenset({"housing","vehicle","operations"}),
        human_approval_threshold="1000", collective_approval_threshold="100000",
        approval_key=KEY)
    base.update(o); return AgentAuthorization(**base)
def check(name, cond):
    print(("PASS " if cond else "FAIL ")+name); assert cond, name
def appr(role, amount, payee, purpose, key=KEY, approver="mai"):
    return issue_approval(key, approver_id=approver, role=role, amount=amount, payee=payee, purpose=purpose)

def main():
    auth = make_auth()
    d = auth.propose(idempotency_key="k1", amount="500", purpose="housing", payee="landlord")
    check("small spend allowed", d["allowed"])
    check("toll recorded 1.5% Decimal", d["toll"] == Decimal("7.50") and auth.toll_collected == 0)
    check("budget drawn", auth.remaining_budget() == Decimal("9500.00"))
    d = auth.propose(idempotency_key="k1", amount="500", purpose="housing", payee="landlord")
    check("duplicate refused", not d["allowed"] and "duplicate" in d["reason"])
    check("purpose lock", not auth.propose(idempotency_key="k2", amount="100", purpose="gambling", payee="x")["allowed"])
    check("cap refuses", not auth.propose(idempotency_key="k3", amount="2600", purpose="vehicle", payee="dealer",
          approvals=[appr("human","2600","dealer","vehicle")])["allowed"])
    # signed approvals: boolean no longer counts
    d = auth.propose(idempotency_key="k4", amount="1500", purpose="vehicle", payee="dealer", human_approved=True)
    check("boolean approval does not count", not d["allowed"])
    d = auth.propose(idempotency_key="k5", amount="1500", purpose="vehicle", payee="dealer",
                     approvals=[appr("human","1500","dealer","vehicle")])
    check("signed human approval allows", d["allowed"])
    # adversarial: forged approval (wrong key / manufactured)
    d = auth.propose(idempotency_key="a1", amount="1500", purpose="vehicle", payee="dealer",
                     approvals=[appr("human","1500","dealer","vehicle", key=b"attacker")])
    check("forged approval refused", not d["allowed"] and "signature" in d["reason"])
    # recipient change after approval
    d = auth.propose(idempotency_key="a2", amount="1500", purpose="vehicle", payee="attacker",
                     approvals=[appr("human","1500","dealer","vehicle")])
    check("recipient change invalidates approval", not d["allowed"] and "bind" in d["reason"])
    # prompt-injection purpose: valid purpose string, wrong payee binding
    d = auth.propose(idempotency_key="a3", amount="1500", purpose="housing", payee="attacker",
                     approvals=[appr("human","1500","landlord","housing")])
    check("prompt-injection purpose refused", not d["allowed"])
    # amount hardening
    for i, bad in enumerate(["NaN","inf","-5","0","10.005", float("nan")]):
        check(f"bad amount {bad} refused", not auth.propose(
            idempotency_key=f"bad{i}", amount=bad, purpose="housing", payee="x")["allowed"])
    # budget wall + expiry + collective
    a2 = make_auth(budget_total="1000", per_transaction_cap="1000", human_approval_threshold="10000")
    a2.propose(idempotency_key="b1", amount="800", purpose="operations", payee="x")
    check("budget wall", not a2.propose(idempotency_key="b2", amount="300", purpose="operations", payee="x")["allowed"])
    check("expiry", not make_auth(expires_at=time.time()-1).propose(
        idempotency_key="e1", amount="10", purpose="housing", payee="x")["allowed"])
    a4 = make_auth(budget_total="500000", per_transaction_cap="500000")
    check("collective required", not a4.propose(idempotency_key="c1", amount="150000", purpose="housing",
          payee="seller", approvals=[appr("human","150000","seller","housing")])["allowed"])
    check("collective signed allows", a4.propose(idempotency_key="c2", amount="150000", purpose="housing",
          payee="seller", approvals=[appr("human","150000","seller","housing"),
          appr("collective","150000","seller","housing",approver="board")])["allowed"])
    # concurrency: simultaneous over-budget cannot overspend
    a5 = make_auth(budget_total="1000", per_transaction_cap="1000", human_approval_threshold="10000")
    results = []
    ts = [threading.Thread(target=lambda i=i: results.append(a5.propose(
        idempotency_key=f"t{i}", amount="200", purpose="operations", payee="x")["allowed"])) for i in range(20)]
    [t.start() for t in ts]; [t.join() for t in ts]
    check("concurrency no overspend (exactly 5 of 20)", sum(results) == 5 and a5.spent == Decimal("1000.00"))
    # retry storm same key
    a6 = make_auth(); res = []
    ts = [threading.Thread(target=lambda: res.append(a6.propose(
        idempotency_key="same", amount="100", purpose="housing", payee="x")["allowed"])) for _ in range(30)]
    [t.start() for t in ts]; [t.join() for t in ts]
    check("retry storm spends once", sum(res) == 1)
    # idempotency survives restart via persisted store
    path = os.path.join(tempfile.mkdtemp(), "keys.json")
    a7 = make_auth(idempotency_store_path=path)
    a7.propose(idempotency_key="r1", amount="100", purpose="housing", payee="x")
    a7b = make_auth(idempotency_store_path=path)  # restart between auth and retry
    check("restart duplicate refused + spent restored",
          not a7b.propose(idempotency_key="r1", amount="100", purpose="housing", payee="x")["allowed"]
          and a7b.spent == Decimal("100.00"))
    # kill switch covers pending/in-flight, timed drill
    a8 = make_auth()
    d = a8.propose(idempotency_key="p1", amount="100", purpose="housing", payee="x", execute=False)
    check("pending created", d["state"] == "pending")
    t0 = time.time(); a8.kill("drill"); dt = time.time()-t0
    check("kill covers pending, immediate", not a8.execute("p1")["allowed"] and dt < 0.5)
    check("kill refuses new", not a8.propose(idempotency_key="p2", amount="10", purpose="housing", payee="x")["allowed"])
    # audit immutability + anchored head + tamper/deletion detection
    check("audit verifies", auth.log.verify())
    anchor = auth.log.export_anchor()
    entries = auth.log.entries; entries[0]["detail"]["amount"] = "999999"
    check("exposed entries are copies (mutation does not stick)", auth.log.verify(anchor))
    auth.log._entries[0]["detail"]["amount"] = "999999"
    check("tampering detected", not auth.log.verify(anchor))
    auth.log._entries.pop()
    check("deletion/truncation detected vs anchor", not auth.log.verify(anchor))
    # reconciliation incl provider disconnect
    a9 = make_auth()
    a9.propose(idempotency_key="s1", amount="100", purpose="housing", payee="x")
    a9.propose(idempotency_key="s2", amount="200", purpose="housing", payee="y")
    rec = a9.reconcile([{"idempotency_key":"s1","amount":"100"},{"idempotency_key":"s2","amount":"200"}])
    check("reconcile clean zero unexplained", rec["unexplained"] == 0 and rec["matched"] == 2)
    rec = a9.reconcile([{"idempotency_key":"s1","amount":"99"}])
    check("provider disconnect + mismatch named breaks", rec["unexplained"] == 2
          and any("missing on statement" in b["break"] for b in rec["breaks"]))
    print("ALL TESTS PASSED")
if __name__ == "__main__": main()
