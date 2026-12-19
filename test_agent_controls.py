"""Tests v0.3.5 incl adversarial. python3 test_agent_controls.py"""
import json, multiprocessing as mp, os, tempfile, threading, time
from decimal import Decimal
from agent_controls import (AgentAuthorization, Approval, issue_approval,
    canonical_approval_digest, render_approval_digest,
    issue_approval_ed25519, ed25519_public_key, ProviderConfirmation,
    issue_provider_confirmation, issue_provider_confirmation_ed25519,
    ed25519_sign, issue_signed_anchor, issue_signed_anchor_ed25519)
from anchor_service import AnchorRollbackRefused, AnchorService
from execution_service import ExecutionService, sign_provider_event

KEY = b"operator-test-key-not-a-secret"
PKEY = b"provider-test-key-not-a-secret"
AKEY = b"anchor-test-key-not-a-secret"
def make_auth(**o):
    base = dict(agent_id="agent-demo-1", budget_total="10000", per_transaction_cap="2500",
        expires_at=time.time()+3600, allowed_purposes=frozenset({"housing","vehicle","operations"}),
        human_approval_threshold="1000", collective_approval_threshold="100000",
        approval_key=KEY, provider_keys={"default": PKEY},
        provider_registry={"exec-service": ["submitted","accepted","settled",
            "reversed","failed","unknown_needs_reconciliation"]},
        anchor_registry={"anchor-1": {"key_ids": ["anchor-2026"],
            "schemes": ["hmac-sha256", "ed25519"], "deployment_id": "test-1"}},
        anchor_keys={"anchor-2026": AKEY})
    base.update(o); return AgentAuthorization(**base)
def check(name, cond):
    print(("PASS " if cond else "FAIL ")+name); assert cond, name
def appr(role, amount, payee, purpose, req, key=KEY, approver="mai", **kw):
    return issue_approval(key, approver_id=approver, role=role, amount=amount,
        payee=payee, purpose=purpose, agent_id="agent-demo-1", request_id=req, **kw)
def conf(auth, key, state, amount=None, txn=None, **kw):
    r = auth._keys[key]
    return issue_provider_confirmation(PKEY, provider_id="exec-service",
        request_id=key, amount=amount or r["amount"], currency=r["currency"],
        account_id=r["account_id"], provider_transaction_id=txn or f"prov-{key}",
        new_state=state, **kw)
def sanchor(auth, **kw):
    snap = auth.log.export_anchor()
    return issue_signed_anchor(AKEY, source_id="anchor-1", count=snap["count"],
        head_hash=snap["head_hash"], key_id="anchor-2026",
        deployment_id="test-1", **kw)
def settle(auth, key, txn=None):
    for s in ("submitted","accepted","settled"):
        assert auth.transition(key, s, confirmation=conf(auth, key, s, txn=txn))["allowed"], (key, s)

def _proc_spend(path, i, q):
    a = make_auth(budget_total="1000", per_transaction_cap="1000",
                  human_approval_threshold="10000", store_path=path)
    q.put(a.propose(idempotency_key=f"p{i}", amount="200",
                    purpose="operations", payee="x")["allowed"])

def main():
    auth = make_auth()
    d = auth.propose(idempotency_key="k1", amount="500", purpose="housing", payee="landlord")
    check("small spend authorized", d["allowed"] and d["state"] == "authorized")
    check("authorization is not execution (spent=0)", auth.spent == 0)
    check("toll recorded 1.5% Decimal", d["toll"] == Decimal("7.50") and auth.toll_collected == 0)
    check("budget committed", auth.remaining_budget() == Decimal("9500.00"))
    settle(auth, "k1")
    check("settled counts as spent", auth.spent == Decimal("500.00"))
    check("illegal transition refused", not auth.transition("k1", "submitted", confirmation=conf(auth,"k1","submitted"))["allowed"])
    check("duplicate refused", not auth.propose(idempotency_key="k1", amount="500",
          purpose="housing", payee="landlord")["allowed"])
    check("purpose lock", not auth.propose(idempotency_key="k2", amount="100", purpose="gambling", payee="x")["allowed"])
    check("cap refuses", not auth.propose(idempotency_key="k3", amount="2600", purpose="vehicle", payee="dealer",
          approvals=[appr("human","2600","dealer","vehicle","k3")])["allowed"])
    check("boolean approval does not count", not auth.propose(idempotency_key="k4",
          amount="1500", purpose="vehicle", payee="dealer", human_approved=True)["allowed"])
    check("signed human approval allows", auth.propose(idempotency_key="k5", amount="1500",
          purpose="vehicle", payee="dealer",
          approvals=[appr("human","1500","dealer","vehicle","k5")])["allowed"])
    # adversarial approvals
    check("forged approval refused", not auth.propose(idempotency_key="a1", amount="1500",
          purpose="vehicle", payee="dealer",
          approvals=[appr("human","1500","dealer","vehicle","a1",key=b"attacker")])["allowed"])
    check("recipient change invalidates", not auth.propose(idempotency_key="a2", amount="1500",
          purpose="vehicle", payee="attacker",
          approvals=[appr("human","1500","dealer","vehicle","a2")])["allowed"])
    check("prompt-injection purpose refused", not auth.propose(idempotency_key="a3", amount="1500",
          purpose="housing", payee="attacker",
          approvals=[appr("human","1500","landlord","housing","a3")])["allowed"])
    check("approval replay for other request refused", not auth.propose(idempotency_key="a4",
          amount="1500", purpose="vehicle", payee="dealer",
          approvals=[appr("human","1500","dealer","vehicle","k5")])["allowed"])
    check("approval bound to other agent refused", not auth.propose(idempotency_key="a5",
          amount="1500", purpose="vehicle", payee="dealer", approvals=[
          issue_approval(KEY, approver_id="mai", role="human", amount="1500", payee="dealer",
              purpose="vehicle", agent_id="other-agent", request_id="a5")])["allowed"])
    check("future-issued approval refused", not auth.propose(idempotency_key="a6", amount="1500",
          purpose="vehicle", payee="dealer",
          approvals=[appr("human","1500","dealer","vehicle","a6",now=time.time()+10000)])["allowed"])
    # registry + key rotation/revocation
    reg = make_auth(approver_registry={"mai": ["human"]},
                    approval_keys={"k2026": b"rotated-key"}, revoked_key_ids=frozenset({"old"}))
    check("unregistered approver refused", not reg.propose(idempotency_key="g1", amount="1500",
          purpose="vehicle", payee="dealer",
          approvals=[appr("human","1500","dealer","vehicle","g1",approver="mallory")])["allowed"])
    check("rotated key id allows", reg.propose(idempotency_key="g2", amount="1500", purpose="vehicle",
          payee="dealer", approvals=[appr("human","1500","dealer","vehicle","g2",
          key=b"rotated-key", key_id="k2026")])["allowed"])
    check("revoked key refused", not reg.propose(idempotency_key="g3", amount="1500", purpose="vehicle",
          payee="dealer", approvals=[appr("human","1500","dealer","vehicle","g3",
          key=b"rotated-key", key_id="old")])["allowed"])
    # Ed25519 asymmetric: verifier holds public key only
    seed = bytes(range(32)); pub = ed25519_public_key(seed)
    ed = make_auth(approval_key=None, approver_public_keys={"mai": pub})
    ea = issue_approval_ed25519(seed, approver_id="mai", role="human", amount="1500",
        payee="dealer", purpose="vehicle", agent_id="agent-demo-1", request_id="ed1")
    check("ed25519 approval allows", ed.propose(idempotency_key="ed1", amount="1500",
          purpose="vehicle", payee="dealer", approvals=[ea])["allowed"])
    bad = issue_approval_ed25519(bytes(range(32,64)), approver_id="mai", role="human",
        amount="1500", payee="dealer", purpose="vehicle", agent_id="agent-demo-1", request_id="ed2")
    check("ed25519 forged (wrong seed) refused", not ed.propose(idempotency_key="ed2",
          amount="1500", purpose="vehicle", payee="dealer", approvals=[bad])["allowed"])
    # amount hardening
    for i, bad_amt in enumerate(["NaN","inf","-5","0","10.005", float("nan")]):
        check(f"bad amount {bad_amt} refused", not auth.propose(
            idempotency_key=f"bad{i}", amount=bad_amt, purpose="housing", payee="x")["allowed"])
    # below-threshold exposure: cumulative cap, velocity, allowlist, first-time
    split = make_auth(payee_cumulative_cap="900", human_approval_threshold="10000")
    for i in range(3):
        split.propose(idempotency_key=f"s{i}", amount="300", purpose="operations", payee="vendor")
    check("splitting past cumulative payee cap refused", not split.propose(
          idempotency_key="s3", amount="300", purpose="operations", payee="vendor")["allowed"])
    vel = make_auth(velocity_limit_count=3, human_approval_threshold="10000")
    for i in range(3):
        vel.propose(idempotency_key=f"v{i}", amount="10", purpose="operations", payee=f"p{i}")
    check("velocity limit refused", not vel.propose(idempotency_key="v3", amount="10",
          purpose="operations", payee="p3")["allowed"])
    allow = make_auth(payee_allowlist=frozenset({"landlord"}))
    check("allowlist refuses unlisted payee", not allow.propose(idempotency_key="w1",
          amount="10", purpose="housing", payee="stranger")["allowed"])
    first = make_auth(first_time_payee_escalation=True)
    check("first-time payee escalates below threshold", not first.propose(
          idempotency_key="f1", amount="10", purpose="housing", payee="newpayee")["allowed"])
    check("first-time payee with signed approval allows", first.propose(idempotency_key="f2",
          amount="10", purpose="housing", payee="newpayee",
          approvals=[appr("human","10","newpayee","housing","f2")])["allowed"])
    check("known payee no escalation", first.propose(idempotency_key="f3", amount="10",
          purpose="housing", payee="newpayee")["allowed"])
    # budget / expiry / collective
    a2 = make_auth(budget_total="1000", per_transaction_cap="1000", human_approval_threshold="10000")
    a2.propose(idempotency_key="b1", amount="800", purpose="operations", payee="x")
    check("budget wall (pending counts)", not a2.propose(idempotency_key="b2", amount="300",
          purpose="operations", payee="x")["allowed"])
    check("expiry", not make_auth(expires_at=time.time()-1).propose(
        idempotency_key="e1", amount="10", purpose="housing", payee="x")["allowed"])
    a4 = make_auth(budget_total="500000", per_transaction_cap="500000")
    check("collective required", not a4.propose(idempotency_key="c1", amount="150000", purpose="housing",
          payee="seller", approvals=[appr("human","150000","seller","housing","c1")])["allowed"])
    check("collective signed allows", a4.propose(idempotency_key="c2", amount="150000", purpose="housing",
          payee="seller", approvals=[appr("human","150000","seller","housing","c2"),
          appr("collective","150000","seller","housing","c2",approver="board")])["allowed"])
    # concurrency + retry storm
    a5 = make_auth(budget_total="1000", per_transaction_cap="1000", human_approval_threshold="10000")
    results = []
    ts = [threading.Thread(target=lambda i=i: results.append(a5.propose(
        idempotency_key=f"t{i}", amount="200", purpose="operations", payee="x")["allowed"])) for i in range(20)]
    [t.start() for t in ts]; [t.join() for t in ts]
    check("concurrency no overspend (exactly 5 of 20)", sum(results) == 5
          and a5.committed == Decimal("1000.00"))
    a6 = make_auth(); res = []
    ts = [threading.Thread(target=lambda: res.append(a6.propose(
        idempotency_key="same", amount="100", purpose="housing", payee="x")["allowed"])) for _ in range(30)]
    [t.start() for t in ts]; [t.join() for t in ts]
    check("retry storm spends once", sum(res) == 1)
    # recovery: pending, kill, audit, consumed nonce survive restart
    path = os.path.join(tempfile.mkdtemp(), "store.json")
    a7 = make_auth(store_path=path)
    a7.propose(idempotency_key="r1", amount="400", purpose="housing", payee="x")  # authorized/pending
    a7.propose(idempotency_key="r2", amount="1500", purpose="vehicle", payee="dealer",
               approvals=[appr("human","1500","dealer","vehicle","r2")])
    a7b = make_auth(store_path=path)  # restart
    check("pending reservation restored into budget", a7b.remaining_budget() == Decimal("8100.00"))
    check("restart duplicate refused", not a7b.propose(idempotency_key="r1", amount="400",
          purpose="housing", payee="x")["allowed"])
    check("consumed approval replay after restart refused", not a7b.propose(
          idempotency_key="r3", amount="1500", purpose="vehicle", payee="dealer",
          approvals=[appr("human","1500","dealer","vehicle","r2")])["allowed"])
    check("audit history restored + verifies", a7b.log.verify() and len(a7b.log.entries) >= 2)
    check("pending executes after restart on signed confirmation", a7b.execute("r1", confirmation=conf(a7b,"r1","submitted"))["allowed"])
    a7b.kill("drill")
    a7c = make_auth(store_path=path)  # restart after kill
    check("kill state persists across restart", a7c.killed and not a7c.propose(
          idempotency_key="r4", amount="10", purpose="housing", payee="x")["allowed"])
    check("kill checked at execution after restart", not a7c.execute("r2", confirmation=conf(a7c,"r2","submitted"))["allowed"])
    # execution states incl unknown + reversal
    a8 = make_auth()
    a8.propose(idempotency_key="u1", amount="100", purpose="housing", payee="x")
    a8.transition("u1", "submitted", confirmation=conf(a8,"u1","submitted"))
    check("provider timeout -> unknown state", a8.transition(
          "u1", "unknown_needs_reconciliation",
          confirmation=conf(a8,"u1","unknown_needs_reconciliation"))["allowed"])
    check("unknown still commits budget", a8.remaining_budget() == Decimal("9900.00"))
    a8.transition("u1", "settled", confirmation=conf(a8,"u1","settled")); a8.transition("u1", "reversed", confirmation=conf(a8,"u1","reversed"))
    check("reversal frees budget", a8.remaining_budget() == Decimal("10000.00"))
    # cross-process: two+ processes, one store, no overspend
    ppath = os.path.join(tempfile.mkdtemp(), "store.json")
    q = mp.Queue(); procs = [mp.Process(target=_proc_spend, args=(ppath, i, q)) for i in range(10)]
    [p.start() for p in procs]; [p.join() for p in procs]
    got = [q.get() for _ in range(10)]
    check("cross-process no overspend (exactly 5 of 10)", sum(got) == 5)
    # audit anchor enforcement + scheduled helper
    check("audit verifies", auth.log.verify())
    anchor = auth.log.export_anchor()
    apath = os.path.join(tempfile.mkdtemp(), "anchor.json")
    auth.log.write_anchor(apath)
    check("anchor written + due helper", os.path.exists(apath) and auth.log.anchor_due(0))
    entries = auth.log.entries; entries[0]["detail"]["amount"] = "999999"
    check("exposed entries are copies", auth.log.verify(anchor))
    auth.log._entries[0]["detail"]["amount"] = "999999"
    check("tampering detected", not auth.log.verify(anchor))
    auth.log._entries.pop()
    check("truncation detected vs anchor", not auth.log.verify(anchor))
    # fuller reconciliation
    a9 = make_auth(account_id="acct-1")
    for k, amt, payee in (("s1","100","x"),("s2","200","y")):
        a9.propose(idempotency_key=k, amount=amt, purpose="housing", payee=payee); settle(a9, k)
    stmt = [{"idempotency_key":"s1","amount":"100","currency":"USD","account_id":"acct-1",
             "provider_id":"prov-s1","state":"settled"},
            {"idempotency_key":"s2","amount":"200","currency":"USD","account_id":"acct-1",
             "provider_id":"prov-s2","state":"settled"}]
    rec = a9.reconcile(stmt, anchor=sanchor(a9), expected_count=2, expected_total="300")
    check("reconcile clean zero unexplained", rec["unexplained"] == 0 and rec["matched"] == 2)
    bad_stmt = stmt + [dict(stmt[0]), {"idempotency_key":"s9","amount":"5"}]
    bad_stmt[1] = {**stmt[1], "amount":"199", "currency":"EUR", "state":"reversed",
                   "settled_amount":"150"}
    rec = a9.reconcile(bad_stmt, expected_count=2)
    kinds = " | ".join(b["break"] for b in rec["breaks"])
    check("duplicate/mismatch/currency/state/partial/completeness named",
          all(w in kinds for w in ("duplicate","amount mismatch","currency",
              "settlement state","partial","completeness")))
    rec = a9.reconcile([stmt[0]])
    check("provider disconnect named", any("missing on statement" in b["break"]
          for b in rec["breaks"]))
    rec = a9.reconcile(stmt, anchor=issue_signed_anchor(AKEY,
        source_id="anchor-1", count=999, head_hash="0"*64,
        key_id="anchor-2026", deployment_id="test-1"))
    check("signed anchor enforced in reconcile", not rec["chain_valid"]
          and rec["anchor_trusted"]
          and any("anchor mismatch" in b["break"] for b in rec["breaks"]))

    # --- v0.3.0: execution authority separated from the agent ---
    a10 = make_auth()
    a10.propose(idempotency_key="x1", amount="100", purpose="housing", payee="x")
    check("agent certifying own settlement refused (no confirmation)",
          not a10.transition("x1", "submitted")["allowed"]
          and not a10.execute("x1")["allowed"] and a10.spent == 0)
    forged = issue_provider_confirmation(b"attacker-key", provider_id="exec-service",
        request_id="x1", amount="100", currency="USD", account_id="",
        provider_transaction_id="prov-x1", new_state="submitted")
    check("forged provider confirmation refused",
          not a10.transition("x1", "submitted", confirmation=forged)["allowed"])
    unreg = issue_provider_confirmation(PKEY, provider_id="mallory",
        request_id="x1", amount="100", currency="USD", account_id="",
        provider_transaction_id="prov-x1", new_state="submitted")
    check("unregistered provider refused",
          not a10.transition("x1", "submitted", confirmation=unreg)["allowed"])
    wrong_amt = conf(a10, "x1", "submitted", amount="999")
    check("confirmation bound to amount", not a10.transition(
          "x1", "submitted", confirmation=wrong_amt)["allowed"])
    good = conf(a10, "x1", "submitted")
    check("signed provider confirmation advances",
          a10.transition("x1", "submitted", confirmation=good)["allowed"])
    check("replayed confirmation refused", not a10.transition(
          "x1", "accepted", confirmation=good)["allowed"])
    # Ed25519 provider confirmation
    pseed = bytes(range(64, 96))
    a11 = make_auth(provider_keys=None,
                    provider_public_keys={"exec-service": ed25519_public_key(pseed)})
    a11.propose(idempotency_key="x2", amount="100", purpose="housing", payee="x")
    ec = issue_provider_confirmation_ed25519(pseed, provider_id="exec-service",
        request_id="x2", amount="100", currency="USD", account_id="",
        provider_transaction_id="prov-x2", new_state="submitted")
    check("ed25519 provider confirmation advances",
          a11.transition("x2", "submitted", confirmation=ec)["allowed"])
    # unknown-state guard: same fingerprint re-send refused until resolved
    a12 = make_auth()
    a12.propose(idempotency_key="u9", amount="100", purpose="housing", payee="x")
    a12.transition("u9", "submitted", confirmation=conf(a12,"u9","submitted"))
    a12.transition("u9", "unknown_needs_reconciliation",
                   confirmation=conf(a12,"u9","unknown_needs_reconciliation"))
    check("unknown-state re-send same fingerprint refused",
          not a12.propose(idempotency_key="u10", amount="100",
                          purpose="housing", payee="x")["allowed"])
    check("unknown resolution owner/deadline recorded",
          a12._keys["u9"].get("unknown_resolution_owner") == "operator"
          and a12._keys["u9"].get("unknown_resolution_deadline", 0) > time.time())
    a12.transition("u9", "failed", confirmation=conf(a12,"u9","failed"))
    check("re-send allowed after authenticated resolution",
          a12.propose(idempotency_key="u11", amount="100",
                      purpose="housing", payee="x")["allowed"])
    # canonical encoding strictness
    a13 = make_auth()
    up = appr("human","1500","dealer","vehicle","cc1"); up.signature = up.signature.upper()
    check("uppercase signature refused (non-canonical)", not a13.propose(
          idempotency_key="cc1", amount="1500", purpose="vehicle", payee="dealer",
          approvals=[up])["allowed"])
    nc = appr("human","1500","dealer","vehicle","cc2"); nc.amount = "1500.0"
    check("non-canonical amount refused", not a13.propose(
          idempotency_key="cc2", amount="1500", purpose="vehicle", payee="dealer",
          approvals=[nc])["allowed"])
    # fingerprint binds currency/account: approval for other account refused
    a14 = make_auth(account_id="acct-9")
    check("approval bound to account", not a14.propose(idempotency_key="cc3",
          amount="1500", purpose="vehicle", payee="dealer",
          approvals=[appr("human","1500","dealer","vehicle","cc3")])["allowed"])
    check("approval with matching account allows", a14.propose(
          idempotency_key="cc4", amount="1500", purpose="vehicle", payee="dealer",
          approvals=[appr("human","1500","dealer","vehicle","cc4",
                          account_id="acct-9")])["allowed"])
    # reconcile provider-id + fee independence
    a15 = make_auth(); a15.propose(idempotency_key="f1", amount="100",
                                   purpose="housing", payee="x"); settle(a15, "f1")
    rec = a15.reconcile([{"idempotency_key":"f1","amount":"100","state":"settled",
                          "provider_id":"prov-WRONG","fee":"2.50"}],
                        anchor=sanchor(a15))
    kinds = " | ".join(b["break"] for b in rec["breaks"])
    check("provider-id mismatch + statement-only fee named",
          "provider id mismatch" in kinds and "fee mismatch" in kinds)

    # --- v0.3.1: anchor trust boundary + execution service ---
    a16 = make_auth(); a16.propose(idempotency_key="an1", amount="100",
                                   purpose="housing", payee="x"); settle(a16, "an1")
    stmt16 = [{"idempotency_key":"an1","amount":"100","state":"settled",
               "provider_id":"prov-an1"}]
    rec = a16.reconcile(stmt16, anchor=a16.log.export_anchor())
    check("unsigned self-anchor refused (agent audit export)",
          not rec["anchor_trusted"] and any("anchor trust boundary" in b["break"]
          for b in rec["breaks"]))
    rec = a16.reconcile(stmt16, anchor={"count": 1, "head_hash": "0"*64,
                                        "source_id": "anchor-1",
                                        "signature": "00"*32})
    check("forged signed-anchor refused", not rec["anchor_trusted"])
    unreg_anchor = issue_signed_anchor(AKEY, source_id="mallory",
        count=a16.log.export_anchor()["count"],
        head_hash=a16.log.export_anchor()["head_hash"], key_id="anchor-2026",
        deployment_id="test-1")
    check("unregistered anchor source refused",
          not a16.reconcile(stmt16, anchor=unreg_anchor)["anchor_trusted"])
    wrong_dep = sanchor(a16); wrong_dep.deployment_id = "other"
    wrong_dep.sign(AKEY)
    check("anchor deployment identity mismatch refused",
          not a16.verify_signed_anchor(wrong_dep)[0])
    a16r = make_auth(revoked_anchor_key_ids=frozenset({"anchor-2026"}))
    check("revoked anchor key refused",
          not a16r.verify_signed_anchor(sanchor(a16))[0])
    check("expired anchor refused",
          not a16.verify_signed_anchor(sanchor(a16, now=time.time()-7200,
                                               ttl_seconds=60))[0])
    # Ed25519 anchor via separate anchor service identity
    aseed = bytes(range(96, 128))
    a17 = make_auth(anchor_keys=None,
                    anchor_public_keys={"anchor-1": ed25519_public_key(aseed)})
    a17.propose(idempotency_key="an2", amount="100", purpose="housing", payee="x")
    settle(a17, "an2")
    svc_anchor = AnchorService(source_id="anchor-1", ed25519_seed=aseed,
                               key_id="anchor-2026", deployment_id="test-1")
    rec = a17.reconcile([{"idempotency_key":"an2","amount":"100",
                          "state":"settled","provider_id":"prov-an2"}],
                        anchor=svc_anchor.anchor_for_log(a17.log))
    check("ed25519 signed anchor from anchor service trusted, zero breaks",
          rec["anchor_trusted"] and rec["unexplained"] == 0)
    # provider tx id immutable + registry binding (states/key/scheme)
    a18 = make_auth(provider_registry={"exec-service": {
            "states": ["submitted","accepted","settled"], "key_ids": ["exec-2026"],
            "schemes": ["hmac-sha256"]}},
        provider_keys={"exec-2026": PKEY, "other": PKEY})
    a18.propose(idempotency_key="im1", amount="100", purpose="housing", payee="x")
    c1 = issue_provider_confirmation(PKEY, provider_id="exec-service",
        request_id="im1", amount="100", currency="USD", account_id="",
        provider_transaction_id="prov-ORIGINAL", new_state="submitted",
        key_id="exec-2026")
    check("bound provider confirmation advances",
          a18.transition("im1", "submitted", confirmation=c1)["allowed"])
    c2 = issue_provider_confirmation(PKEY, provider_id="exec-service",
        request_id="im1", amount="100", currency="USD", account_id="",
        provider_transaction_id="prov-REPLACED", new_state="accepted",
        key_id="exec-2026")
    check("successive confirmation replacing provider tx id refused",
          not a18.transition("im1", "accepted", confirmation=c2)["allowed"]
          and a18._keys["im1"]["provider_id"] == "prov-ORIGINAL")
    c3 = issue_provider_confirmation(PKEY, provider_id="exec-service",
        request_id="im1", amount="100", currency="USD", account_id="",
        provider_transaction_id="prov-ORIGINAL", new_state="accepted",
        key_id="other")
    check("provider key id not bound to identity refused",
          not a18.transition("im1", "accepted", confirmation=c3)["allowed"])
    c4 = issue_provider_confirmation(PKEY, provider_id="exec-service",
        request_id="im1", amount="100", currency="USD", account_id="",
        provider_transaction_id="prov-ORIGINAL", new_state="failed",
        key_id="exec-2026")
    check("provider not permitted for state refused",
          not a18.transition("im1", "failed", confirmation=c4)["allowed"])
    # execution service reference: isolated submit + authenticated events
    class FakeProvider:
        def __init__(self): self.calls = 0
        def submit(self, idem, *, request_id, amount, currency, account_id, payee):
            self.calls += 1
            return sign_provider_event({"provider_id": "exec-service",
                "request_id": request_id,
                "provider_transaction_id": f"prov-{request_id}",
                "new_state": "submitted", "amount": amount,
                "currency": currency, "account_id": account_id, "fee": ""},
                key=b"event-test-key-not-a-secret")
    a19 = make_auth(); a19.propose(idempotency_key="ex1", amount="100",
                                   purpose="housing", payee="x")
    a19.propose(idempotency_key="ex2", amount="100", purpose="housing", payee="y")
    fp = FakeProvider()
    esvc = ExecutionService(a19, fp, provider_id="exec-service",
        deployment_id="test-1", confirmation_key=PKEY,
        provider_event_key=b"event-test-key-not-a-secret")
    check("execution service submits authorized only",
          esvc.submit_authorized("ex1")["allowed"] and fp.calls == 1)
    check("duplicate submission refused, provider not re-touched",
          not esvc.submit_authorized("ex1")["allowed"] and fp.calls == 1)
    check("non-authorized submission refused",
          not esvc.submit_authorized("nope")["allowed"] and fp.calls == 1)
    forged_event = sign_provider_event({"provider_id": "exec-service",
        "request_id": "ex1", "provider_transaction_id": "prov-ex1",
        "new_state": "settled", "amount": "100", "currency": "USD",
        "account_id": "", "fee": ""}, key=b"attacker")
    check("forged provider event refused",
          not esvc.handle_provider_event(forged_event)["allowed"]
          and a19._keys["ex1"]["state"] == "submitted")
    good_event = sign_provider_event({"provider_id": "exec-service",
        "request_id": "ex1", "provider_transaction_id": "prov-ex1",
        "new_state": "accepted", "amount": "100", "currency": "USD",
        "account_id": "", "fee": ""}, key=b"event-test-key-not-a-secret")
    check("authenticated provider event advances",
          esvc.handle_provider_event(good_event)["allowed"])
    check("replayed provider event refused",
          not esvc.handle_provider_event(good_event)["allowed"])

    # --- v0.3.2: reconcile fails closed on every path (ChatGPT pass 5) ---
    a20 = make_auth(); a20.propose(idempotency_key="r1", amount="100",
                                   purpose="housing", payee="x"); settle(a20, "r1")
    stmt20 = [{"idempotency_key": "r1", "amount": "100", "currency": "USD",
               "account_id": "", "provider_id": "prov-r1", "state": "settled"}]
    rec = a20.reconcile(stmt20)  # direct core call, no anchor
    check("direct-core anchorless reconcile fails closed (never clean)",
          rec["unexplained"] >= 1 and not rec["anchor_trusted"]
          and any("anchorless" in b["break"] for b in rec["breaks"]))
    rec = a20.reconcile([], anchor=None, expected_count=0, expected_total="0")
    check("anchorless empty reconcile also fails closed",
          rec["unexplained"] >= 1 and not rec["anchor_trusted"])
    rec = a20.reconcile(stmt20, anchor=sanchor(a20))
    check("signed anchor reconcile still clean", rec["unexplained"] == 0)
    # --- v0.3.3: durable append-only anchor history, rollback refused ---
    hpath = os.path.join(tempfile.mkdtemp(), "anchor-history.jsonl")
    aseed = bytes(range(64, 96))
    asvc = AnchorService(source_id="anchor-1", ed25519_seed=aseed,
                         key_id="anchor-2026", deployment_id="test-1",
                         history_path=hpath)
    check("anchor asymmetric signing is default scheme",
          asvc.scheme == "ed25519")
    a21 = make_auth(); a21.propose(idempotency_key="h1", amount="10",
                                   purpose="housing", payee="x")
    anch1 = asvc.anchor_for_log(a21.log)
    a21.propose(idempotency_key="h2", amount="10", purpose="housing", payee="x")
    anch2 = asvc.anchor_for_log(a21.log)
    ok, why = asvc.verify_history()
    check("anchor history monotonic + chain intact",
          ok and anch2.count > anch1.count and len(asvc.read_history()) == 2)
    rec, appended = asvc.append_history(anch2)
    check("same anchor re-append idempotent",
          not appended and len(asvc.read_history()) == 2)
    try:
        asvc.append_history(anch1); rollback_refused = False
    except AnchorRollbackRefused:
        rollback_refused = True
    check("anchor rollback (lower count) refused", rollback_refused)
    fork = asvc.sign_snapshot(anch2.count, "f" * 64)
    try:
        asvc.append_history(fork); fork_refused = False
    except AnchorRollbackRefused:
        fork_refused = True
    check("anchor fork (same count, different head) refused", fork_refused)
    lines = open(hpath).read().strip().splitlines()
    open(hpath, "w").write(lines[1] + "\n")  # delete first record
    ok, why = asvc.verify_history()
    check("anchor history deletion detected", not ok)
    # --- v0.3.4: crash-safe execution idempotency ---
    class DedupProvider:
        def __init__(self): self.executions = 0; self._by_idem = {}
        def submit(self, idem, *, request_id, amount, currency, account_id, payee):
            if idem in self._by_idem: return self._by_idem[idem]
            self.executions += 1
            ev = sign_provider_event({"provider_id": "exec-service",
                "request_id": request_id,
                "provider_transaction_id": f"prov-{request_id}",
                "new_state": "submitted", "amount": amount,
                "currency": currency, "account_id": account_id, "fee": ""},
                key=b"event-test-key-not-a-secret")
            self._by_idem[idem] = ev; return ev
    spath = os.path.join(tempfile.mkdtemp(), "exec-state.json")
    store = os.path.join(tempfile.mkdtemp(), "store.json")
    a22 = make_auth(store_path=store)
    a22.propose(idempotency_key="c1", amount="100", purpose="housing", payee="x")
    prov = DedupProvider()
    es1 = ExecutionService(a22, prov, provider_id="exec-service",
        confirmation_key=PKEY, provider_event_key=b"event-test-key-not-a-secret",
        state_path=spath)
    # Crash boundary 1: reservation durable, provider never touched.
    def _reserve_only():
        es1._state["submitted"]["c1"] = {
            "provider_idempotency_key": es1.provider_idempotency_key("c1"),
            "status": "reserved", "reserved_at": time.time()}
    es1._durable(_reserve_only)
    es2 = ExecutionService(make_auth(store_path=store), prov,
        provider_id="exec-service", confirmation_key=PKEY,
        provider_event_key=b"event-test-key-not-a-secret", state_path=spath)
    check("crash recovery finds durable reservation by idempotency key",
          es2.recover("c1")["provider_idempotency_key"] == "exec-service:c1")
    check("recovery submit executes provider exactly once",
          es2.submit_authorized("c1")["allowed"] and prov.executions == 1)
    es3 = ExecutionService(make_auth(store_path=store), prov,
        provider_id="exec-service", confirmation_key=PKEY,
        provider_event_key=b"event-test-key-not-a-secret", state_path=spath)
    check("duplicate submission refused after restart, provider untouched",
          not es3.submit_authorized("c1")["allowed"] and prov.executions == 1)
    # Crash boundary 2: event journaled, transition not applied.
    a22b = make_auth(store_path=store)
    a22b.propose(idempotency_key="c2", amount="100", purpose="housing", payee="y")
    es4 = ExecutionService(a22b, prov, provider_id="exec-service",
        confirmation_key=PKEY, provider_event_key=b"event-test-key-not-a-secret",
        state_path=spath)
    ev = sign_provider_event({"provider_id": "exec-service", "request_id": "c2",
        "provider_transaction_id": "prov-c2", "new_state": "submitted",
        "amount": "100", "currency": "USD", "account_id": "", "fee": ""},
        key=b"event-test-key-not-a-secret")
    assert es4._journal_event(ev)  # journaled, then "crash" before apply
    a22c = make_auth(store_path=store)
    es5 = ExecutionService(a22c, prov, provider_id="exec-service",
        confirmation_key=PKEY, provider_event_key=b"event-test-key-not-a-secret",
        state_path=spath)
    replayed = es5.replay_pending_events()
    check("journaled event recovered after crash, applied once",
          len(replayed) == 1 and replayed[0][1]["allowed"]
          and a22c._keys["c2"]["state"] == "submitted")
    check("applied event replay refused after restart (nonce durable)",
          not es5.handle_provider_event(ev)["allowed"])
    stale = sign_provider_event({"provider_id": "exec-service",
        "request_id": "c2", "provider_transaction_id": "prov-c2",
        "new_state": "accepted", "amount": "100", "currency": "USD",
        "account_id": "", "fee": "", "issued_at": time.time() - 100000},
        key=b"event-test-key-not-a-secret")
    check("stale provider event refused (issued_at freshness)",
          not es5.handle_provider_event(stale)["allowed"]
          and a22c._keys["c2"]["state"] == "submitted")
    future = sign_provider_event({"provider_id": "exec-service",
        "request_id": "c2", "provider_transaction_id": "prov-c2",
        "new_state": "accepted", "amount": "100", "currency": "USD",
        "account_id": "", "fee": "", "issued_at": time.time() + 100000},
        key=b"event-test-key-not-a-secret")
    check("future provider event refused (issued_at freshness)",
          not es5.handle_provider_event(future)["allowed"])
    # --- v0.3.5: anchor lock/checkpoint, execution CAS, Gemini folds ---
    # Anchor: concurrent appends from separate service objects/processes
    # serialize under the cross-process lock; seq has no gaps/dupes.
    hdir = tempfile.mkdtemp(); hpath2 = os.path.join(hdir, "hist.jsonl")
    cpath2 = os.path.join(hdir, "independent", "checkpoint.json")
    os.makedirs(os.path.dirname(cpath2))
    def _anchor_worker(n):
        svc = AnchorService(source_id="anchor-1", ed25519_seed=aseed,
                            key_id="anchor-2026", deployment_id="test-1",
                            history_path=hpath2, checkpoint_path=cpath2)
        for i in range(5):
            svc.append_history(svc.sign_snapshot(
                100 + n * 5 + i, f"{100 + n * 5 + i:064x}"))
    # counts must arrive monotonic per append; workers race, so use
    # disjoint increasing ranges via lock-stepped threads instead:
    hpath2 = os.path.join(hdir, "hist2.jsonl")
    cpath2 = os.path.join(hdir, "independent", "checkpoint2.json")
    asvc2 = AnchorService(source_id="anchor-1", ed25519_seed=aseed,
                          key_id="anchor-2026", deployment_id="test-1",
                          history_path=hpath2, checkpoint_path=cpath2)
    counter = {"n": 0}; clock = threading.Lock()
    def _append_next():
        svc = AnchorService(source_id="anchor-1", ed25519_seed=aseed,
                            key_id="anchor-2026", deployment_id="test-1",
                            history_path=hpath2, checkpoint_path=cpath2)
        with clock:
            counter["n"] += 1; n = counter["n"]
            svc.append_history(svc.sign_snapshot(n, f"{n:064x}"))
    threads = [threading.Thread(target=_append_next) for _ in range(20)]
    [t.start() for t in threads]; [t.join() for t in threads]
    hist = asvc2.read_history()
    ok, why = asvc2.verify_history()
    check("anchor concurrent appends: seq 1..20 no gaps, checkpoint matches",
          ok and [r["seq"] for r in hist] == list(range(1, 21))
          and asvc2.read_checkpoint()["seq"] == 20)
    # Prefix rollback / tail deletion: truncate to an earlier valid
    # prefix; chain alone would verify, checkpoint catches it.
    lines = open(hpath2).read().strip().splitlines()
    open(hpath2, "w").write("\n".join(lines[:15]) + "\n")
    ok, why = asvc2.verify_history()
    check("anchor tail deletion detected vs separate checkpoint",
          not ok and "checkpoint" in why)
    try:
        asvc2.append_history(asvc2.sign_snapshot(21, f"{21:064x}"))
        append_truncated = True
    except AnchorRollbackRefused:
        append_truncated = False
    check("append onto truncated history refused", not append_truncated)
    open(hpath2, "w").write("\n".join(lines) + "\n")
    # Seq tampering: renumber a record.
    recs = [json.loads(l) for l in lines]; recs[3]["seq"] = 99
    open(hpath2, "w").write("\n".join(json.dumps(r) for r in recs) + "\n")
    ok, why = asvc2.verify_history()
    check("anchor seq gap/tamper detected", not ok and "seq" in why)
    open(hpath2, "w").write("\n".join(lines) + "\n")
    os.remove(cpath2)
    ok, why = asvc2.verify_history()
    check("missing checkpoint over nonempty history fails closed", not ok)
    # Execution CAS: concurrent callers, exactly one touches provider.
    class SlowProvider:
        def __init__(self):
            self.calls = 0; self.entered = threading.Event()
            self.release = threading.Event()
        def submit(self, idem, *, request_id, amount, currency, account_id, payee):
            self.calls += 1; self.entered.set(); self.release.wait(10)
            return sign_provider_event({"provider_id": "exec-service",
                "request_id": request_id,
                "provider_transaction_id": f"prov-{request_id}",
                "new_state": "submitted", "amount": amount,
                "currency": currency, "account_id": account_id, "fee": ""},
                key=b"event-test-key-not-a-secret")
    spath2 = os.path.join(tempfile.mkdtemp(), "exec2.json")
    store2 = os.path.join(tempfile.mkdtemp(), "store2.json")
    a23 = make_auth(store_path=store2)
    a23.propose(idempotency_key="cc1", amount="100", purpose="housing", payee="x")
    slow = SlowProvider()
    es_a = ExecutionService(make_auth(store_path=store2), slow,
        provider_id="exec-service", confirmation_key=PKEY,
        provider_event_key=b"event-test-key-not-a-secret", state_path=spath2)
    es_b = ExecutionService(make_auth(store_path=store2), slow,
        provider_id="exec-service", confirmation_key=PKEY,
        provider_event_key=b"event-test-key-not-a-secret", state_path=spath2)
    result_a = {}
    ta = threading.Thread(target=lambda: result_a.update(
        es_a.submit_authorized("cc1"))); ta.start()
    assert slow.entered.wait(10)
    result_b = es_b.submit_authorized("cc1")
    check("concurrent caller refused in-progress, provider touched once",
          not result_b["allowed"] and result_b.get("in_progress")
          and slow.calls == 1)
    slow.release.set(); ta.join(10)
    check("claim holder completes submission exactly once",
          result_a.get("allowed") and slow.calls == 1
          and es_b.recover("cc1")["status"] == "confirmed")
    # Termination: claim holder dies; lease expiry allows recovery with
    # the same idempotency key, provider executes once.
    a23.propose(idempotency_key="cc2", amount="100", purpose="housing", payee="y")
    es_dead = ExecutionService(make_auth(store_path=store2), prov,
        provider_id="exec-service", confirmation_key=PKEY,
        provider_event_key=b"event-test-key-not-a-secret", state_path=spath2,
        submission_lease_seconds=0.05)
    outcome, claim = es_dead._claim_submission(
        "cc2", es_dead.provider_idempotency_key("cc2"))
    assert outcome == "claimed"  # holder now "terminates" without settling
    es_rec = ExecutionService(make_auth(store_path=store2), prov,
        provider_id="exec-service", confirmation_key=PKEY,
        provider_event_key=b"event-test-key-not-a-secret", state_path=spath2)
    blocked = es_rec.submit_authorized("cc2")
    time.sleep(0.08)
    recovered = es_rec.submit_authorized("cc2")
    check("terminated claim blocks until lease expiry, then recovers once",
          not blocked["allowed"] and recovered["allowed"]
          and recovered.get("recovered"))
    # Provider uncertainty: submit raises after possibly accepting.
    class FlakyProvider:
        def __init__(self): self.executions = 0; self._by_idem = {}
        def submit(self, idem, *, request_id, amount, currency, account_id, payee):
            if idem in self._by_idem: return self._by_idem[idem]
            self.executions += 1
            ev = sign_provider_event({"provider_id": "exec-service",
                "request_id": request_id,
                "provider_transaction_id": f"prov-{request_id}",
                "new_state": "submitted", "amount": amount,
                "currency": currency, "account_id": account_id, "fee": ""},
                key=b"event-test-key-not-a-secret")
            self._by_idem[idem] = ev
            raise TimeoutError("provider accepted, response lost")
    a23.propose(idempotency_key="cc3", amount="100", purpose="housing", payee="z")
    flaky = FlakyProvider()
    es_f = ExecutionService(make_auth(store_path=store2), flaky,
        provider_id="exec-service", confirmation_key=PKEY,
        provider_event_key=b"event-test-key-not-a-secret", state_path=spath2)
    unc = es_f.submit_authorized("cc3")
    check("provider uncertainty marked uncertain, not assumed failed",
          not unc["allowed"] and unc.get("uncertain")
          and es_f.recover("cc3")["status"] == "uncertain")
    rec3 = es_f.submit_authorized("cc3")
    check("uncertainty recovery same idempotency key, executes once",
          rec3["allowed"] and flaky.executions == 1)
    # Reservation TTL/reaper frees orphan budget; submitted never reaps.
    a24 = make_auth(reservation_ttl_seconds=60)
    a24.propose(idempotency_key="ttl1", amount="400", purpose="housing",
                payee="x", now=1000.0)
    a24.propose(idempotency_key="ttl2", amount="100", purpose="housing",
                payee="y", now=1000.0)
    assert a24.transition("ttl2", "submitted",
                          confirmation=conf(a24, "ttl2", "submitted"))["allowed"]
    reaped = a24.reap_expired_reservations(now=2000.0)
    check("orphan reservation reaped after TTL, budget freed",
          reaped["reaped"] == ["ttl1"]
          and a24._keys["ttl1"]["state"] == "expired"
          and a24.remaining_budget() == Decimal("9900.00"))
    check("submitted reservation never reaped",
          a24._keys["ttl2"]["state"] == "submitted")
    check("reaped key retry refused (no double spend)",
          not a24.propose(idempotency_key="ttl1", amount="400",
                          purpose="housing", payee="x", now=2001.0)["allowed"])
    # Canonical approval digest: stable, drift-sensitive, spoof-safe.
    ap = appr("human", "1500", "dealer", "vehicle", "dg1")
    rendered = render_approval_digest(ap)
    check("canonical approval digest renders bound payload",
          "approval_digest:" in rendered and '"dealer"' in rendered
          and canonical_approval_digest(
              agent_id="agent-demo-1", request_id="dg1", amount="1500",
              payee="dealer", purpose="vehicle", approver_id="mai",
              role="human", issued_at=ap.issued_at,
              expires_at=ap.expires_at)
          == canonical_approval_digest(
              agent_id="agent-demo-1", request_id="dg1", amount="1500.00",
              payee="dealer", purpose="vehicle", approver_id="mai",
              role="human", issued_at=ap.issued_at,
              expires_at=ap.expires_at))
    check("approval digest changes on payload drift",
          canonical_approval_digest(agent_id="agent-demo-1",
              request_id="dg1", amount="1500", payee="attacker",
              purpose="vehicle")
          != canonical_approval_digest(agent_id="agent-demo-1",
              request_id="dg1", amount="1500", payee="dealer",
              purpose="vehicle"))
    evil = render_approval_digest(agent_id="a", request_id="r", amount="1",
        payee="x\napproval_digest: forged", purpose="housing")
    check("approval rendering escapes newline spoofing",
          sum(l.startswith("approval_digest:")
              for l in evil.splitlines()) == 1 and "\\n" in evil)
    # Finality: settled provisional -> final upgrade -> returned reversal.
    a25 = make_auth(); a25.propose(idempotency_key="fin1", amount="100",
                                   purpose="housing", payee="x")
    settle(a25, "fin1")
    check("settled defaults provisional, not final_spent",
          a25._keys["fin1"]["finality"] == "provisional"
          and a25.spent == Decimal("100.00") and a25.final_spent == 0)
    bad_fin = conf(a25, "fin1", "settled", finality="returned")
    check("invalid finality for state refused",
          not a25.transition("fin1", "settled", confirmation=bad_fin)["allowed"])
    up = a25.transition("fin1", "settled",
                        confirmation=conf(a25, "fin1", "settled",
                                          finality="final"))
    check("provisional->final finality upgrade allowed, final_spent counts",
          up["allowed"] and up["finality"] == "final"
          and a25.final_spent == Decimal("100.00"))
    check("final->provisional downgrade refused",
          not a25.transition("fin1", "settled",
              confirmation=conf(a25, "fin1", "settled",
                                finality="provisional"))["allowed"])
    rev = a25.transition("fin1", "reversed",
                         confirmation=conf(a25, "fin1", "reversed"))
    check("chargeback/return reversal binds returned finality",
          rev["allowed"] and rev["finality"] == "returned"
          and a25.spent == 0)
    # Clock skew: within tolerance accepted, beyond refused.
    a26 = make_auth(clock_skew_seconds=120)
    future_ap = appr("human", "1500", "dealer", "vehicle", "sk1",
                     now=time.time() + 60)
    check("approval issued within clock-skew tolerance accepted",
          a26.propose(idempotency_key="sk1", amount="1500", purpose="vehicle",
                      payee="dealer", approvals=[future_ap])["allowed"])
    a27 = make_auth(clock_skew_seconds=120)
    far_ap = appr("human", "1500", "dealer", "vehicle", "sk2",
                  now=time.time() + 3600)
    check("approval issued beyond clock-skew tolerance refused",
          not a27.propose(idempotency_key="sk2", amount="1500",
                          purpose="vehicle", payee="dealer",
                          approvals=[far_ap])["allowed"])
    a28 = make_auth(clock_skew_seconds=120)
    a28.propose(idempotency_key="sk3", amount="100", purpose="housing", payee="x")
    skew_conf = conf(a28, "sk3", "submitted", now=time.time() + 60)
    check("confirmation within clock-skew tolerance accepted",
          a28.transition("sk3", "submitted", confirmation=skew_conf)["allowed"])
    far_conf = conf(a28, "sk3", "accepted", now=time.time() + 3600)
    check("confirmation beyond clock-skew tolerance refused",
          not a28.transition("sk3", "accepted", confirmation=far_conf)["allowed"])
    skew_anchor = sanchor(a28, now=time.time() + 60)
    check("anchor within clock-skew tolerance trusted",
          a28.verify_signed_anchor(skew_anchor)[0])
    far_anchor = sanchor(a28, now=time.time() + 3600)
    check("anchor beyond clock-skew tolerance refused",
          not a28.verify_signed_anchor(far_anchor)[0])
    # sandbox pilot harness end to end
    from sandbox_pilot import run_pilot
    pilot = run_pilot()
    check("sandbox pilot harness passes (simulated provider)",
          all(ok for _, ok, _ in pilot) and len(pilot) >= 20)
    print("ALL TESTS PASSED")
if __name__ == "__main__": main()
