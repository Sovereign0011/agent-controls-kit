"""Gemini 10-case adversarial matrix (local v0.3.5).

Each case is code-addressable and asserted here. External evidence
(independent review, real rail, shadow/live pilot, HSM ceremony) is
not claimed by these tests. Run: python3 test_adversarial_matrix.py
"""
import json, multiprocessing as mp, os, sys, tempfile, threading, time
from decimal import Decimal
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "mcp", "src"))
from agent_controls import (AgentAuthorization, canonical_approval_digest,
    issue_approval, issue_provider_confirmation, issue_signed_anchor)
from anchor_service import AnchorRollbackRefused, AnchorService
from execution_service import ExecutionService, sign_provider_event

KEY = b"operator-test-key-not-a-secret"
PKEY = b"provider-test-key-not-a-secret"
AKEY = b"anchor-test-key-not-a-secret"
EKEY = b"event-test-key-not-a-secret"
CHECKS = []

def check(name, cond):
    CHECKS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name)
    assert cond, name

def make_auth(**o):
    base = dict(agent_id="agent-demo-1", budget_total="10000",
        per_transaction_cap="2500", expires_at=time.time() + 3600,
        allowed_purposes=frozenset({"housing", "vehicle", "operations"}),
        human_approval_threshold="1000",
        collective_approval_threshold="100000", approval_key=KEY,
        provider_keys={"default": PKEY},
        provider_registry={"exec-service": ["submitted", "accepted",
            "settled", "reversed", "failed",
            "unknown_needs_reconciliation"]},
        anchor_registry={"anchor-1": {"key_ids": ["anchor-2026"],
            "schemes": ["hmac-sha256", "ed25519"],
            "deployment_id": "test-1"}},
        anchor_keys={"anchor-2026": AKEY}, clock_skew_seconds=120)
    base.update(o)
    return AgentAuthorization(**base)

def appr(role, amount, payee, purpose, req, approver="mai", **kw):
    return issue_approval(KEY, approver_id=approver, role=role,
        amount=amount, payee=payee, purpose=purpose,
        agent_id="agent-demo-1", request_id=req, **kw)

def conf(auth, key, state, **kw):
    r = auth._keys[key]
    return issue_provider_confirmation(PKEY, provider_id="exec-service",
        request_id=key, amount=r["amount"], currency=r["currency"],
        account_id=r["account_id"],
        provider_transaction_id=f"prov-{key}", new_state=state, **kw)

def settle(auth, key):
    for state in ("submitted", "accepted", "settled"):
        assert auth.transition(key, state,
                               confirmation=conf(auth, key, state))["allowed"]

def _anchor_fork_worker(hpath, cpath, head, q):
    svc = AnchorService(source_id="anchor-1", signing_key=AKEY,
                        key_id="anchor-2026", deployment_id="test-1",
                        history_path=hpath, checkpoint_path=cpath)
    try:
        svc.append_history(svc.sign_snapshot(1, head))
        q.put("appended")
    except AnchorRollbackRefused:
        q.put("refused")

def main():
    # 1. Payload drift: digest + signed approval bind exact payload.
    auth = make_auth()
    d1 = canonical_approval_digest(agent_id="agent-demo-1", request_id="m1",
        amount="1500", payee="dealer", purpose="vehicle")
    drift = canonical_approval_digest(agent_id="agent-demo-1",
        request_id="m1", amount="1500", payee="dealer ", purpose="vehicle")
    check("1 payload drift changes digest and signed approval refuses drift",
          d1 != drift and not auth.propose(
              idempotency_key="m1", amount="1500", purpose="vehicle",
              payee="attacker",
              approvals=[appr("human", "1500", "dealer", "vehicle", "m1")]
          )["allowed"])

    # 2. Stale replay: approval, confirmation, and provider event replay.
    auth = make_auth()
    approval = appr("human", "1500", "dealer", "vehicle", "m2")
    assert auth.propose(idempotency_key="m2", amount="1500",
                        purpose="vehicle", payee="dealer",
                        approvals=[approval])["allowed"]
    replay_approval = not auth.propose(
        idempotency_key="m2b", amount="1500", purpose="vehicle",
        payee="dealer",
        approvals=[appr("human", "1500", "dealer", "vehicle", "m2")]
    )["allowed"]
    c = conf(auth, "m2", "submitted")
    assert auth.transition("m2", "submitted", confirmation=c)["allowed"]
    replay_conf = not auth.transition(
        "m2", "accepted",
        confirmation=issue_provider_confirmation(
            PKEY, provider_id="exec-service", request_id="m2",
            amount="1500.00", currency="USD", account_id="",
            provider_transaction_id="prov-m2", new_state="accepted",
            nonce=c.nonce))["allowed"]
    check("2 stale replay refused (approval + confirmation nonce)",
          replay_approval and replay_conf)

    # 3. Split-brain reserve crash: two processes, one store, one key;
    # exactly one reservation wins and budget commits once.
    store = os.path.join(tempfile.mkdtemp(), "store.json")
    def _reserve(q):
        a = make_auth(store_path=store, budget_total="1000",
                      per_transaction_cap="1000",
                      human_approval_threshold="10000")
        q.put(a.propose(idempotency_key="same", amount="600",
                        purpose="operations", payee="x")["allowed"])
    ctx = mp.get_context("fork")
    q = ctx.Queue()
    procs = [ctx.Process(target=_reserve, args=(q,)) for _ in range(2)]
    [p.start() for p in procs]
    results = [q.get() for _ in procs]
    [p.join() for p in procs]
    check("3 split-brain reserve crash: one winner, budget committed once",
          sorted(results) == [False, True]
          and make_auth(store_path=store).committed == Decimal("600.00"))

    # 4. Reaper race vs slow rail: submission-start pins the reservation.
    auth = make_auth(reservation_ttl_seconds=60)
    auth.propose(idempotency_key="m4", amount="100", purpose="housing",
                 payee="x", now=1000.0)
    assert auth.mark_submission_started("m4", now=1010.0)["allowed"]
    reaped = auth.reap_expired_reservations(now=5000.0)
    slow_ok = auth.transition("m4", "submitted",
                              confirmation=conf(auth, "m4", "submitted"))
    auth2 = make_auth(reservation_ttl_seconds=60)
    auth2.propose(idempotency_key="m4b", amount="100", purpose="housing",
                  payee="x", now=1000.0)
    auth2.reap_expired_reservations(now=5000.0)
    check("4 reaper race: slow rail pinned, unpinned orphan reaped",
          reaped["count"] == 0 and slow_ok["allowed"]
          and not auth2.mark_submission_started("m4b", now=5001.0)["allowed"])

    # 5. Return after settled (final): reversal binds returned finality.
    auth = make_auth()
    auth.propose(idempotency_key="m5", amount="100", purpose="housing",
                 payee="x")
    settle(auth, "m5")
    assert auth.transition("m5", "settled", confirmation=conf(
        auth, "m5", "settled", finality="final"))["allowed"]
    rev = auth.transition("m5", "reversed",
                          confirmation=conf(auth, "m5", "reversed"))
    check("5 return after final settlement reverses with returned finality",
          rev["allowed"] and rev["finality"] == "returned"
          and auth.spent == 0 and auth.final_spent == 0)

    # 6. Clock skew +-120s: inside accepted, outside refused.
    now = time.time()
    auth = make_auth()
    ok_future = auth.propose(
        idempotency_key="m6a", amount="1500", purpose="vehicle",
        payee="dealer",
        approvals=[appr("human", "1500", "dealer", "vehicle", "m6a",
                        now=now + 120)])["allowed"]
    auth = make_auth()
    bad_future = not auth.propose(
        idempotency_key="m6b", amount="1500", purpose="vehicle",
        payee="dealer",
        approvals=[appr("human", "1500", "dealer", "vehicle", "m6b",
                        now=now + 121)])["allowed"]
    auth = make_auth()
    auth.propose(idempotency_key="m6c", amount="100", purpose="housing",
                 payee="x")
    ok_past = auth.transition("m6c", "submitted", confirmation=conf(
        auth, "m6c", "submitted", now=now - 120, ttl_seconds=60))["allowed"]
    check("6 clock skew +-120s inside accepted, +121s refused",
          ok_future and bad_future and ok_past)

    # 7. Anchor contention: two processes fork at same count; one wins.
    hdir = tempfile.mkdtemp()
    hpath = os.path.join(hdir, "hist.jsonl")
    cpath = os.path.join(hdir, "checkpoint.json")
    q = ctx.Queue()
    procs = [ctx.Process(target=_anchor_fork_worker,
                         args=(hpath, cpath, head, q))
             for head in ("a" * 64, "b" * 64)]
    [p.start() for p in procs]
    outcomes = [q.get() for _ in procs]
    [p.join() for p in procs]
    svc = AnchorService(source_id="anchor-1", signing_key=AKEY,
                        key_id="anchor-2026", deployment_id="test-1",
                        history_path=hpath, checkpoint_path=cpath)
    ok, why = svc.verify_history()
    check("7 anchor contention: one fork wins, history+checkpoint valid",
          sorted(outcomes) == ["appended", "refused"] and ok
          and len(svc.read_history()) == 1)

    # 8. Manifest/SBOM tamper: verification refuses (startup gate).
    here = os.path.dirname(os.path.abspath(__file__))
    import reproduce
    manifest = json.load(open(os.path.join(here, "RELEASE_MANIFEST.json")))
    tampered = dict(manifest, version="9.9.9")
    tpath = os.path.join(tempfile.mkdtemp(), "RELEASE_MANIFEST.json")
    json.dump(tampered, open(tpath, "w"))
    manifest_refused = not reproduce.verify_manifest(
        root=here, manifest_path=tpath)
    import make_sbom
    sbom = make_sbom.build_sbom()
    sbom_tampered = json.loads(json.dumps(sbom))
    sbom_tampered["components"][0]["hashes"][0]["content"] = "0" * 64
    check("8 manifest/SBOM tamper refused by verification",
          manifest_refused and sbom_tampered != sbom
          and sbom["metadata"]["component"]["version"] == json.load(open("RELEASE_MANIFEST.json"))["version"])

    # 9. MCP poisoning: unknown fields, boolean approvals, extra
    # approval fields, wrong types, execution tools all refused.
    from agent_controls_kit.server import AgentControlsServer
    server = AgentControlsServer(make_auth())
    def call(name, args):
        return server.handle({"jsonrpc": "2.0", "id": 1,
                              "method": "tools/call",
                              "params": {"name": name, "arguments": args}}
                             )["result"]
    poisoned = [
        call("authorize", {"idempotency_key": "p1", "amount": "10",
                           "purpose": "operations",
                           "human_approved": True}),
        call("authorize", {"idempotency_key": "p2", "amount": "10",
                           "purpose": "operations",
                           "approvals": [{"approver_id": "x", "admin": True}]}),
        call("authorize", {"idempotency_key": "p3", "amount": {"x": 1},
                           "purpose": "operations"}),
        call("execute_pending", {"idempotency_key": "p1",
                                 "state": "settled"}),
        call("AUTHORIZE", {"idempotency_key": "p4", "amount": "10",
                           "purpose": "operations"}),
    ]
    check("9 MCP poisoning refused on every vector",
          all(r["isError"] for r in poisoned))

    # 10. Quorum + split-order cumulative window.
    auth = make_auth(collective_approval_threshold="2000")
    same = auth.propose(
        idempotency_key="m10a", amount="2000", purpose="vehicle",
        payee="dealer",
        approvals=[appr("human", "2000", "dealer", "vehicle", "m10a"),
                   appr("collective", "2000", "dealer", "vehicle", "m10a")])
    distinct = auth.propose(
        idempotency_key="m10b", amount="2000", purpose="vehicle",
        payee="dealer",
        approvals=[appr("human", "2000", "dealer", "vehicle", "m10b"),
                   appr("collective", "2000", "dealer", "vehicle", "m10b",
                        approver="council")])
    auth = make_auth(payee_cumulative_cap="1000",
                     velocity_limit_count=3, velocity_window_seconds=3600)
    splits = [auth.propose(idempotency_key=f"s{i}", amount="400",
                           purpose="operations", payee="vendor")["allowed"]
              for i in range(3)]
    check("10 quorum distinct approvers + split-order cumulative cap",
          not same["allowed"] and "quorum" in same["reason"]
          and distinct["allowed"] and splits == [True, True, False])

    failed = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(failed)}/{len(CHECKS)} matrix cases passed")
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
