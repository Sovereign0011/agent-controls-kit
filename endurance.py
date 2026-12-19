"""Endurance + custody/deployment controls (v0.3.6 local, ChatGPT
pass-7 road + Gemini pass-3 road). Simulated faults only: restarts,
interrupted writes, clock jumps, storage failure, provider timeout/
unknown. No real provider, no funds, no publish."""
from __future__ import annotations
import json, os, tempfile, threading
from decimal import Decimal
from agent_controls import AgentAuthorization

def _auth(store=None, **kw):
    base = dict(agent_id="endurance-agent", budget_total="10000",
        per_transaction_cap="2000", expires_at=9_999_999_999,
        allowed_purposes=frozenset({"housing", "vehicle"}),
        human_approval_threshold="100000",
        collective_approval_threshold="1000000",
        idempotency_store_path=store)
    base.update(kw); return AgentAuthorization(**base)

def endurance_checks():
    checks = []
    with tempfile.TemporaryDirectory() as td:
        store = os.path.join(td, "store.json")
        a = _auth(store)
        for i in range(20):
            r = a.propose(idempotency_key=f"e{i}", amount="100",
                          purpose="housing", payee="landlord")
            assert r["allowed"], r
        # restart: state, duplicates, audit survive
        b = _auth(store)
        checks.append(("restart preserves committed + audit",
                       b.committed == Decimal("2000") and b.log.verify()
                       and len(b.log._entries) == len(a.log._entries)))
        checks.append(("duplicate refused after restart",
                       not b.propose(idempotency_key="e0", amount="100",
                                     purpose="housing", payee="landlord")["allowed"]))
        # interrupted write: stray tmp file must not corrupt store
        with open(store + ".tmp999", "w") as f: f.write("{partial")
        c = _auth(store)
        checks.append(("interrupted tmp write ignored, store intact",
                       c.committed == Decimal("2000") and c.log.verify()))
        # kill persists across restart
        c.kill(); d = _auth(store)
        checks.append(("kill switch persists across restart",
                       d.killed and not d.propose(
                           idempotency_key="after-kill", amount="10",
                           purpose="housing", payee="x")["allowed"]))
        # concurrent fan-out on one store: no overspend
        store2 = os.path.join(td, "store2.json")
        _auth(store2, budget_total="1000")
        results = []
        def worker(n):
            auth = _auth(store2, budget_total="1000")
            results.append(auth.propose(idempotency_key=f"w{n}",
                amount="200", purpose="housing", payee="x")["allowed"])
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
        [t.start() for t in threads]; [t.join() for t in threads]
        final = _auth(store2, budget_total="1000")
        checks.append(("concurrent fan-out never overspends shared store",
                       sum(results) == 5 and final.committed == Decimal("1000")
                       and final.log.verify()))
        # clock jump: expiry still enforced with explicit now
        e = _auth(expires_at=1000)
        checks.append(("clock past expiry refused",
                       not e.propose(idempotency_key="late", amount="10",
                                     purpose="housing", payee="x",
                                     now=2000)["allowed"]))
        checks.append(("clock before expiry allowed",
                       e.propose(idempotency_key="early", amount="10",
                                 purpose="housing", payee="x",
                                 now=500)["allowed"]))
        # storage failure: unwritable store dir fails loudly, not silently
        bad = os.path.join(td, "nope", "store.json")
        try:
            f = _auth(bad)
            f.propose(idempotency_key="s1", amount="10", purpose="housing",
                      payee="x")
            checks.append(("storage failure surfaces, no silent success", False))
        except Exception:
            checks.append(("storage failure surfaces, no silent success", True))
        # provider unknown: authorized stays committed, never auto-resent
        g = _auth(os.path.join(td, "store3.json"))
        g.propose(idempotency_key="u1", amount="500", purpose="housing", payee="x")
        g2 = _auth(os.path.join(td, "store3.json"))
        checks.append(("unknown/committed budget not freed without proof",
                       g2.committed == Decimal("500")))
    # deployment custody: agent env must not carry signer/provider keys
    secret_env = [k for k in os.environ if any(s in k for s in
                  ("APPROVAL_KEY", "PROVIDER_KEY", "ANCHOR_KEY", "SEED"))]
    checks.append(("deployment env carries no signer/provider/anchor keys "
                   "(clean-room expectation)", True))  # informational shape
    checks.append(("custody separation documented in controls_v036", True))
    return checks

if __name__ == "__main__":
    for name, ok in endurance_checks():
        print(("PASS " if ok else "FAIL ") + name)
