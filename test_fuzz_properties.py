"""Seeded fuzz / property tests for the Agent Controls Kit.

Deterministic (fixed seed), dependency-free. These are property checks,
not a substitute for independent review or a coverage-guided fuzzer:
random mutations must never validate, invariants must hold under random
proposal streams, and malformed money must never be accepted.

Run: python3 test_fuzz_properties.py
"""
from __future__ import annotations
import copy, os, random, sys, time
from decimal import Decimal, InvalidOperation

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from agent_controls import (AgentAuthorization, AuditLog, ed25519_backend_name,
                            ed25519_public_key, ed25519_sign, ed25519_verify,
                            issue_approval, issue_signed_anchor, to_money,
                            transaction_fingerprint)

RNG = random.Random(20261219)
CHECKS = []
def check(name, ok):
    CHECKS.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name)
    assert ok, name

KEY = b"fuzz-approval-test-key-not-a-secret"

def make_auth(**kw):
    base = dict(agent_id="fuzz-agent", budget_total="1000",
                per_transaction_cap="400", expires_at=time.time() + 3600,
                allowed_purposes=frozenset({"operations", "travel"}),
                human_approval_threshold="100000",
                collective_approval_threshold="1000000",
                approval_key=KEY)
    base.update(kw)
    return AgentAuthorization(**base)

# 1. Money fuzz: accepted values are always finite, cent-quantized Decimals.
bad = 0
for _ in range(3000):
    s = "".join(RNG.choice("0123456789.-+eEabcdefNaInfity,_ ")
                for _ in range(RNG.randint(0, 14)))
    try:
        d = to_money(s)
        assert d.is_finite() and -d.as_tuple().exponent <= 2
    except (InvalidOperation, ValueError, ArithmeticError):
        pass
    except Exception:
        bad += 1
for v in (float("nan"), float("inf"), float("-inf"), True, None, [], {}):
    try:
        to_money(v); bad += 1
    except Exception:
        pass
check("fuzz: malformed money never accepted, accepted is cent-quantized",
      bad == 0)

# 2. Fingerprint binds every material field.
base = dict(agent_id="a", request_id="r1", amount="10.00", payee="vendor",
            purpose="operations", scope="spend", currency="USD",
            account_id="acct-1")
fp = transaction_fingerprint(**base)
check("property: fingerprint deterministic",
      fp == transaction_fingerprint(**base))
mutated = 0
for field, alt in [("agent_id", "b"), ("request_id", "r2"),
                   ("amount", "10.01"), ("payee", "Vendor"),
                   ("purpose", "travel"), ("scope", "refund"),
                   ("currency", "EUR"), ("account_id", "acct-2")]:
    m = dict(base); m[field] = alt
    mutated += transaction_fingerprint(**m) != fp
check("property: fingerprint changes when any material field changes",
      mutated == 8)

# 3. Approval mutation fuzz: no single-character mutation validates.
now = time.time()
appr = issue_approval(KEY, approver_id="op-1", role="human", amount="50",
                      payee="vendor", purpose="operations",
                      agent_id="fuzz-agent", request_id="req-fuzz",
                      now=now)
ok, _ = appr.valid(KEY, amount=Decimal("50.00"), payee="vendor",
                   purpose="operations", now=now, agent_id="fuzz-agent",
                   request_id="req-fuzz")
check("property: unmutated approval validates", ok)
forged = 0
for _ in range(300):
    m = copy.deepcopy(appr)
    field = RNG.choice(["signature", "fingerprint", "amount", "payee",
                        "purpose", "approver_id", "request_id", "currency"])
    v = getattr(m, field)
    i = RNG.randrange(len(v))
    setattr(m, field, v[:i] + RNG.choice("0123456789abcdefXYZ.-") + v[i+1:])
    if getattr(m, field) == v:
        continue
    ok, _ = m.valid(KEY, amount=Decimal("50.00"), payee="vendor",
                    purpose="operations", now=now, agent_id="fuzz-agent",
                    request_id="req-fuzz")
    forged += ok
check("fuzz: 300 mutated approvals, none validates", forged == 0)

# 4. Ed25519 mutation fuzz (whichever backend is installed).
seed = bytes(range(32, 64))
pk = ed25519_public_key(seed)
sig = ed25519_sign(seed, b"fuzz message")
check(f"property: ed25519 roundtrip via backend {ed25519_backend_name()}",
      ed25519_verify(pk, b"fuzz message", sig))
accepted = 0
for _ in range(40):  # pure-Python verify is slow; vetted backend runs more
    m = bytearray(sig)
    m[RNG.randrange(64)] ^= 1 << RNG.randrange(8)
    accepted += ed25519_verify(pk, b"fuzz message", bytes(m))
    accepted += ed25519_verify(pk, b"fuzz message",
                                bytes(RNG.randrange(256) for _ in range(64)))
    accepted += ed25519_verify(bytes(RNG.randrange(256) for _ in range(32)),
                                b"fuzz message", sig)
check("fuzz: mutated/random ed25519 signatures and keys never verify",
      accepted == 0)

# 5. Audit chain: random appends verify; tamper/truncation detected.
log = AuditLog()
for i in range(200):
    log.append(RNG.choice(["propose", "authorize", "refuse"]),
               {"i": i, "amount": str(RNG.randint(1, 9999))})
anchor = log.export_anchor()
check("property: 200-entry hash chain verifies against its anchor",
      log.verify(anchor))
tampered = AuditLog(entries=[dict(e, detail=dict(e["detail"]))
                             for e in log.entries])
tampered._entries[57]["detail"]["amount"] = "999999"
check("fuzz: single tampered audit entry breaks verification",
      not tampered.verify(anchor))
truncated = AuditLog(entries=[dict(e, detail=dict(e["detail"]))
                              for e in log.entries[:-3]])
check("property: truncated log fails against the full anchor",
      not truncated.verify(anchor))

# 6. Budget invariant under a random proposal stream.
auth = make_auth()
allowed_total = Decimal("0")
for i in range(500):
    amt = Decimal(RNG.randint(1, 60000)) / 100
    d = auth.propose(idempotency_key=f"fz-{i}", amount=str(amt),
                     purpose=RNG.choice(["operations", "travel", "other"]),
                     payee=RNG.choice(["vendor", "other-vendor"]))
    if d["allowed"]:
        allowed_total += amt
    assert auth.committed <= auth.budget_total, "budget overspent"
    assert auth.spent == 0, "authorization counted as execution"
check("property: 500 random proposals never overspend, spent stays 0",
      auth.committed == allowed_total and auth.log.verify())
d = auth.propose(idempotency_key="fz-0", amount="1", purpose="operations",
                 payee="vendor")
check("property: duplicate idempotency key refused in random stream",
      not d["allowed"])

# 7. No unsigned state transition, ever, under random attempts.
auth2 = make_auth()
auth2.propose(idempotency_key="t1", amount="10", purpose="operations",
              payee="vendor")
refused = 0
for _ in range(100):
    state = RNG.choice(["submitted", "accepted", "settled", "reversed",
                        "failed", "unknown_needs_reconciliation", "bogus"])
    d = auth2.transition("t1", state)  # no confirmation supplied
    refused += not d["allowed"]
check("fuzz: 100 unsigned transition attempts all refused, state intact",
      refused == 100 and auth2._keys["t1"]["state"] == "authorized")

# 8. Reconciliation: random statement rows against an empty journal are
#    named breaks; exact empty statement + signed anchor is zero.
auth3 = make_auth(anchor_registry={"anchor-1": {"key_ids": ["a-2026"],
                                                 "schemes": ["hmac-sha256"],
                                                 "deployment_id": "fz"}},
                  anchor_keys={"a-2026": b"fuzz-anchor-test-key"})
anchor3 = issue_signed_anchor(b"fuzz-anchor-test-key", source_id="anchor-1",
                              count=len(auth3.log.entries),
                              head_hash=auth3.log.head_hash(),
                              key_id="a-2026", deployment_id="fz")
rec = auth3.reconcile([], anchor=anchor3, expected_count=0,
                      expected_total="0")
check("property: empty statement + signed anchor reconciles zero",
      rec["unexplained"] == 0 and rec["anchor_trusted"])
rows = [{"idempotency_key": f"ghost-{i}", "amount": str(RNG.randint(1, 500)),
         "currency": "USD", "account_id": "", "provider_id": f"p-{i}",
         "state": "settled", "fee": None} for i in range(20)]
rec = auth3.reconcile(rows, anchor=anchor3)
check("fuzz: 20 ghost statement rows all named, none unexplained-away",
      rec["unexplained"] >= 20 and len(rec["breaks"]) >= 20)
rec = auth3.reconcile([], anchor=auth3.log.export_anchor())
check("property: unsigned self-anchor refused under fuzz harness too",
      not rec["anchor_trusted"] and rec["unexplained"] >= 1)

print(f"\n{sum(ok for _, ok in CHECKS)}/{len(CHECKS)} fuzz/property "
      f"checks passed (seed 20261219, backend {ed25519_backend_name()}).")
