"""Clean-room reviewer onboarding dry-run (v0.3.6 local).

Simulates a human reviewer who downloads the kit and uses it unaided:
copies the tree to a fresh temp dir, strips environment to a minimal
set, then follows only the shipped docs: QUICKSTART example,
reproduce.py, authorize + kill switch, and break-it checks (tamper
audit -> verify fails; duplicate -> refused). No network, no author
help, no real funds. Exit 0 only if every step passes.

    python3 clean_room_dryrun.py [--keep]
"""
from __future__ import annotations
import json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SKIP = {"__pycache__", "build", "monetization", ".git"}

def main():
    keep = "--keep" in sys.argv
    tmp = tempfile.mkdtemp(prefix="agent-controls-cleanroom-")
    dest = os.path.join(tmp, "kit")
    shutil.copytree(HERE, dest, ignore=lambda d, names:
                    [n for n in names if n in SKIP or n.endswith(".pyc")])
    env = {"PATH": os.environ.get("PATH", ""), "HOME": tmp,
           "PYTHONDONTWRITEBYTECODE": "1"}
    steps = []
    def run(label, argv, expect=0):
        out = subprocess.run(argv, cwd=dest, env=env, capture_output=True,
                             text=True, timeout=600)
        ok = out.returncode == expect
        steps.append((label, ok))
        print(("PASS " if ok else "FAIL ") + label)
        if not ok:
            print(out.stdout[-2000:]); print(out.stderr[-2000:])
        return out
    # 1. Docs present and self-contained
    for doc in ("README.md", "QUICKSTART.md", "LICENSE"):
        ok = os.path.exists(os.path.join(dest, doc))
        steps.append((f"doc {doc} present", ok)); print(("PASS " if ok else "FAIL ") + f"doc {doc}")
    # 2. QUICKSTART first example, unaided
    run("quickstart example 01", [sys.executable, "examples/01_first_authorize.py"])
    run("quickstart example 02 signed approval",
        [sys.executable, "examples/02_signed_approval.py"])
    # 3. Auditor reproduction (manifest + suites)
    run("reproduce.py", [sys.executable, "reproduce.py"])
    # 4. Authorize + kill + break-it, fresh interpreter, only public API
    probe = r'''
import json
from agent_controls import AgentAuthorization
a = AgentAuthorization(agent_id="reviewer-agent", budget_total="1000",
    per_transaction_cap="400", expires_at=9999999999,
    allowed_purposes=frozenset({"housing"}),
    human_approval_threshold="10000",
    collective_approval_threshold="100000")
r1 = a.propose(idempotency_key="k1", amount="100", purpose="housing", payee="landlord")
assert r1["allowed"], r1
dup = a.propose(idempotency_key="k1", amount="100", purpose="housing", payee="landlord")
assert not dup["allowed"], "duplicate must be refused"
over = a.propose(idempotency_key="k2", amount="999", purpose="housing", payee="x")
assert not over["allowed"], "cap must refuse"
assert a.log.verify(), "chain must verify before tamper"
a.log._entries[0]["detail"]["amount"] = "99999"
assert not a.log.verify(), "tamper must break chain"
a.kill()
after = a.propose(idempotency_key="k3", amount="10", purpose="housing", payee="x")
assert not after["allowed"], "kill switch must stop everything"
print(json.dumps({"clean_room_probe": "ok", "spent": str(a.spent)}))
'''
    run("authorize/kill/break probe", [sys.executable, "-c", probe])
    ok = all(v for _, v in steps)
    print(f"\nCLEAN-ROOM DRY-RUN {'PASSED' if ok else 'FAILED'} "
          f"({sum(v for _,v in steps)}/{len(steps)} steps, fresh temp env, "
          f"minimal environment, no network)")
    if keep: print("kept at", dest)
    else: shutil.rmtree(tmp, ignore_errors=True)
    return 0 if ok else 1
if __name__ == "__main__":
    raise SystemExit(main())
