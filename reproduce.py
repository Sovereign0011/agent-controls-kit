"""Auditor one-command reproduction.

    python3 reproduce.py            # suites + manifest verification
    python3 reproduce.py --full     # also fuzz/property + 30-day pilot

Runs the shipped suites, verifies RELEASE_MANIFEST.json hashes against
the files on disk, and reports the Ed25519 backend actually in use.
Exit code 0 only if everything passes. No network, no real funds.
"""
from __future__ import annotations
import hashlib, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def run(label, argv):
    print(f"\n== {label}: {' '.join(argv)}")
    out = subprocess.run(argv, cwd=HERE, capture_output=True, text=True)
    tail = [l for l in out.stdout.strip().splitlines() if l.strip()][-3:]
    for line in tail:
        print("   " + line)
    if out.returncode != 0:
        print(out.stdout[-3000:]); print(out.stderr[-3000:])
    print(("PASS " if out.returncode == 0 else "FAIL ") + label)
    return out.returncode == 0


def verify_manifest():
    path = os.path.join(HERE, "RELEASE_MANIFEST.json")
    if not os.path.exists(path):
        print("\n== manifest: RELEASE_MANIFEST.json missing")
        return False
    manifest = json.load(open(path))
    bad = []
    for rel, expect in sorted(manifest["files"].items()):
        full = os.path.join(HERE, rel)
        if not os.path.exists(full):
            bad.append(f"{rel} missing"); continue
        digest = hashlib.sha256(open(full, "rb").read()).hexdigest()
        if digest != expect:
            bad.append(f"{rel} hash mismatch")
    print(f"\n== manifest: version {manifest['version']}, "
          f"pinned commit {manifest['pinned_commit']}, "
          f"{len(manifest['files'])} files, "
          f"manifest sha256 {manifest['manifest_sha256'][:16]}...")
    for b in bad:
        print("   " + b)
    print(("PASS " if not bad else "FAIL ") + "release manifest hashes")
    return not bad


def main():
    full = "--full" in sys.argv
    from agent_controls import ed25519_backend_name
    print(f"Ed25519 backend in use: {ed25519_backend_name()}")
    ok = True
    ok &= run("core suite", [sys.executable, "test_agent_controls.py"])
    ok &= run("MCP suite", [sys.executable, "mcp/test_mcp_server.py"])
    ok &= run("sandbox pilot", [sys.executable, "sandbox_pilot.py"])
    ok &= run("deployment check", [sys.executable, "deployment_check.py"])
    ok &= run("example 01", [sys.executable, "examples/01_first_authorize.py"])
    ok &= run("example 02", [sys.executable, "examples/02_signed_approval.py"])
    ok &= run("example 03", [sys.executable, "examples/03_mcp_stdio.py"])
    if full:
        ok &= run("fuzz/property", [sys.executable, "test_fuzz_properties.py"])
        ok &= run("30-day pilot evidence",
                  [sys.executable, "sandbox_pilot.py", "--days", "30"])
    ok &= verify_manifest()
    print("\nREPRODUCTION " + ("PASSED" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
