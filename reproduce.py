"""Auditor one-command reproduction.

    python3 reproduce.py            # suites + manifest verification
    python3 reproduce.py --full     # also fuzz/property + 30-day pilot
    python3 reproduce.py --commit <sha>   # enforce exact pinned commit

Runs the shipped suites and enforces exact manifest match: every file
hash, the manifest self-hash signature (recomputed over the canonical
body), version agreement across manifest/pyproject/README/package,
SBOM freshness, and the pinned base commit (against --commit or
AGENT_CONTROLS_EXPECTED_COMMIT when given, and against git HEAD when
this is a git checkout). Exit code 0 only if everything passes.
No network, no real funds.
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


def verify_manifest(expected_commit=None, *, root=None, manifest_path=None):
    root = root or HERE
    path = manifest_path or os.path.join(root, "RELEASE_MANIFEST.json")
    if not os.path.exists(path):
        print("\n== manifest: RELEASE_MANIFEST.json missing")
        return False
    manifest = json.load(open(path))
    bad = []
    # Signature verification: manifest_sha256 must be the sha256 of the
    # canonical body without that field. Editing any hash, the version,
    # or the pin without re-signing breaks this.
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    expect_sig = hashlib.sha256(json.dumps(
        body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if manifest.get("manifest_sha256") != expect_sig:
        bad.append("manifest signature (self-hash) mismatch")
    # Exact-commit pin enforcement.
    pinned = manifest.get("pinned_commit", "")
    expected = expected_commit or os.environ.get(
        "AGENT_CONTROLS_EXPECTED_COMMIT")
    if expected and pinned != expected:
        bad.append(f"pinned commit {pinned} != expected {expected}")
    git = subprocess.run(["git", "-C", root, "rev-parse", "HEAD"],
                         capture_output=True, text=True)
    if git.returncode == 0 and git.stdout.strip() != pinned:
        bad.append(f"git HEAD {git.stdout.strip()} != pinned {pinned}")
    # Version agreement: manifest == pyproject == README == package.
    import tomllib
    with open(os.path.join(root, "mcp", "pyproject.toml"), "rb") as f:
        version = tomllib.load(f)["project"]["version"]
    if manifest.get("version") != version:
        bad.append(f"manifest version {manifest.get('version')} != {version}")
    readme = open(os.path.join(root, "README.md")).read()
    import re
    if not re.search(rf"Version {re.escape(version)}(?![0-9])", readme):
        bad.append("README version does not match manifest/pyproject")
    init = open(os.path.join(
        root, "mcp", "src", "agent_controls_kit", "__init__.py")).read()
    if f'__version__ = "{version}"' not in init:
        bad.append("package __version__ does not match manifest/pyproject")
    if manifest.get("local_state") != f"published-v{version}-on-{pinned}":
        bad.append("local_state pin does not match version + pinned commit")
    for rel, expect in sorted(manifest["files"].items()):
        full = os.path.join(root, rel)
        if not os.path.exists(full):
            bad.append(f"{rel} missing"); continue
        digest = hashlib.sha256(open(full, "rb").read()).hexdigest()
        if digest != expect:
            bad.append(f"{rel} hash mismatch")
    print(f"\n== manifest: version {manifest['version']}, "
          f"pinned base commit {pinned}, "
          f"local state {manifest.get('local_state')}, "
          f"{len(manifest['files'])} files, "
          f"manifest sha256 {manifest['manifest_sha256'][:16]}...")
    for b in bad:
        print("   " + b)
    print(("PASS " if not bad else "FAIL ") +
          "release manifest exact match + signature")
    return not bad


def main():
    full = "--full" in sys.argv
    expected_commit = None
    if "--commit" in sys.argv:
        expected_commit = sys.argv[sys.argv.index("--commit") + 1]
    from agent_controls import ed25519_backend_name
    print(f"Ed25519 backend in use: {ed25519_backend_name()}")
    ok = True
    # Manifest verified BEFORE suites: deployment/pilot checks rewrite
    # their evidence logs, which must not invalidate the shipped pin.
    ok &= verify_manifest(expected_commit)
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
    ok &= run("v0.3.6 custody/red-team/pool/endurance", [sys.executable, "test_v036.py"])
    ok &= run("adversarial matrix", [sys.executable, "test_adversarial_matrix.py"])
    ok &= run("SBOM current", [sys.executable, "make_sbom.py", "--check"])
    print("\nREPRODUCTION " + ("PASSED" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
