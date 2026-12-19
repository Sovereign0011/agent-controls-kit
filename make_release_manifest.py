"""Build RELEASE_MANIFEST.json: sha256 of every release file, pinned
base commit, local-state pin, and a manifest self-hash signature.

    python3 make_release_manifest.py <pinned-base-commit-sha>

Version 0.3.6 is published on top of the v0.3.4 base commit. The
manifest therefore pins BOTH: ``pinned_commit`` (the exact published
base commit) and ``local_state`` (published version whose file hashes
below are the exact release state). ``manifest_sha256`` is
the sha256 of the canonical manifest body without that field;
reproduce.py recomputes and verifies it (signature verification), so
editing any hash, the version, or the pin breaks verification. It is
an integrity self-hash, not a keyed signature -- no signing key is
claimed. Run make_sbom.py first; SBOM.json is a release file.
"""
from __future__ import annotations
import hashlib, json, os, sys, tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
RELEASE_FILES = [
    "README.md", "QUICKSTART.md", "LICENSE", "LICENSING.md", "SUPPORT.md",
    "RELEASE_NOTES.md", "INDEPENDENT_REVIEW.md", "REVIEWS.md",
    "THREAT_MODEL.md", "SECURITY.md", "RUNBOOKS.md", "REGULATORY.md",
    "COVERAGE.md", "PILOT_REPORT.md", "PILOT_EVIDENCE_LOG.md",
    "DEPLOYMENT_EVIDENCE.md", "SBOM.json",
    "agent_controls.py", "anchor_service.py", "execution_service.py",
    "sandbox_pilot.py", "deployment_check.py", "reproduce.py",
    "make_release_manifest.py", "make_sbom.py", "test_agent_controls.py",
    "test_fuzz_properties.py",
        "test_adversarial_matrix.py", "controls_v036.py", "endurance.py",
    "clean_room_dryrun.py", "test_v036.py",
    "examples/01_first_authorize.py", "examples/02_signed_approval.py",
    "examples/03_mcp_stdio.py",
    "mcp/pyproject.toml", "mcp/server.json", "mcp/README.md",
    "mcp/test_mcp_server.py",
    "mcp/src/agent_controls_kit/__init__.py",
    "mcp/src/agent_controls_kit/__main__.py",
    "mcp/src/agent_controls_kit/agent_controls.py",
    "mcp/src/agent_controls_kit/anchor_service.py",
    "mcp/src/agent_controls_kit/execution_service.py",
    "mcp/src/agent_controls_kit/sandbox_pilot.py",
    "mcp/src/agent_controls_kit/server.py",
]


def manifest_body(pinned):
    with open(os.path.join(HERE, "mcp", "pyproject.toml"), "rb") as f:
        version = tomllib.load(f)["project"]["version"]
    files = {}
    for rel in RELEASE_FILES:
        full = os.path.join(HERE, rel)
        if not os.path.exists(full):
            raise SystemExit(f"release file missing: {rel}")
        files[rel] = hashlib.sha256(open(full, "rb").read()).hexdigest()
    return {"name": "agent-controls-kit", "version": version,
            "pinned_commit": pinned,
            "local_state": f"published-v{version}-on-{pinned}",
            "published": True, "files": files}


def sign_manifest(body):
    return hashlib.sha256(json.dumps(
        body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def main():
    pinned = sys.argv[1] if len(sys.argv) > 1 else "unpinned"
    body = manifest_body(pinned)
    body["manifest_sha256"] = sign_manifest(body)
    with open(os.path.join(HERE, "RELEASE_MANIFEST.json"), "w") as f:
        json.dump(body, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"RELEASE_MANIFEST.json: {len(body['files'])} files, "
          f"version {body['version']}, pinned base {pinned}, "
          f"local state {body['local_state']}, "
          f"manifest {body['manifest_sha256'][:16]}...")


if __name__ == "__main__":
    main()
