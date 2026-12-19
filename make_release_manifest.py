"""Build RELEASE_MANIFEST.json: sha256 of every release file, pinned
commit, and a manifest self-hash. Run after any release change:

    python3 make_release_manifest.py <pinned-commit-sha>

The manifest is the exact-commit pin an independent reviewer checks
against: if any listed file differs by one byte, reproduction fails.
"""
from __future__ import annotations
import hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
RELEASE_FILES = [
    "README.md", "QUICKSTART.md", "LICENSE", "LICENSING.md", "SUPPORT.md",
    "RELEASE_NOTES.md", "INDEPENDENT_REVIEW.md", "REVIEWS.md",
    "THREAT_MODEL.md", "SECURITY.md", "RUNBOOKS.md", "REGULATORY.md",
    "COVERAGE.md", "PILOT_REPORT.md", "PILOT_EVIDENCE_LOG.md",
    "DEPLOYMENT_EVIDENCE.md",
    "agent_controls.py", "anchor_service.py", "execution_service.py",
    "sandbox_pilot.py", "deployment_check.py", "reproduce.py",
    "make_release_manifest.py", "test_agent_controls.py",
    "test_fuzz_properties.py",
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


def main():
    pinned = sys.argv[1] if len(sys.argv) > 1 else "unpinned"
    files = {}
    for rel in RELEASE_FILES:
        full = os.path.join(HERE, rel)
        if not os.path.exists(full):
            raise SystemExit(f"release file missing: {rel}")
        files[rel] = hashlib.sha256(open(full, "rb").read()).hexdigest()
    body = {"name": "agent-controls-kit", "version": "0.3.4",
            "pinned_commit": pinned, "files": files}
    body["manifest_sha256"] = hashlib.sha256(json.dumps(
        body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    with open(os.path.join(HERE, "RELEASE_MANIFEST.json"), "w") as f:
        json.dump(body, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"RELEASE_MANIFEST.json: {len(files)} files, version 0.3.4, "
          f"pinned {pinned}, manifest {body['manifest_sha256'][:16]}...")


if __name__ == "__main__":
    main()
