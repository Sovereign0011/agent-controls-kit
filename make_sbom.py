"""Generate SBOM.json (CycloneDX-shaped) for the kit.

    python3 make_sbom.py            # write SBOM.json
    python3 make_sbom.py --check    # fail if SBOM.json is stale

The kit has no required third-party dependencies: the core is Python
standard library only. The optional crypto extra (PyNaCl, or
cryptography as an alternative backend) is declared, not vendored.
Components list every shipped source file with its sha256, so the SBOM
is also a file inventory an auditor can diff against the manifest.
"""
from __future__ import annotations
import hashlib, json, os, sys, tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE_FILES = [
    "agent_controls.py", "anchor_service.py", "execution_service.py",
    "sandbox_pilot.py", "deployment_check.py", "reproduce.py",
    "make_release_manifest.py", "make_sbom.py",
    "mcp/src/agent_controls_kit/__init__.py",
    "mcp/src/agent_controls_kit/__main__.py",
    "mcp/src/agent_controls_kit/agent_controls.py",
    "mcp/src/agent_controls_kit/anchor_service.py",
    "mcp/src/agent_controls_kit/execution_service.py",
    "mcp/src/agent_controls_kit/sandbox_pilot.py",
    "mcp/src/agent_controls_kit/server.py",
]


def build_sbom():
    with open(os.path.join(HERE, "mcp", "pyproject.toml"), "rb") as f:
        project = tomllib.load(f)["project"]
    components = []
    for rel in SOURCE_FILES:
        digest = hashlib.sha256(
            open(os.path.join(HERE, rel), "rb").read()).hexdigest()
        components.append({
            "type": "file", "name": rel,
            "hashes": [{"alg": "SHA-256", "content": digest}],
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        })
    for extra, deps in sorted(project.get("optional-dependencies", {}).items()):
        for dep in deps:
            components.append({
                "type": "library", "name": dep, "scope": "optional",
                "properties": [{"name": "extra", "value": extra},
                               {"name": "vendored", "value": "false"}],
            })
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {
            "component": {
                "type": "application", "name": project["name"],
                "version": project["version"],
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "properties": [
                    {"name": "required-dependencies", "value": "none"},
                    {"name": "runtime",
                     "value": f"python {project['requires-python']}"},
                    {"name": "author",
                     "value": project["authors"][0]["name"]},
                ],
            },
        },
        "components": components,
    }


def main():
    sbom = build_sbom()
    path = os.path.join(HERE, "SBOM.json")
    rendered = json.dumps(sbom, indent=2, sort_keys=True) + "\n"
    if "--check" in sys.argv:
        current = open(path).read() if os.path.exists(path) else ""
        if current != rendered:
            print("SBOM.json is stale; run python3 make_sbom.py")
            return 1
        print(f"SBOM.json current: {len(sbom['components'])} components, "
              f"version {sbom['metadata']['component']['version']}")
        return 0
    with open(path, "w") as f:
        f.write(rendered)
    print(f"SBOM.json: {len(sbom['components'])} components, "
          f"version {sbom['metadata']['component']['version']}, "
          f"no required dependencies")
    return 0


if __name__ == "__main__":
    sys.exit(main())
