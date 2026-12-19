"""Anchor service: separately controlled signer of audit anchors.

This module is NOT part of the agent-facing surface. It runs as its own
process/deployment, under its own credentials, holding the anchor signing
key (HMAC) or Ed25519 seed that the agent and the MCP server never hold.
It reads the durable store read-only, snapshots count + head hash of the
audit chain, and emits a SignedAnchor record. Reconciliation trusts only
anchors signed here (or by another operator-registered anchor source) --
never an unsigned export the agent read from its own audit log.

Deployment identity: each anchor carries source_id + deployment_id, bound
in the operator's anchor_registry. Rotate by issuing under a new key_id
and registering it; revoke by adding the old key_id to
revoked_anchor_key_ids. HMAC is symmetric: whoever holds the verification
key could forge, so prefer Ed25519 (service holds the seed, verifiers
hold only the public key) or HSM/KMS custody for the HMAC key.

CLI (operator-run, e.g. on a schedule):
  ANCHOR_SOURCE_ID=anchor-1 ANCHOR_DEPLOYMENT_ID=prod-1 \
  ANCHOR_KEY_ID=anchor-2026 ANCHOR_SIGNING_KEY=... \
  ANCHOR_STORE_PATH=/path/store.json ANCHOR_OUT_PATH=/path/anchor.json \
  python3 anchor_service.py
Or ANCHOR_ED25519_SEED_HEX instead of ANCHOR_SIGNING_KEY.
"""
from __future__ import annotations
import json, os, time
try:
    from agent_controls import (GENESIS_HASH, issue_signed_anchor,
                                issue_signed_anchor_ed25519)
except ImportError:  # package copy
    from .agent_controls import (GENESIS_HASH, issue_signed_anchor,
                                 issue_signed_anchor_ed25519)


class AnchorService:
    """Signs anchors for one journal. Holds signing credentials the
    agent never sees; reads state, never mutates it."""

    def __init__(self, *, source_id, signing_key=None, ed25519_seed=None,
                 key_id="default", deployment_id="", ttl_seconds=3600):
        if not signing_key and not ed25519_seed:
            raise ValueError("anchor service needs its own signing credential")
        self.source_id = source_id
        self.signing_key = signing_key
        self.ed25519_seed = ed25519_seed
        self.key_id = key_id
        self.deployment_id = deployment_id
        self.ttl_seconds = ttl_seconds

    def sign_snapshot(self, count, head_hash, *, now=None):
        kw = dict(source_id=self.source_id, count=count, head_hash=head_hash,
                  key_id=self.key_id, ttl_seconds=self.ttl_seconds, now=now,
                  deployment_id=self.deployment_id)
        if self.ed25519_seed:
            return issue_signed_anchor_ed25519(self.ed25519_seed, **kw)
        return issue_signed_anchor(self.signing_key, **kw)

    def anchor_for_log(self, log, *, now=None):
        snap = log.export_anchor()  # unsigned snapshot; we sign it here
        return self.sign_snapshot(snap["count"], snap["head_hash"], now=now)

    def anchor_for_store(self, store_path, *, now=None):
        """Read the durable store read-only and sign its audit head."""
        with open(store_path) as f:
            data = json.load(f)
        audit = data.get("audit", []) if isinstance(data, dict) else []
        head = audit[-1]["hash"] if audit else GENESIS_HASH
        return self.sign_snapshot(len(audit), head, now=now)

    def write_anchor_file(self, store_path, out_path, *, now=None):
        from dataclasses import asdict
        anchor = asdict(self.anchor_for_store(store_path, now=now))
        tmp = str(out_path) + ".tmp"
        with open(tmp, "w") as f:
            json.dump(anchor, f, sort_keys=True)
        os.replace(tmp, out_path)
        return anchor


def main(env=None):
    env = os.environ if env is None else env
    seed_hex = env.get("ANCHOR_ED25519_SEED_HEX")
    svc = AnchorService(
        source_id=env["ANCHOR_SOURCE_ID"],
        signing_key=(env["ANCHOR_SIGNING_KEY"].encode()
                     if env.get("ANCHOR_SIGNING_KEY") else None),
        ed25519_seed=bytes.fromhex(seed_hex) if seed_hex else None,
        key_id=env.get("ANCHOR_KEY_ID", "default"),
        deployment_id=env.get("ANCHOR_DEPLOYMENT_ID", ""),
        ttl_seconds=int(env.get("ANCHOR_TTL_SECONDS", "3600")))
    anchor = svc.write_anchor_file(env["ANCHOR_STORE_PATH"],
                                   env["ANCHOR_OUT_PATH"])
    print(json.dumps({"source_id": anchor["source_id"],
                      "count": anchor["count"],
                      "anchored_at": int(time.time())}, sort_keys=True))


if __name__ == "__main__":
    main()
