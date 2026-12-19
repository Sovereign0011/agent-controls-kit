"""Anchor service: separately controlled signer of audit anchors.

This module is NOT part of the agent-facing surface. It runs as its own
process/deployment, under its own credentials, holding the anchor signing
credential that the agent and the MCP server never hold. It reads the
durable store read-only, snapshots count + head hash of the audit chain,
and emits a SignedAnchor record. Reconciliation trusts only anchors
signed here (or by another operator-registered anchor source) -- never
an unsigned export the agent read from its own audit log.

Durable anchoring (v0.3.3): with ``history_path`` set, every anchor is
appended to an append-only, hash-chained anchor history (JSON lines,
fsynced). Count is monotonic: an anchor whose count is below the last
recorded count is a rollback and is refused; the same count with a
different head hash is a fork/rollback and is refused; the same count
and head is idempotent (the existing record is returned, nothing is
appended). Each history record chains to the previous record's hash,
so deleting or rewriting history breaks verification.

Asymmetric signing is the default: Ed25519 (service holds the seed,
verifiers hold only the public key). HMAC is symmetric -- whoever holds
the verification key could forge -- so the CLI refuses HMAC unless
ANCHOR_ALLOW_HMAC=1 is set explicitly by the operator.

Deployment identity: each anchor carries source_id + deployment_id,
bound in the operator's anchor_registry. Rotate by issuing under a new
key_id and registering it; revoke by adding the old key_id to
revoked_anchor_key_ids.

CLI (operator-run, e.g. on a schedule):
  ANCHOR_SOURCE_ID=anchor-1 ANCHOR_DEPLOYMENT_ID=prod-1 \
  ANCHOR_KEY_ID=anchor-2026 ANCHOR_ED25519_SEED_HEX=... \
  ANCHOR_STORE_PATH=/path/store.json ANCHOR_OUT_PATH=/path/anchor.json \
  ANCHOR_HISTORY_PATH=/path/anchor-history.jsonl \
  python3 anchor_service.py
"""
from __future__ import annotations
import hashlib, json, os, time
from dataclasses import asdict
try:
    from agent_controls import (GENESIS_HASH, ed25519_public_key,
                                issue_signed_anchor,
                                issue_signed_anchor_ed25519,
                                signed_anchor_from_dict)
except ImportError:  # package copy
    from .agent_controls import (GENESIS_HASH, ed25519_public_key,
                                 issue_signed_anchor,
                                 issue_signed_anchor_ed25519,
                                 signed_anchor_from_dict)


class AnchorRollbackRefused(Exception):
    """Anchor count/head would roll back or fork the recorded history."""


def _record_hash(prev_hash, anchor_dict):
    payload = prev_hash + json.dumps(anchor_dict, sort_keys=True,
                                     separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


class AnchorService:
    """Signs anchors for one journal. Holds signing credentials the
    agent never sees; reads state, never mutates it. With history_path,
    anchors are durably appended with monotonic rollback enforcement."""

    def __init__(self, *, source_id, signing_key=None, ed25519_seed=None,
                 key_id="default", deployment_id="", ttl_seconds=3600,
                 history_path=None):
        if not signing_key and not ed25519_seed:
            raise ValueError("anchor service needs its own signing credential")
        self.source_id = source_id
        self.signing_key = signing_key
        self.ed25519_seed = ed25519_seed  # preferred: asymmetric default
        self.key_id = key_id
        self.deployment_id = deployment_id
        self.ttl_seconds = ttl_seconds
        self.history_path = history_path

    @property
    def scheme(self):
        return "ed25519" if self.ed25519_seed else "hmac-sha256"

    def sign_snapshot(self, count, head_hash, *, now=None):
        kw = dict(source_id=self.source_id, count=count, head_hash=head_hash,
                  key_id=self.key_id, ttl_seconds=self.ttl_seconds, now=now,
                  deployment_id=self.deployment_id)
        if self.ed25519_seed:
            return issue_signed_anchor_ed25519(self.ed25519_seed, **kw)
        return issue_signed_anchor(self.signing_key, **kw)

    # -- durable append-only anchor history --------------------------------
    def read_history(self):
        if not self.history_path or not os.path.exists(self.history_path):
            return []
        records = []
        with open(self.history_path) as f:
            for line in f:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
        return records

    def append_history(self, anchor):
        """Append a signed anchor with monotonic enforcement. Returns
        (record, appended). Raises AnchorRollbackRefused on rollback or
        same-count/different-head fork."""
        anchor_dict = asdict(anchor) if not isinstance(anchor, dict) else anchor
        history = self.read_history()
        if history:
            last = history[-1]["anchor"]
            if anchor_dict["count"] < last["count"]:
                raise AnchorRollbackRefused(
                    f"anchor rollback refused: count {anchor_dict['count']} "
                    f"below recorded {last['count']}")
            if anchor_dict["count"] == last["count"]:
                if anchor_dict["head_hash"] != last["head_hash"]:
                    raise AnchorRollbackRefused(
                        "anchor fork refused: same count, different head")
                return history[-1], False  # idempotent, already recorded
        prev = history[-1]["record_hash"] if history else GENESIS_HASH
        record = {"seq": len(history) + 1, "prev_record_hash": prev,
                  "anchor": anchor_dict,
                  "record_hash": _record_hash(prev, anchor_dict)}
        if self.history_path:
            with open(self.history_path, "a") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")
                f.flush(); os.fsync(f.fileno())
        return record, True

    def verify_history(self, *, now=None):
        """(ok, reason): hash chain intact, counts strictly monotonic,
        every anchor signature valid under this service's credential."""
        history = self.read_history()
        prev, last_count = GENESIS_HASH, -1
        pub = (ed25519_public_key(self.ed25519_seed)
               if self.ed25519_seed else None)
        for record in history:
            if record.get("prev_record_hash") != prev:
                return False, "anchor history chain broken (record removed?)"
            if record.get("record_hash") != _record_hash(prev, record["anchor"]):
                return False, "anchor history record hash mismatch (rewritten?)"
            anchor = signed_anchor_from_dict(record["anchor"])
            if anchor is None:
                return False, "anchor history holds an unsigned record"
            if anchor.count <= last_count:
                return False, "anchor history count not monotonic (rollback)"
            last_count = anchor.count
            # Signature check independent of TTL: verify against a time
            # inside the anchor's own validity window.
            ok, why = anchor.valid(self.signing_key, now=anchor.issued_at,
                                   public_key=pub)
            if not ok:
                return False, f"anchor history signature invalid: {why}"
            prev = record["record_hash"]
        return True, f"{len(history)} anchors, monotonic, chain intact"

    def anchor_for_log(self, log, *, now=None):
        snap = log.export_anchor()  # unsigned snapshot; we sign it here
        anchor = self.sign_snapshot(snap["count"], snap["head_hash"], now=now)
        if self.history_path:
            self.append_history(anchor)
        return anchor

    def anchor_for_store(self, store_path, *, now=None):
        """Read the durable store read-only and sign its audit head."""
        with open(store_path) as f:
            data = json.load(f)
        audit = data.get("audit", []) if isinstance(data, dict) else []
        head = audit[-1]["hash"] if audit else GENESIS_HASH
        anchor = self.sign_snapshot(len(audit), head, now=now)
        if self.history_path:
            self.append_history(anchor)
        return anchor

    def write_anchor_file(self, store_path, out_path, *, now=None):
        anchor = asdict(self.anchor_for_store(store_path, now=now))
        tmp = str(out_path) + ".tmp"
        with open(tmp, "w") as f:
            json.dump(anchor, f, sort_keys=True)
            f.flush(); os.fsync(f.fileno())
        os.replace(tmp, out_path)
        return anchor


def main(env=None):
    env = os.environ if env is None else env
    seed_hex = env.get("ANCHOR_ED25519_SEED_HEX")
    signing_key = (env["ANCHOR_SIGNING_KEY"].encode()
                   if env.get("ANCHOR_SIGNING_KEY") else None)
    if signing_key and not seed_hex and env.get("ANCHOR_ALLOW_HMAC") != "1":
        raise SystemExit(
            "HMAC anchor signing is symmetric and not the default; set "
            "ANCHOR_ED25519_SEED_HEX, or ANCHOR_ALLOW_HMAC=1 to accept "
            "HMAC custody explicitly.")
    svc = AnchorService(
        source_id=env["ANCHOR_SOURCE_ID"],
        signing_key=signing_key,
        ed25519_seed=bytes.fromhex(seed_hex) if seed_hex else None,
        key_id=env.get("ANCHOR_KEY_ID", "default"),
        deployment_id=env.get("ANCHOR_DEPLOYMENT_ID", ""),
        ttl_seconds=int(env.get("ANCHOR_TTL_SECONDS", "3600")),
        history_path=env.get("ANCHOR_HISTORY_PATH") or None)
    anchor = svc.write_anchor_file(env["ANCHOR_STORE_PATH"],
                                   env["ANCHOR_OUT_PATH"])
    ok, why = svc.verify_history()
    print(json.dumps({"source_id": anchor["source_id"],
                      "scheme": anchor["scheme"],
                      "count": anchor["count"],
                      "history_ok": ok, "history": why,
                      "anchored_at": int(time.time())}, sort_keys=True))


if __name__ == "__main__":
    main()
