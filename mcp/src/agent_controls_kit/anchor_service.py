"""Anchor service: separately controlled signer of audit anchors.

This module is NOT part of the agent-facing surface. It runs as its own
process/deployment, under its own credentials, holding the anchor signing
credential that the agent and the MCP server never hold. It reads the
durable store read-only, snapshots count + head hash of the audit chain,
and emits a SignedAnchor record. Reconciliation trusts only anchors
signed here (or by another operator-registered anchor source) -- never
an unsigned export the agent read from its own audit log.

Durable anchoring (v0.3.3, hardened v0.3.5): with ``history_path``
set, every anchor is appended to an append-only, hash-chained anchor
history (JSON lines, fsynced) under a cross-process file lock held
across the complete read/check/append/checkpoint sequence, so two
anchor processes cannot interleave a rollback or fork. Sequence
numbers are validated (seq == position, no gaps). Count is monotonic:
below the last recorded count is a rollback and is refused; same count
with a different head is a fork and is refused; same count and head is
idempotent. Each record chains to the previous record hash.

Separately retained latest checkpoint (v0.3.5): after every append the
service writes a signed checkpoint (seq, count, head, record hash) to
``checkpoint_path`` (default: history_path + ".checkpoint.json") --
retain that file on independent storage from the history. A history
truncated to an earlier valid prefix (tail deletion / prefix rollback)
no longer matches the checkpoint and verification fails; appending
onto a truncated history is refused. A nonempty history with no
checkpoint fails closed.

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
  ANCHOR_CHECKPOINT_PATH=/independent/anchor-checkpoint.json \
  python3 anchor_service.py
"""
from __future__ import annotations
import fcntl, hashlib, hmac, json, os, time
from dataclasses import asdict
try:
    from agent_controls import (GENESIS_HASH, ed25519_public_key,
                                ed25519_sign, ed25519_verify,
                                issue_signed_anchor,
                                issue_signed_anchor_ed25519,
                                signed_anchor_from_dict)
except ImportError:  # package copy
    from .agent_controls import (GENESIS_HASH, ed25519_public_key,
                                 ed25519_sign, ed25519_verify,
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
                 history_path=None, checkpoint_path=None):
        if not signing_key and not ed25519_seed:
            raise ValueError("anchor service needs its own signing credential")
        self.source_id = source_id
        self.signing_key = signing_key
        self.ed25519_seed = ed25519_seed  # preferred: asymmetric default
        self.key_id = key_id
        self.deployment_id = deployment_id
        self.ttl_seconds = ttl_seconds
        self.history_path = history_path
        self.checkpoint_path = checkpoint_path or (
            history_path + ".checkpoint.json" if history_path else None)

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
    def _history_lock(self):
        """Cross-process lock held across read/check/append/checkpoint."""
        path = self.history_path
        class _FL:
            def __enter__(s):
                s.f = open(path + ".lock", "a+") if path else None
                if s.f: fcntl.flock(s.f, fcntl.LOCK_EX)
                return s
            def __exit__(s, *a):
                if s.f: fcntl.flock(s.f, fcntl.LOCK_UN); s.f.close()
        return _FL()

    def _read_history_unlocked(self):
        if not self.history_path or not os.path.exists(self.history_path):
            return []
        records = []
        with open(self.history_path) as f:
            for line in f:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
        return records

    def read_history(self):
        with self._history_lock():
            return self._read_history_unlocked()

    # -- separately retained signed latest checkpoint ----------------------
    def _checkpoint_body(self, record):
        anchor = record["anchor"]
        return {"source_id": self.source_id,
                "deployment_id": self.deployment_id,
                "key_id": self.key_id, "scheme": self.scheme,
                "seq": record["seq"], "count": anchor["count"],
                "head_hash": anchor["head_hash"],
                "record_hash": record["record_hash"],
                "prev_record_hash": record["prev_record_hash"]}

    def _sign_checkpoint(self, body):
        msg = json.dumps(body, sort_keys=True,
                         separators=(",", ":")).encode()
        if self.ed25519_seed:
            return ed25519_sign(self.ed25519_seed, msg).hex()
        return hmac.new(self.signing_key, msg, hashlib.sha256).hexdigest()

    def _checkpoint_signature_ok(self, checkpoint):
        body = {k: checkpoint.get(k) for k in
                ("source_id", "deployment_id", "key_id", "scheme", "seq",
                 "count", "head_hash", "record_hash", "prev_record_hash")}
        msg = json.dumps(body, sort_keys=True,
                         separators=(",", ":")).encode()
        sig = checkpoint.get("signature", "")
        if body["scheme"] == "ed25519":
            if not self.ed25519_seed:
                return False
            try:
                return ed25519_verify(ed25519_public_key(self.ed25519_seed),
                                      msg, bytes.fromhex(sig))
            except ValueError:
                return False
        if not self.signing_key:
            return False
        expect = hmac.new(self.signing_key, msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expect, sig)

    def _read_checkpoint_unlocked(self):
        if not self.checkpoint_path or not os.path.exists(self.checkpoint_path):
            return None
        with open(self.checkpoint_path) as f:
            return json.load(f)

    def read_checkpoint(self):
        with self._history_lock():
            return self._read_checkpoint_unlocked()

    def _write_checkpoint_unlocked(self, record):
        if not self.checkpoint_path:
            return None
        body = self._checkpoint_body(record)
        checkpoint = dict(body, signature=self._sign_checkpoint(body),
                          checkpointed_at=time.time())
        tmp = self.checkpoint_path + f".tmp{os.getpid()}"
        with open(tmp, "w") as f:
            json.dump(checkpoint, f, sort_keys=True)
            f.flush(); os.fsync(f.fileno())
        os.replace(tmp, self.checkpoint_path)
        dfd = os.open(os.path.dirname(os.path.abspath(self.checkpoint_path)),
                      os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
        return checkpoint

    def _check_checkpoint_unlocked(self, history):
        """(ok, reason). Checkpoint must match the history tail exactly:
        a truncated prefix, a deleted tail, or a missing checkpoint
        over nonempty history all fail closed."""
        if not self.history_path:
            return True, "no durable history configured"
        checkpoint = self._read_checkpoint_unlocked()
        if not history:
            if checkpoint is not None:
                return False, ("anchor checkpoint present but history empty "
                               "(history deleted / prefix rollback)")
            return True, "empty history, no checkpoint yet"
        if checkpoint is None:
            return False, ("anchor checkpoint missing over nonempty history "
                           "(fail closed; retain checkpoint independently)")
        if not self._checkpoint_signature_ok(checkpoint):
            return False, "anchor checkpoint signature invalid"
        if (checkpoint.get("source_id") != self.source_id
                or checkpoint.get("deployment_id") != self.deployment_id
                or checkpoint.get("key_id") != self.key_id
                or checkpoint.get("scheme") != self.scheme):
            return False, "anchor checkpoint identity mismatch"
        last = history[-1]
        if (checkpoint.get("seq") != last.get("seq")
                or checkpoint.get("count") != last["anchor"]["count"]
                or checkpoint.get("head_hash") != last["anchor"]["head_hash"]
                or checkpoint.get("record_hash") != last.get("record_hash")):
            return False, ("anchor history tail does not match separately "
                           "retained checkpoint (tail deletion / prefix "
                           "rollback detected)")
        return True, "checkpoint matches history tail"

    def append_history(self, anchor):
        """Append a signed anchor with monotonic enforcement under the
        cross-process lock. Returns (record, appended). Raises
        AnchorRollbackRefused on rollback, fork, or a history that no
        longer matches its separately retained checkpoint."""
        anchor_dict = asdict(anchor) if not isinstance(anchor, dict) else anchor
        with self._history_lock():
            history = self._read_history_unlocked()
            ok, why = self._verify_unlocked(history, full_signatures=False)
            if not ok:
                raise AnchorRollbackRefused(
                    f"refusing to append onto unverifiable history: {why}")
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
                self._write_checkpoint_unlocked(record)
            return record, True

    def _verify_unlocked(self, history, *, full_signatures=True):
        prev, last_count = GENESIS_HASH, -1
        pub = (ed25519_public_key(self.ed25519_seed)
               if self.ed25519_seed else None)
        for index, record in enumerate(history):
            if record.get("seq") != index + 1:
                return False, (f"anchor history seq invalid at position "
                               f"{index + 1}: seq={record.get('seq')!r} "
                               f"(gap, duplication, or reordering)")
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
            # Append path verifies chain/seq/checkpoint + tail signature
            # only (record hashes + signed checkpoint bind the prefix);
            # verify_history() checks every signature.
            if full_signatures or index == len(history) - 1:
                ok, why = anchor.valid(self.signing_key,
                                       now=anchor.issued_at, public_key=pub)
                if not ok:
                    return False, f"anchor history signature invalid: {why}"
            prev = record["record_hash"]
        ok, why = self._check_checkpoint_unlocked(history)
        if not ok:
            return False, why
        return True, (f"{len(history)} anchors, seq valid, monotonic, "
                      f"chain intact, {why}")

    def verify_history(self, *, now=None):
        """(ok, reason): seq valid, hash chain intact, counts strictly
        monotonic, every anchor signature valid, and the tail matches
        the separately retained signed checkpoint."""
        with self._history_lock():
            return self._verify_unlocked(self._read_history_unlocked())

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
        history_path=env.get("ANCHOR_HISTORY_PATH") or None,
        checkpoint_path=env.get("ANCHOR_CHECKPOINT_PATH") or None)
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
