"""Generate test-vectors/transparency/authenticated: proofs checked the way
aqta-verify-proof reports them, against signed heads and the record.

A proof document is not signed. Until 1.4.4 the CLI printed "valid inclusion
proof" for a proof checked only against the root carried in that same
document, so a self-consistent proof for a leaf the log never held passed, and
a signature in the document was never checked (red-team finding, 5 December
2026). These vectors pin the rule that replaced it, in both implementations:
VALID needs a signed head at the proof's size verified under the pinned key
and, for inclusion, a leaf bound to the record or a leaf hash; missing evidence
is UNAUTHENTICATED; contradicting evidence is INVALID.

Each vector: trusted_public_key, kind (inclusion or consistency), proof, heads,
optionally record or leaf_hash, and expect {status, reason}.

Synthetic heads are signed with the throwaway key of make-adversary-vectors.py
(private bytes 0..31). The tree's first two leaves are the log entries of the
conformance vectors valid/001-allowed.json (ATTESTATION-v1) and
action/valid/001-allowed.json (ACTION-v1), hashed here from the entry formats
written out below, independently of the verifier under test. Two vectors use
the live public head of 3 December 2026 and the red team's forged proofs
against it.

Before writing, every vector is checked with the Python verifier and must give
its expected status and reason; scripts/transparency-interop-sweep.mjs holds
the TypeScript verifier and both CLIs to the same.

  python3 scripts/make-authenticated-proof-vectors.py
"""
import base64
import hashlib
import json
import pathlib
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "packages" / "verify-receipt-py" / "src"))
from make_transparency_vectors_lib import consistency_path, inclusion_path, leaf_hash, merkle_root  # noqa: E402
from aqta_verify_receipt.proof_auth import (  # noqa: E402
    authenticate_consistency,
    authenticate_inclusion,
    record_leaf_hash,
)

OUT = ROOT / "test-vectors" / "transparency" / "authenticated"
TV = ROOT / "test-vectors"
KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
OTHER = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
L = 2**252 + 27742317777372353535851937790883648493


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


PUB = b64u(KEY.public_key().public_bytes_raw())


def canonical(o) -> bytes:
    # The vector records are ASCII with ASCII member names, so sorted keys,
    # compact separators and integer numbers are the canonical form.
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry(record: dict) -> bytes:
    payload = canonical({k: v for k, v in record.items() if k != "signature"})
    sig = record["signature"].encode("utf-8")
    if record["v"] == 1:  # receipt: tag, empty anchor, payload, signature
        return b"\x00" + (0).to_bytes(8, "big") + len(payload).to_bytes(8, "big") + payload + sig
    assert record["v"] == "action-1"
    return b"\x02" + len(payload).to_bytes(8, "big") + payload + sig


def head(leaves, stamp, key=KEY, plus_l=False):
    root = merkle_root(leaves)
    signed = b"aqta-sth-public-v1|" + str(len(leaves)).encode() + b"|" + root + b"|" + stamp.encode()
    sig = bytearray(key.sign(signed))
    if plus_l:
        sig[32:] = (int.from_bytes(sig[32:], "little") + L).to_bytes(32, "little")
    return {"v": 1, "log": "public", "tree_size": len(leaves), "root_hash": root.hex(),
            "timestamp": stamp, "signature": b64u(bytes(sig))}


def inclusion(leaves, index):
    return {"v": 1, "log": "public", "leaf_index": index, "tree_size": len(leaves),
            "leaf_hash": leaves[index].hex(), "root_hash": merkle_root(leaves).hex(),
            "audit_path": [h.hex() for h in inclusion_path(leaves, index)]}


def consistency(leaves, old, new):
    return {"v": 1, "log": "public", "old_size": old, "new_size": new,
            "old_root": merkle_root(leaves[:old]).hex(), "new_root": merkle_root(leaves[:new]).hex(),
            "consistency_path": [h.hex() for h in consistency_path(leaves, old, new)]}


def write(name, note, kind, proof, status, reason, *, heads=(), key=PUB, **extra):
    # key=None writes "trusted_public_key": null, a caller with no pinned key.
    vec = {"_note": note, "trusted_public_key": key, "kind": kind,
           "proof": proof, "heads": list(heads), **extra, "expect": {"status": status, "reason": reason}}
    if kind == "inclusion":
        got = authenticate_inclusion(
            proof, trusted_public_key=vec["trusted_public_key"], heads=vec["heads"],
            record=extra.get("record"), has_record="record" in extra, leaf_hash_hex=extra.get("leaf_hash"))
    else:
        got = authenticate_consistency(proof, trusted_public_key=vec["trusted_public_key"], heads=vec["heads"])
    assert (got.status, got.reason) == (status, reason), f"{name}: python says {got.status} ({got.reason})"
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(json.dumps(vec, indent=2, sort_keys=True) + "\n")
    print(f"  authenticated/{name}  -> {status}")


def main():
    receipt = json.loads((TV / "valid" / "001-allowed.json").read_text())
    action = json.loads((TV / "action" / "valid" / "001-allowed.json").read_text())
    leaves = [leaf_hash(entry(receipt)), leaf_hash(entry(action))] + [
        leaf_hash(f"filler-{i}".encode()) for i in range(2, 7)]
    # The independent derivation above and the verifier's must agree.
    assert record_leaf_hash(receipt) == (leaves[0].hex(), None)
    assert record_leaf_hash(action) == (leaves[1].hex(), None)
    h7 = head(leaves, "2026-12-05T09:00:00Z")
    h4 = head(leaves[:4], "2026-12-05T08:00:00Z")
    p0, p1, p5 = inclusion(leaves, 0), inclusion(leaves, 1), inclusion(leaves, 5)

    # A forged proof as the red team built it: a leaf the log never held, its
    # own audit path, and the root those produce. Self-consistent, unsigned.
    fake_leaves = list(leaves)
    fake_leaves[5] = leaf_hash(b"a record the log never held")
    forged = inclusion(fake_leaves, 5)

    write("inclusion-receipt-valid.json", "receipt record, its proof, and a signed head at that size: valid",
          "inclusion", p0, "valid", None, heads=[h7], record=receipt)
    write("inclusion-action-valid.json", "ACTION-v1 record, its proof, and a signed head at that size: valid",
          "inclusion", p1, "valid", None, heads=[h7], record=action)
    write("inclusion-leaf-hash-valid.json", "a leaf hash instead of the record binds the leaf: valid",
          "inclusion", p5, "valid", None, heads=[h7], leaf_hash=leaves[5].hex())
    write("inclusion-several-heads-valid.json", "several signed heads; the one at the proof's size authenticates its root",
          "inclusion", p0, "valid", None, heads=[h4, h7], record=receipt)
    write("inclusion-bare.json",
          "the documented one-liner before 1.4.4: a proof on its own. Its arithmetic holds against its own root, "
          "which nobody signed: not authenticated, never valid",
          "inclusion", p0, "unauthenticated", "root not authenticated: no signed tree head given")
    write("inclusion-no-leaf-binding.json", "a signed head but nothing to bind the leaf to: not authenticated",
          "inclusion", p0, "unauthenticated", "leaf not bound: no record or leaf hash given", heads=[h7])
    write("inclusion-record-no-head.json", "the record but no signed head: not authenticated",
          "inclusion", p0, "unauthenticated", "root not authenticated: no signed tree head given", record=receipt)
    write("inclusion-head-other-size.json", "a signed head at another size does not authenticate this root",
          "inclusion", p0, "unauthenticated", "root not authenticated: no signed head at tree size 7",
          heads=[h4], record=receipt)
    write("inclusion-forged-root.json",
          "the red team's forgery: a self-consistent proof for a leaf the log never held. A signed head at the same "
          "size has a different root",
          "inclusion", forged, "invalid",
          "the signed head at tree size 7 has a different root: this proof does not match the signed log",
          heads=[h7], leaf_hash=fake_leaves[5].hex())
    write("inclusion-wrong-record.json", "a genuine proof and a genuine head, but for a different record",
          "inclusion", p0, "invalid", "leaf_hash is not the supplied record's log entry", heads=[h7], record=action)
    write("inclusion-wrong-leaf-hash.json", "a genuine proof and head, and a leaf hash that is not this leaf",
          "inclusion", p0, "invalid", "leaf_hash does not match the supplied leaf hash", heads=[h7],
          leaf_hash=leaves[1].hex())
    write("inclusion-leaf-hash-malformed.json", "a leaf hash that is not 64 lowercase hex",
          "inclusion", p0, "invalid", "leaf hash must be 64 lowercase hex characters", heads=[h7],
          leaf_hash=leaves[0].hex().upper())
    write("inclusion-record-unknown-type.json", "a record whose v names no log entry type",
          "inclusion", p0, "invalid",
          "record type has no log entry this tool can derive (receipt, action, use or checkpoint)",
          heads=[h7], record={**receipt, "v": 2})
    write("inclusion-head-wrong-key.json", "a head signed by another key",
          "inclusion", p0, "invalid", "signed head 0: tree head signature check failed",
          heads=[head(leaves, "2026-12-05T09:00:00Z", key=OTHER)], record=receipt)
    write("inclusion-head-scalar-plus-l.json",
          "a genuine head signature with L added to S. TypeScript accepted it until 1.4.4",
          "inclusion", p0, "invalid", "signed head 0: tree head signature check failed",
          heads=[head(leaves, "2026-12-05T09:00:00Z", plus_l=True)], record=receipt)
    embedded = {**p0, "timestamp": h7["timestamp"], "signature": h7["signature"]}
    write("inclusion-embedded-head-valid.json",
          "a proof document carrying its own head signature over (size, root, timestamp), checked under the key",
          "inclusion", embedded, "valid", None, record=receipt)
    write("inclusion-embedded-head-forged.json",
          "a proof document carrying a signature that does not verify; before 1.4.4 it was never checked",
          "inclusion", {**p0, "timestamp": h7["timestamp"], "signature": "A" * 86}, "invalid",
          "embedded tree head: tree head signature check failed", record=receipt)
    write("inclusion-embedded-head-no-key.json", "an embedded head signature and no pinned key to check it",
          "inclusion", embedded, "unauthenticated",
          "root not authenticated: a signed head was given but no pinned key to check it", record=receipt, key=None)

    c47 = consistency(leaves, 4, 7)
    write("consistency-valid.json", "a consistency proof with a signed head at each end: valid",
          "consistency", c47, "valid", None, heads=[h4, h7])
    write("consistency-bare.json", "a consistency proof on its own: not authenticated",
          "consistency", c47, "unauthenticated", "roots not authenticated: no signed tree head given")
    write("consistency-old-end-unsigned.json", "a signed head for the new end only",
          "consistency", c47, "unauthenticated", "roots not authenticated: no signed head at tree size 4",
          heads=[h7])
    other4 = head([leaf_hash(b"x")] * 4, "2026-12-05T08:00:00Z")
    write("consistency-old-end-contradicted.json", "the signed head at the old size has a different root",
          "consistency", c47, "invalid",
          "the signed head at tree size 4 has a different root: this proof does not match the signed log",
          heads=[other4, h7])

    # The red team's proofs against the live public head of 3 December 2026.
    live = json.loads((HERE / "fixtures" / "live-sth-2026-12-03.json").read_text())
    fake = json.loads((HERE / "fixtures" / "redteam-forged-proof-2026-12-03.json").read_text())
    live_key = live["public_key"]
    write("live-forged-proof.json",
          "the red team's forged proof (leaf 206 of 6724, a root of its own) against the live signed head at 6724",
          "inclusion", fake, "invalid",
          "the signed head at tree size 6724 has a different root: this proof does not match the signed log",
          heads=[live], key=live_key, leaf_hash=fake["leaf_hash"])
    write("live-forged-proof-with-signature.json",
          "the same forgery carrying an all-zero signature, timestamp and key; the CLI printed valid without checking it",
          "inclusion", {**fake, "signature": "A" * 86, "timestamp": "2026-12-03T18:59:14Z", "public_key": live_key},
          "invalid", "embedded tree head: tree head signature check failed", key=live_key)
    live_sl = dict(live)
    raw = bytearray(base64.urlsafe_b64decode(live["signature"] + "=="))
    raw[32:] = (int.from_bytes(raw[32:], "little") + L).to_bytes(32, "little")
    live_sl["signature"] = b64u(bytes(raw))
    live_sl["_note"] = ("the live public head of 3 December 2026 with L added to the signature scalar S. "
                        "TypeScript accepted it until 1.4.4; Python refused it")
    live_sl["_trusted_public_key"] = live_key
    (ROOT / "test-vectors" / "transparency" / "invalid" / "sth-public-signature-scalar-plus-l.json").write_text(
        json.dumps(live_sl, indent=2, sort_keys=True) + "\n")
    print("  invalid/sth-public-signature-scalar-plus-l.json")


if __name__ == "__main__":
    main()
