"""Authenticated proof checks: what aqta-verify-proof reports as "valid".

verify_inclusion_proof and verify_consistency_proof (transparency.py) check the
Merkle arithmetic against the roots the proof document itself carries. That
document is unsigned, so anyone can build a self-consistent proof for a leaf
the log never held, with a root of their choosing, and the arithmetic passes.
Until 1.4.4 the CLI printed "valid inclusion proof" for exactly that (red-team
finding, 5 December 2026).

Here a proof is VALID only when the arithmetic holds; every root it relies on
is the root of a signed tree head that verifies under the pinned issuer key,
at the same tree size; and, for inclusion, the leaf is bound to something the
caller holds: the record itself, whose log entry is hashed here, or a leaf
hash. Missing evidence is UNAUTHENTICATED, never valid. Contradicting evidence
(a signed head at the proof's size with a different root, a leaf that is not
the record's) is INVALID.

The check order is a cross-implementation contract with the TypeScript module
src/proof-auth.ts: the first failure wins, and both name the same reason for
the same input. scripts/transparency-interop-sweep.mjs holds them to it over
test-vectors/transparency/authenticated.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, List, Mapping, Optional, Sequence, Tuple

from .transparency import (
    _as_size,
    leaf_hash,
    verify_consistency_proof,
    verify_inclusion_proof,
    verify_signed_tree_head,
)
from .verifier import _canonical_bytes

_HEX64 = re.compile(r"^[0-9a-f]{64}$", re.ASCII)


@dataclass
class AuthenticatedProofResult:
    """status is "valid", "invalid" or "unauthenticated"."""

    status: str
    reason: Optional[str] = None


def _entry_tag(v: Any) -> Optional[bytes]:
    """Log entry tags (spec/CHECKPOINT-v1.md section 6), by the record's `v`."""
    if isinstance(v, (int, float)) and not isinstance(v, bool) and v == 1:
        return b"\x00"  # ATTESTATION-v1 receipt
    if v == "action-1":
        return b"\x02"
    if v == "use-1":
        return b"\x03"
    if v == "checkpoint-1":
        return b"\x04"
    return None


def record_leaf_hash(record: Any) -> Tuple[Optional[str], Optional[str]]:
    """(leaf hash as lowercase hex, None), or (None, reason).

    ACTION-v1, USE-v1 and CHECKPOINT-v1 entries are
    tag || uint64be(len(payload)) || payload || utf8(signature)
    (spec/CHECKPOINT-v1.md section 6). An ATTESTATION-v1 receipt entry carries
    an anchor field first, empty for a receipt that names no anchor:
    0x00 || uint64be(0) || uint64be(len(payload)) || payload || utf8(signature).
    The payload is the canonical signed bytes. The entry type is chosen by the
    record's `v`; a wrong choice can only produce a leaf that does not match.
    A receipt bound to an anchor has a different entry: pass its leaf hash.
    """
    if not isinstance(record, Mapping):
        return None, "record must be an object"
    tag = _entry_tag(record.get("v"))
    if tag is None:
        return None, "record type has no log entry this tool can derive (receipt, action, use or checkpoint)"
    if not isinstance(record.get("signature"), str):
        return None, "record must carry a string signature"
    try:
        payload = _canonical_bytes({k: v for k, v in record.items() if k != "signature"})
    except (ValueError, TypeError, OverflowError, UnicodeEncodeError, RecursionError):
        return None, "record is not canonicalisable"
    try:
        sig = record["signature"].encode("utf-8")
    except UnicodeEncodeError:
        return None, "record is not canonicalisable"
    head = tag + (0).to_bytes(8, "big") if tag == b"\x00" else tag
    entry = head + len(payload).to_bytes(8, "big") + payload + sig
    return leaf_hash(entry).hex(), None


def _verified_heads(heads: Sequence[Tuple[str, Any]], key: str) -> Tuple[List[Tuple[int, str]], Optional[str]]:
    out: List[Tuple[int, str]] = []
    for label, h in heads:
        r = verify_signed_tree_head(h, key)
        if not r.valid:
            return out, f"{label}: {r.reason or 'verification failed'}"
        out.append((_as_size(h["tree_size"]), h["root_hash"]))
    return out, None


def _root_status(heads: Sequence[Tuple[int, str]], size: Any, root: Any) -> str:
    """'ok', 'missing', or the contradiction for one (size, root) pair."""
    at_size = [h for h in heads if h[0] == size]
    if any(h[1] == root for h in at_size):
        return "ok"
    if at_size:
        return f"the signed head at tree size {size} has a different root: this proof does not match the signed log"
    return "missing"


def _head_list(heads: Optional[Sequence[Any]]) -> List[Tuple[str, Any]]:
    if not isinstance(heads, (list, tuple)):
        return []
    return [(f"signed head {i}", h) for i, h in enumerate(heads)]


def authenticate_inclusion(
    proof: Any,
    *,
    trusted_public_key: Optional[str] = None,
    heads: Optional[Sequence[Any]] = None,
    record: Any = None,
    leaf_hash_hex: Optional[str] = None,
    has_record: Optional[bool] = None,
) -> AuthenticatedProofResult:
    """An inclusion proof, authenticated. Order: the arithmetic; the expected
    leaf (malformed record or leaf hash); every head under the key (an embedded
    head first, when the proof document carries its own signature); a
    contradicting head; a leaf mismatch; then what is missing, root before leaf.

    `record` may legitimately be JSON null, so `has_record` says whether one was
    given; by default a record is given when `record` is not None.
    """
    math = verify_inclusion_proof(proof)
    if not math.valid:
        return AuthenticatedProofResult("invalid", math.reason or "verification failed")
    if has_record is None:
        has_record = record is not None

    expected: Optional[str] = None
    if has_record:
        leaf, why = record_leaf_hash(record)
        if leaf is None:
            return AuthenticatedProofResult("invalid", why or "record has no log entry")
        expected = leaf
    if leaf_hash_hex is not None:
        if not isinstance(leaf_hash_hex, str) or not _HEX64.fullmatch(leaf_hash_hex):
            return AuthenticatedProofResult("invalid", "leaf hash must be 64 lowercase hex characters")
        if expected is not None and expected != leaf_hash_hex:
            return AuthenticatedProofResult("invalid", "the supplied leaf hash is not the supplied record's")
        expected = leaf_hash_hex

    # A proof document that carries its own signature is offering itself as a
    # signed head. Before 1.4.4 that signature was never checked.
    head_list = _head_list(heads)
    if "signature" in proof:
        head_list.insert(0, ("embedded tree head", proof))
    verified: List[Tuple[int, str]] = []
    if head_list:
        if not isinstance(trusted_public_key, str):
            return AuthenticatedProofResult(
                "unauthenticated", "root not authenticated: a signed head was given but no pinned key to check it")
        verified, why = _verified_heads(head_list, trusted_public_key)
        if why is not None:
            return AuthenticatedProofResult("invalid", why)

    # The size as an int: the proof verified, so it is one, however the number
    # was spelled (11.0 names the size 11, and reads "11" in a reason).
    tree_size = _as_size(proof["tree_size"])
    root = _root_status(verified, tree_size, proof["root_hash"])
    if root not in ("ok", "missing"):
        return AuthenticatedProofResult("invalid", root)
    if expected is not None and expected != proof["leaf_hash"]:
        return AuthenticatedProofResult(
            "invalid",
            "leaf_hash is not the supplied record's log entry" if has_record
            else "leaf_hash does not match the supplied leaf hash",
        )
    if root == "missing":
        return AuthenticatedProofResult(
            "unauthenticated",
            "root not authenticated: no signed tree head given" if not verified
            else f"root not authenticated: no signed head at tree size {tree_size}",
        )
    if expected is None:
        return AuthenticatedProofResult("unauthenticated", "leaf not bound: no record or leaf hash given")
    return AuthenticatedProofResult("valid")


def authenticate_consistency(
    proof: Any,
    *,
    trusted_public_key: Optional[str] = None,
    heads: Optional[Sequence[Any]] = None,
) -> AuthenticatedProofResult:
    """A consistency proof, authenticated: both endpoints must be signed heads.
    Order: the arithmetic; every head; a contradicting head (old, then new);
    then a missing endpoint (old, then new)."""
    math = verify_consistency_proof(proof)
    if not math.valid:
        return AuthenticatedProofResult("invalid", math.reason or "verification failed")

    head_list = _head_list(heads)
    verified: List[Tuple[int, str]] = []
    if head_list:
        if not isinstance(trusted_public_key, str):
            return AuthenticatedProofResult(
                "unauthenticated", "roots not authenticated: a signed head was given but no pinned key to check it")
        verified, why = _verified_heads(head_list, trusted_public_key)
        if why is not None:
            return AuthenticatedProofResult("invalid", why)
    old_size, new_size = _as_size(proof["old_size"]), _as_size(proof["new_size"])
    old = _root_status(verified, old_size, proof["old_root"])
    new = _root_status(verified, new_size, proof["new_root"])
    for s in (old, new):
        if s not in ("ok", "missing"):
            return AuthenticatedProofResult("invalid", s)
    if not verified:
        return AuthenticatedProofResult("unauthenticated", "roots not authenticated: no signed tree head given")
    if old == "missing":
        return AuthenticatedProofResult(
            "unauthenticated", f"roots not authenticated: no signed head at tree size {old_size}")
    if new == "missing":
        return AuthenticatedProofResult(
            "unauthenticated", f"roots not authenticated: no signed head at tree size {new_size}")
    return AuthenticatedProofResult("valid")
