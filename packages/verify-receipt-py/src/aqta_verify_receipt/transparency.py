"""Transparency proof verification: RFC 6962 inclusion and consistency.

A receipt signature answers "did this issuer assert this". It cannot answer
"is this one of the entries the issuer committed to, and has that commitment
only ever grown". Those are log questions, and answering them needs a signed
tree head plus a proof, checked without holding the log.

Nothing here contacts a server. Written from RFC 6962 rather than ported from
the TypeScript module, for the same reason the two receipt verifiers are
written separately: two implementations that agree are evidence, and one
implementation translated twice is not.

What these proofs do NOT establish: that the entries you were not shown are
irrelevant. Inclusion proves that what you were shown is in the log. Omission
stays open, and is documented as open.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# The Ed25519 group order L, RFC 8032 section 5.1.
_ED25519_L = 2**252 + 27742317777372353535851937790883648493

_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"
# Compiled with re.ASCII and applied with fullmatch(), for the reason given in
# verifier.py: Python's `$` also matches just before a final line feed and its
# `\d` matches any Unicode decimal digit, where JavaScript's do neither.
_HEX = re.compile(r"^[0-9a-f]*$", re.ASCII)
from ._b64url import _is_canonical_b64url  # noqa: E402
from .verifier import _small_order_point  # noqa: E402
# A surrogate code point in a Python str has no UTF-8 encoding.
_SURROGATE = re.compile(r"[\ud800-\udfff]")


@dataclass
class ProofResult:
    """Outcome of a proof check. Never raises; a malformed proof is invalid."""

    valid: bool
    reason: Optional[str] = None


def leaf_hash(entry: bytes) -> bytes:
    """RFC 6962 leaf hash: SHA-256(0x00 || entry)."""
    return hashlib.sha256(_LEAF_PREFIX + entry).digest()


def _node(left: bytes, right: bytes) -> bytes:
    """RFC 6962 interior node: SHA-256(0x01 || left || right)."""
    return hashlib.sha256(_NODE_PREFIX + left + right).digest()


def _unhex(value: Any) -> bytes:
    if not isinstance(value, str) or len(value) % 2 or not _HEX.fullmatch(value):
        raise ValueError("not lowercase hex")
    return bytes.fromhex(value)


# Sizes and indices must share the domain both implementations can represent
# exactly. JavaScript numbers are IEEE 754 binary64, so its verifier caps sizes
# at Number.isSafeInteger (2**53 - 1); above that a JSON size cannot round-trip
# through the JS parser without losing precision. Python has no such ceiling, so
# without this bound a valid proof for a tree larger than 2**53 verifies in
# Python and is rejected by the JavaScript verifier: a divergence. The public
# log will never approach 2**53 leaves; this only closes that gap.
_MAX_SAFE_SIZE = 2**53 - 1


def _as_size(value: Any) -> Optional[int]:
    """The size or index a JSON number names, as an int, or None.

    A JSON number has more than one spelling: 11, 11.0 and 1.1e1 are one
    number. The JavaScript parser returns the same value for all three, so the
    TypeScript verifier never sees the spelling. Python's parser returns an
    int for the first and a float for the other two, and until 1.5.1 this
    module required an int: a head or proof whose size was written 11.0
    verified in TypeScript and was refused here. The rule both now follow: an
    integer-valued number inside the safe range is accepted and read as that
    integer; anything else is refused.

    Every caller must use the returned int, never the original value. The
    signed head preimage carries the size in decimal, and str(11.0) is "11.0".

    bool is an int subclass in Python, so it is refused first, or True would
    pass as the integer 1 and a tree could have a size of "true".
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= _MAX_SAFE_SIZE else None
    if isinstance(value, float):
        # NaN and the infinities are not integers; -0.0 is the integer 0, as it
        # is in JavaScript. The comparison with _MAX_SAFE_SIZE is exact.
        if value.is_integer() and 0 <= value <= _MAX_SAFE_SIZE:
            return int(value)
    return None


def _is_size(value: Any) -> bool:
    return _as_size(value) is not None


def verify_inclusion_proof(proof: Mapping[str, Any]) -> ProofResult:
    """Verify that a leaf is in a tree of the stated size with the stated root.

    RFC 6962 section 2.1.1. The audit path must be consumed exactly: a path
    with a node to spare, or one that ends early, is rejected rather than
    tolerated, because a verifier that accepts a loose proof accepts a forged
    one constructed the same way.
    """
    if not isinstance(proof, Mapping):
        return ProofResult(False, "proof is not an object")
    tree_size = _as_size(proof.get("tree_size"))
    if tree_size is None or tree_size < 1:
        return ProofResult(False, "tree_size must be a positive integer")
    leaf_index = _as_size(proof.get("leaf_index"))
    if leaf_index is None or leaf_index >= tree_size:
        return ProofResult(False, "leaf_index must be an integer inside the tree")
    if not isinstance(proof.get("audit_path"), Sequence) or isinstance(proof["audit_path"], (str, bytes)):
        return ProofResult(False, "audit_path must be an array")

    try:
        leaf = _unhex(proof.get("leaf_hash"))
        root = _unhex(proof.get("root_hash"))
        path = [_unhex(h) for h in proof["audit_path"]]
    except ValueError:
        return ProofResult(False, "hashes must be lowercase hex")
    if len(leaf) != 32 or len(root) != 32 or any(len(n) != 32 for n in path):
        return ProofResult(False, "every hash must be 32 bytes")

    fn = leaf_index
    sn = tree_size - 1
    r = leaf

    for sibling in path:
        if sn == 0:
            return ProofResult(False, "audit_path is longer than the tree allows")
        if fn % 2 == 1 or fn == sn:
            r = _node(sibling, r)
            while fn != 0 and fn % 2 == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _node(r, sibling)
        fn >>= 1
        sn >>= 1

    if sn != 0:
        return ProofResult(False, "audit_path is shorter than the tree requires")
    if r != root:
        return ProofResult(False, "computed root does not match root_hash")
    return ProofResult(True)


def verify_consistency_proof(proof: Mapping[str, Any]) -> ProofResult:
    """Verify that a later tree is an append-only extension of an earlier one.

    RFC 6962 section 2.1.2. This is the check that makes a log a log: without
    it an issuer can publish one head, then publish another that quietly drops
    or reorders what came before.
    """
    if not isinstance(proof, Mapping):
        return ProofResult(False, "proof is not an object")
    old_size = _as_size(proof.get("old_size"))
    if old_size is None or old_size < 1:
        return ProofResult(False, "old_size must be a positive integer")
    new_size = _as_size(proof.get("new_size"))
    if new_size is None or new_size < old_size:
        return ProofResult(False, "new_size must be an integer at least old_size")
    if not isinstance(proof.get("consistency_path"), Sequence) or isinstance(
        proof["consistency_path"], (str, bytes)
    ):
        return ProofResult(False, "consistency_path must be an array")

    try:
        old_root = _unhex(proof.get("old_root"))
        new_root = _unhex(proof.get("new_root"))
        nodes = [_unhex(h) for h in proof["consistency_path"]]
    except ValueError:
        return ProofResult(False, "hashes must be lowercase hex")
    if len(old_root) != 32 or len(new_root) != 32 or any(len(n) != 32 for n in nodes):
        return ProofResult(False, "every hash must be 32 bytes")

    if old_size == new_size:
        # Nothing was appended, so the roots must match and a path would be noise.
        if nodes:
            return ProofResult(False, "no consistency_path is expected when the tree has not grown")
        if old_root != new_root:
            return ProofResult(False, "tree did not grow but roots differ")
        return ProofResult(True)

    # An old_size that is an exact power of two has its own root as the first
    # node; RFC 6962 omits it because the verifier already holds it.
    if old_size & (old_size - 1) == 0:
        nodes = [old_root] + nodes
    if not nodes:
        return ProofResult(False, "consistency_path is empty")

    fn = old_size - 1
    sn = new_size - 1
    while fn % 2 == 1:
        fn >>= 1
        sn >>= 1

    fr = nodes[0]
    sr = nodes[0]

    for node in nodes[1:]:
        if sn == 0:
            return ProofResult(False, "consistency_path is longer than the trees allow")
        if fn % 2 == 1 or fn == sn:
            fr = _node(node, fr)
            sr = _node(node, sr)
            while fn != 0 and fn % 2 == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _node(sr, node)
        fn >>= 1
        sn >>= 1

    if sn != 0:
        return ProofResult(False, "consistency_path is shorter than the trees require")
    if fr != old_root:
        return ProofResult(False, "computed old root does not match old_root")
    if sr != new_root:
        return ProofResult(False, "computed new root does not match new_root")
    return ProofResult(True)


def verify_signed_tree_head(head: Mapping[str, Any], trusted_public_key: str) -> ProofResult:
    """Verify the Ed25519 signature on a signed tree head.

    The head is signed over a fixed byte string rather than JSON, so there is
    no canonicalisation question here, and none of the encoding-level
    divergence that JSON payloads invite.
    """
    if not isinstance(head, Mapping):
        return ProofResult(False, "head is not an object")

    # Two logs, two signed prefixes, and they are deliberately different so a
    # head from one can never be presented as the other. A per-org head names
    # its org; the public head does not exist per org at all and instead binds
    # its own signing timestamp, so two heads with the same size and root stay
    # distinct commitments.
    #
    # Discriminate on log == "public", never on the absence of org_id: an
    # attacker who strips org_id must not be able to change which preimage is
    # checked. A public head that also carries an org_id is a contradiction and
    # is refused.
    is_public = head.get("log") == "public"
    # The normalised int, never head["tree_size"]: the signed bytes below carry
    # the size in decimal, and a size spelled 11.0 must sign as "11".
    tree_size = _as_size(head.get("tree_size"))
    if is_public:
        if head.get("org_id") is not None:
            return ProofResult(False, "a public head must not carry org_id")
        if tree_size is None:
            return ProofResult(False, "head must carry an integer tree_size")
        if not isinstance(head.get("timestamp"), str) or not head["timestamp"]:
            return ProofResult(False, "a public head must carry a timestamp")
    elif not isinstance(head.get("org_id"), str) or tree_size is None:
        return ProofResult(False, "head must carry org_id and an integer tree_size")
    if not isinstance(head.get("root_hash"), str) or not isinstance(head.get("signature"), str):
        return ProofResult(False, "head must carry root_hash and signature")
    if not _is_canonical_b64url(head["signature"]) or not _is_canonical_b64url(trusted_public_key):
        return ProofResult(False, "signature and key must be base64url without padding")

    try:
        root = _unhex(head["root_hash"])
    except ValueError:
        return ProofResult(False, "root_hash must be lowercase hex")
    if len(root) != 32:
        return ProofResult(False, "root_hash must be 32 bytes")

    # The signed bytes carry the timestamp (public head) or org_id (per-org
    # head) as UTF-8, and a lone surrogate has none. Python's encoder raised here
    # while JavaScript's TextEncoder writes U+FFFD, so a head signed over EF BF BD
    # verified in TypeScript under any lone-surrogate spelling and crashed this
    # verifier. Both refuse it, with the same reason.
    if _SURROGATE.search(head["timestamp"] if is_public else head["org_id"]):
        return ProofResult(False, "head contains an unpaired surrogate")

    if is_public:
        # PUBLIC_STH_PREFIX || ascii(tree_size) || "|" || root || "|" || ts
        signed = (
            b"aqta-sth-public-v1|"
            + str(tree_size).encode()
            + b"|"
            + root
            + b"|"
            + head["timestamp"].encode("utf-8")
        )
    else:
        signed = b"aqta-sth-v1|" + head["org_id"].encode("utf-8") + b"|" + str(tree_size).encode() + b"|" + root

    import base64

    def b64url(value: str) -> bytes:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

    try:
        sig = b64url(head["signature"])
        pub = b64url(trusted_public_key)
    except Exception:
        return ProofResult(False, "signature decode error")
    if len(sig) != 64:
        return ProofResult(False, "signature length != 64 bytes")
    if len(pub) != 32:
        return ProofResult(False, "public key length != 32 bytes")
    # S must lie in [0, L) (RFC 8032 5.1.7). The TypeScript head check did not
    # test it until 1.4.4 and accepted a head signature with L added to S; both
    # now refuse it explicitly, with this reason.
    if int.from_bytes(sig[32:], "little") >= _ED25519_L:
        return ProofResult(False, "tree head signature check failed")
    if _small_order_point(pub) or _small_order_point(sig[:32]):
        return ProofResult(False, "tree head signature check failed")

    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, signed)
    except InvalidSignature:
        return ProofResult(False, "tree head signature check failed")
    except Exception as exc:
        return ProofResult(False, f"verification error: {exc}")
    return ProofResult(True)


# --------------------------------------------------------------------------
# History bundles: adversary-class checks composed from the primitives.
# --------------------------------------------------------------------------
#
# Written from the verdict contract in ISSUER-ADVERSARY.md and the vectors,
# not ported from the TypeScript module, for the same reason the primitives
# are not: two implementations that agree are evidence.
#
# Verdicts in precedence order, because a bundle can carry more than one fault
# and both implementations must name the same one:
#   invalid_head, equivocation, unsigned_root, fork, invalid_proof,
#   timestamp_contradiction, consistent.
#
# Absence from an earlier head is NOT treated as backdating. Log order is
# submission order; a record can be created before a head and submitted after
# it. The vector a3-lag-is-not-backdating pins that this returns consistent.

_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", re.ASCII)


@dataclass
class HistoryResult:
    valid: bool
    verdict: str
    reason: Optional[str] = None


def assess_history(bundle: Mapping[str, Any], trusted_public_key: str) -> HistoryResult:
    """Assess several heads, consistency proofs and inclusion proofs together."""

    def fail(verdict: str, reason: str) -> HistoryResult:
        return HistoryResult(False, verdict, reason)

    if not isinstance(bundle, Mapping):
        return fail("invalid_head", "bundle is not an object")
    raw_heads = bundle.get("heads")
    if not isinstance(raw_heads, Sequence) or isinstance(raw_heads, (str, bytes)) or not raw_heads:
        return fail("invalid_head", "bundle must carry at least one head")

    # 1. Every head verifies, and is a public head, because only public heads
    #    carry the signing timestamp the A3 rule needs.
    heads = []
    for i, h in enumerate(raw_heads):
        if not isinstance(h, Mapping) or h.get("log") != "public":
            return fail("invalid_head", f"head {i}: history bundles require public heads with timestamps")
        r = verify_signed_tree_head(h, trusted_public_key)
        if not r.valid:
            return fail("invalid_head", f"head {i}: {r.reason or 'verification failed'}")
        if not _TIMESTAMP.fullmatch(h["timestamp"]):
            return fail("invalid_head", f"head {i}: timestamp must be YYYY-MM-DDTHH:MM:SSZ")
        heads.append((_as_size(h["tree_size"]), h["root_hash"].lower(), h["timestamp"]))

    # 2. Equivocation: one size, two roots, both signed.
    for i in range(len(heads)):
        for j in range(i + 1, len(heads)):
            if heads[i][0] == heads[j][0] and heads[i][1] != heads[j][1]:
                return fail("equivocation", f"heads {i} and {j} are both signed at size {heads[i][0]} with different roots")

    def head_for(size: Any, root: Any):
        # Compare normalised sizes. A bare == would let the JSON value true
        # match a head of size 1 (bool is an int here), where the TypeScript
        # strict comparison finds no head: the two named different verdicts.
        n = _as_size(size)
        if n is None or not isinstance(root, str):
            return None
        for h in heads:
            if h[0] == n and h[1] == root.lower():
                return h
        return None

    # 3. Consistency proofs between signed heads.
    cons = bundle.get("consistency") or []
    for i, c in enumerate(cons):
        if not isinstance(c, Mapping):
            return fail("unsigned_root", f"consistency {i}: not an object")
        if head_for(c.get("old_size"), c.get("old_root")) is None or head_for(c.get("new_size"), c.get("new_root")) is None:
            return fail("unsigned_root", f"consistency {i}: an endpoint is not a signed head in this bundle")
        r = verify_consistency_proof(c)
        if not r.valid:
            return fail("fork", f"consistency {i}: {r.reason or 'verification failed'}")

    # 4. Inclusion proofs against signed heads, and 5. the A3 rule.
    contradiction: Optional[str] = None
    for i, entry in enumerate(bundle.get("inclusions") or []):
        p = entry.get("proof") if isinstance(entry, Mapping) else None
        if not isinstance(p, Mapping):
            return fail("invalid_proof", f"inclusion {i}: no proof object")
        head = head_for(p.get("tree_size"), p.get("root_hash"))
        if head is None:
            return fail("unsigned_root", f"inclusion {i}: proof targets a root no head in this bundle signed")
        r = verify_inclusion_proof(p)
        if not r.valid:
            return fail("invalid_proof", f"inclusion {i}: {r.reason or 'verification failed'}")
        ts = entry.get("record_timestamp")
        if ts is not None:
            if not isinstance(ts, str) or not _TIMESTAMP.fullmatch(ts):
                return fail("invalid_proof", f"inclusion {i}: record_timestamp must be YYYY-MM-DDTHH:MM:SSZ")
            # Fixed-width UTC strings compare correctly as strings.
            if ts > head[2] and contradiction is None:
                contradiction = f"inclusion {i}: record claims {ts}, after the head at {head[2]} that already includes it"
    if contradiction is not None:
        return fail("timestamp_contradiction", contradiction)
    return HistoryResult(True, "consistent")
