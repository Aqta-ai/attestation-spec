"""The pq-record profile (spec/PQ-RECORD-v1.md, DRAFT; verifier 1.5.0).

A receipt (ATTESTATION-v1 or ACTION-v1) keeps its Ed25519 signature and its
exact bytes. A detached companion record, PQ-RECORD-v1, carries an ML-DSA-65
or ML-DSA-87 signature (FIPS 204, pure, empty context) over

    b"aqta-record-pq-v1|" || ascii(pq_algorithm) || b"|" || ascii(receipt_profile)
    || b"|" || SHA-256(canonical JSON of the whole receipt, signature included)

Because the digest covers the receipt's ``signature`` member, the post-quantum
signature binds that exact Ed25519 signature, not only the fields it signs.

AND, never OR. QUANTUM_READY only if the receipt verifies under its profile
against the pinned Ed25519 key AND the companion verifies against the pinned
post-quantum key, for the algorithm that key is pinned for. Either failing is
INVALID. No companion is INVALID unless the caller passes
``allow_classical=True``, and then it is CLASSICAL_ONLY.

Explicit opt-in: call verify_pq_record (or ``--profile pq-record``). The
receipt profile and the post-quantum algorithm are named by the caller, never
inferred from shape or from a length, and the companion must declare the same
ones.

ML-DSA comes from pyca/cryptography (48.0.0 or later; some 47.0.0 wheels import the
module but cannot load keys); no lattice
arithmetic is implemented here. scripts/pq-record-interop-sweep.mjs requires
this module and the TypeScript one to return the same verdict, statuses and
reason.
"""
from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from typing import Any, Optional

from ._b64url import _is_canonical_b64url
from .verifier import _canonical_bytes, verify_receipt

PQ_RECORD_VERSION = "pq-record-1"
PQ_PREFIX = b"aqta-record-pq-v1|"
#: Algorithm name -> (key id prefix, public key bytes, signature bytes). The
#: name is inside the signed bytes; a name not in this table is refused, never
#: skipped. SLH-DSA-SHA2-128s (prefix aqta-pqrh-) is reserved by the draft and
#: not implemented by 1.5.0.
PQ_ALGORITHMS = {
    "ML-DSA-65": ("aqta-pqr-", 1952, 3309),
    "ML-DSA-87": ("aqta-pqr87-", 2592, 4627),
}
RECEIPT_PROFILES = ("ATTESTATION-v1", "ACTION-v1")
PQ_RECORD_MEMBERS = ("v", "receipt_profile", "receipt_sha256", "pq_algorithm", "pq_key_id", "pq_signature")

_B64URL = re.compile(r"^[A-Za-z0-9_-]+$", re.ASCII)
_HEX64 = re.compile(r"^[0-9a-f]{64}$", re.ASCII)


@dataclass
class PqRecordResult:
    verdict: str           # QUANTUM_READY, CLASSICAL_ONLY or INVALID
    ed25519: str           # valid, invalid or not_checked
    pq: str                # valid, invalid, absent or not_checked
    reason: Optional[str] = None

    @property
    def valid(self) -> bool:
        return self.verdict in ("QUANTUM_READY", "CLASSICAL_ONLY")


def _public_key_class(algorithm: str):
    """The pyca/cryptography public key class, or None when the installed
    version has no ML-DSA (before 47.0.0): the profile then fails closed.
    Some 47.0.0 builds expose the classes but raise UnsupportedAlgorithm on
    load; that is reported as unavailable too, never as a bad signature."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        return None
    return {"ML-DSA-65": getattr(mldsa, "MLDSA65PublicKey", None),
            "ML-DSA-87": getattr(mldsa, "MLDSA87PublicKey", None)}.get(algorithm)


def _b64url_problem(value: Any) -> Optional[str]:
    if not isinstance(value, str) or not _B64URL.fullmatch(value) or len(value) % 4 == 1:
        return "not base64url"
    if not _is_canonical_b64url(value):
        return "non-canonical base64url"
    return None


def _b64d(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def pq_record_key_id(public_key: bytes, algorithm: str) -> str:
    """The algorithm's key id prefix followed by the first 16 hex characters of SHA-256 over the raw key."""
    if algorithm not in PQ_ALGORITHMS:
        raise ValueError("unsupported post-quantum algorithm")
    return PQ_ALGORITHMS[algorithm][0] + hashlib.sha256(public_key).hexdigest()[:16]


def receipt_digest(receipt: Any) -> bytes:
    """SHA-256 over the canonical JSON of the whole receipt, signature included."""
    return hashlib.sha256(_canonical_bytes(receipt)).digest()


def pq_record_message(receipt_profile: str, digest: bytes, algorithm: str) -> bytes:
    """The exact bytes the companion signs."""
    return PQ_PREFIX + algorithm.encode("ascii") + b"|" + receipt_profile.encode("ascii") + b"|" + digest


def _check_pq(receipt: dict, companion: Any, profile: str, pinned: Any, pinned_alg: Optional[str]) -> tuple:
    if companion is None:
        return "absent", None
    # No default algorithm: the caller names the one its key is pinned for, never inferred.
    if pinned_alg is None:
        return "invalid", "no pinned post-quantum algorithm"
    if not isinstance(companion, dict):
        return "invalid", "pq-record must be a JSON object"
    if len(companion) != len(PQ_RECORD_MEMBERS) or set(companion.keys()) != set(PQ_RECORD_MEMBERS):
        return "invalid", ("pq-record members must be exactly v, receipt_profile, receipt_sha256, "
                           "pq_algorithm, pq_key_id, pq_signature")
    if not all(isinstance(companion[k], str) for k in PQ_RECORD_MEMBERS):
        return "invalid", "pq-record members must be strings"
    if companion["v"] != PQ_RECORD_VERSION:
        return "invalid", "unsupported pq-record version"
    alg = companion["pq_algorithm"]
    if alg not in PQ_ALGORITHMS:
        return "invalid", "unsupported pq_algorithm"
    if alg != pinned_alg:
        return "invalid", "pq_algorithm does not match the pinned post-quantum algorithm"
    _, pk_len, sig_len = PQ_ALGORITHMS[alg]
    if companion["receipt_profile"] != profile:
        return "invalid", "pq-record names a different receipt profile"
    if pinned is None:
        return "invalid", "no pinned post-quantum key"
    bad = _b64url_problem(pinned)
    if bad is not None:
        return "invalid", f"pinned post-quantum key: {bad}"
    pk = _b64d(pinned)
    if len(pk) != pk_len:
        return "invalid", f"pinned post-quantum key length != {pk_len} bytes"
    bad = _b64url_problem(companion["pq_signature"])
    if bad is not None:
        return "invalid", f"pq_signature: {bad}"
    sig = _b64d(companion["pq_signature"])
    if len(sig) != sig_len:
        return "invalid", f"pq_signature length != {sig_len} bytes"
    if companion["pq_key_id"] != pq_record_key_id(pk, alg):
        return "invalid", "pq_key_id does not match the pinned post-quantum key"
    if not _HEX64.fullmatch(companion["receipt_sha256"]):
        return "invalid", "receipt_sha256 must be 64 lowercase hex characters"
    try:
        digest = receipt_digest(receipt)
    except (ValueError, TypeError, RecursionError):
        return "invalid", "receipt is not canonicalisable"
    if companion["receipt_sha256"] != digest.hex():
        return "invalid", "pq-record is bound to a different receipt"
    cls = _public_key_class(alg)
    if cls is None:
        return "invalid", f"{alg} unavailable: needs cryptography 48.0.0 or later"
    try:
        key = cls.from_public_bytes(pk)
    except Exception as exc:
        if type(exc).__name__ == "UnsupportedAlgorithm":
            return "invalid", f"{alg} unavailable in this cryptography build: needs cryptography 48.0.0 or later"
        return "invalid", "post-quantum public key could not be loaded"
    try:
        # Pure ML-DSA, empty context (FIPS 204 section 5.3, ctx of length 0).
        key.verify(sig, pq_record_message(profile, digest, alg))
    except Exception:
        return "invalid", "post-quantum signature check failed"
    return "valid", None


def verify_pq_record(
    receipt: Any,
    pq_record: Any = None,
    *,
    trusted_public_key: Any,
    trusted_pq_public_key: Any = None,
    receipt_profile: Any = "ATTESTATION-v1",
    pq_algorithm: Any = None,
    allow_classical: bool = False,
) -> PqRecordResult:
    """Verify a receipt and its PQ-RECORD-v1 companion under the pq-record profile.

    ``trusted_public_key`` is the pinned Ed25519 issuer key,
    ``trusted_pq_public_key`` the pinned post-quantum key (base64url) and
    ``pq_algorithm`` the algorithm that key is pinned for: ``ML-DSA-65``
    (1952-byte key) or ``ML-DSA-87`` (2592-byte key). There is no default: a
    companion checked without it is INVALID, and the algorithm is never
    inferred from a length. ``pq_record``
    is the companion, or None when there is none. Keys embedded in either
    record are never trusted on their own.
    """
    if not isinstance(receipt_profile, str) or receipt_profile not in RECEIPT_PROFILES:
        return PqRecordResult("INVALID", "not_checked", "not_checked", "unsupported receipt profile")
    if pq_algorithm is not None and (not isinstance(pq_algorithm, str) or pq_algorithm not in PQ_ALGORITHMS):
        return PqRecordResult("INVALID", "not_checked", "not_checked", "unsupported pinned post-quantum algorithm")
    if not isinstance(receipt, dict):
        return PqRecordResult("INVALID", "not_checked", "not_checked", "receipt must be a JSON object")

    if not isinstance(trusted_public_key, str) or not trusted_public_key:
        ed_valid, ed_reason = False, "no pinned Ed25519 key"
    else:
        ed = verify_receipt(
            receipt,
            trusted_public_key=trusted_public_key,
            profile="ACTION-v1" if receipt_profile == "ACTION-v1" else None,
        )
        ed_valid, ed_reason = ed.valid, ed.reason
    ed_status = "valid" if ed_valid else "invalid"
    pq_status, pq_reason = _check_pq(receipt, pq_record, receipt_profile, trusted_pq_public_key, pq_algorithm)

    if ed_status != "valid":
        return PqRecordResult("INVALID", ed_status, pq_status, f"Ed25519: {ed_reason}")
    if pq_status == "absent":
        if allow_classical is True:
            return PqRecordResult("CLASSICAL_ONLY", ed_status, pq_status, "no post-quantum signature; classical only")
        return PqRecordResult("INVALID", ed_status, pq_status,
                              "post-quantum signature missing; the pq-record profile requires it")
    if pq_status != "valid":
        return PqRecordResult("INVALID", ed_status, pq_status, f"post-quantum: {pq_reason}")
    return PqRecordResult("QUANTUM_READY", ed_status, pq_status, None)
