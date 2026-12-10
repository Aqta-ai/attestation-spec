"""Small-order Ed25519 points (1.5.3, 10 December 2026).

Same cases and reasons as src/small-order.test.ts in the TypeScript package.
Through 1.5.2 both verifiers accepted 5 of 16 ACTION-v1 cases and 4
ATTESTATION-v1 cases when the caller pinned a small-order key (Chalkias et al.,
eprint 2020/1244). Both now refuse a small-order key and a small-order R.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from aqta_verify_receipt import verify_action_record, verify_receipt, verify_signed_tree_head  # noqa: E402
from aqta_verify_receipt.verifier import _small_order_point  # noqa: E402

_VECTORS = Path(__file__).resolve().parent.parent.parent.parent / "test-vectors"
SMALL_ORDER = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _load(rel: str) -> dict:
    return json.loads((_VECTORS / rel).read_text(encoding="utf-8"))


def _first(rel_dir: str) -> dict:
    name = sorted(p.name for p in (_VECTORS / rel_dir).glob("*.json"))[0]
    return _load(f"{rel_dir}/{name}")


def test_every_small_order_encoding_is_recognised() -> None:
    for h in SMALL_ORDER:
        assert _small_order_point(bytes.fromhex(h)), h
    genuine = base64.urlsafe_b64decode("pOaccW6Csyo1POtxjixPH80oux9--YC1tzzaENT4vQ0=")
    assert not _small_order_point(genuine)


_CASES = [
    ("action/valid", lambda r, k: verify_action_record(r, trusted_public_key=k)),
    ("valid", lambda r, k: verify_receipt(r, trusted_public_key=k)),
]


@pytest.mark.parametrize("rel_dir,check", _CASES)
def test_small_order_key_refused_for_every_r(rel_dir, check) -> None:
    base = _first(rel_dir)
    for a in SMALL_ORDER:
        for r in SMALL_ORDER:
            key = _b64(bytes.fromhex(a))
            rec = dict(base, public_key=key, signature=_b64(bytes.fromhex(r) + bytes(32)))
            res = check(rec, key)
            assert not res.valid, f"{a[:4]}/{r[:4]}"
            assert res.reason == "small-order public key", f"{a[:4]}/{r[:4]}"


@pytest.mark.parametrize("rel_dir,check", _CASES)
def test_genuine_key_small_order_r_refused_by_name(rel_dir, check) -> None:
    base = _first(rel_dir)
    s = base64.urlsafe_b64decode(base["signature"] + "==")[32:]
    for r in SMALL_ORDER:
        rec = dict(base, signature=_b64(bytes.fromhex(r) + s))
        assert check(rec, base["public_key"]).reason == "small-order signature R", r[:4]


def test_new_vectors_refused_by_name_under_their_own_key() -> None:
    att = _load("invalid/030-small-order-public-key.json")
    assert verify_receipt(att, trusted_public_key=att["public_key"]).reason == "small-order public key"
    act = _load("action/invalid/029-small-order-public-key.json")
    assert verify_action_record(act, trusted_public_key=act["public_key"]).reason == "small-order public key"


def test_tree_head_under_small_order_key_refused() -> None:
    head = _load("transparency/valid/sth-public-live.json")
    ident = bytes.fromhex(SMALL_ORDER[0])
    forged = dict(head, public_key=_b64(ident), signature=_b64(ident + bytes(32)))
    res = verify_signed_tree_head(forged, _b64(ident))
    assert not res.valid
    assert res.reason == "tree head signature check failed"
    assert verify_signed_tree_head(head, head["_trusted_public_key"]).valid
