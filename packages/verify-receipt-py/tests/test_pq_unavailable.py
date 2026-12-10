"""1.5.2: an ML-DSA build that cannot load keys is reported as unavailable, never as a bad signature.

On macOS arm64 the cryptography 47.0.0 wheel imports the mldsa module but raises
UnsupportedAlgorithm on every key load; 1.5.1 called a valid companion a failed signature.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest import mock

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from aqta_verify_receipt import pq_record, verify_pq_record  # noqa: E402

DIR = _REPO_ROOT / "test-vectors" / "pq-record" / "quantum-ready"


class UnsupportedAlgorithm(Exception):
    """Same class name as cryptography.exceptions.UnsupportedAlgorithm."""


class _CannotLoad:
    @staticmethod
    def from_public_bytes(_pk):
        raise UnsupportedAlgorithm("ML-DSA is not supported by this backend")


class _BadKey:
    @staticmethod
    def from_public_bytes(_pk):
        raise ValueError("bad key")


def _first_valid():
    path = sorted(DIR.glob("*.json"))[0]
    return json.loads(path.read_text(encoding="utf-8"))


def _run(v):
    return verify_pq_record(v["receipt"], v["pq_record"], trusted_public_key=v["trusted_public_key"],
                            trusted_pq_public_key=v["trusted_pq_public_key"],
                            receipt_profile=v["receipt_profile"], pq_algorithm=v["pq_algorithm"],
                            allow_classical=v["allow_classical"])


def test_unsupported_build_is_reported_as_unavailable_and_fails_closed():
    v = _first_valid()
    with mock.patch.object(pq_record, "_public_key_class", return_value=_CannotLoad):
        r = _run(v)
    assert r.verdict == "INVALID"
    assert "unavailable in this cryptography build: needs cryptography 48.0.0 or later" in (r.reason or "")
    assert "signature check failed" not in (r.reason or "")


def test_other_key_load_error_is_named_and_fails_closed():
    v = _first_valid()
    with mock.patch.object(pq_record, "_public_key_class", return_value=_BadKey):
        r = _run(v)
    assert r.verdict == "INVALID"
    assert "post-quantum public key could not be loaded" in (r.reason or "")
