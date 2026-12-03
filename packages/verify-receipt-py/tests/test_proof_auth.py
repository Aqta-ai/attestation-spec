"""Authenticated proofs: what aqta-verify-proof may call valid (red-team
finding, 5 December 2026). The vectors are shared with the TypeScript suite and
scripts/transparency-interop-sweep.mjs, which also runs both CLIs."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from aqta_verify_receipt.proof_auth import authenticate_consistency, authenticate_inclusion, record_leaf_hash

_ROOT = Path(__file__).resolve().parent.parent.parent.parent
_TV = _ROOT / "test-vectors"
_AUTH = _TV / "transparency" / "authenticated"
_SRC = Path(__file__).resolve().parent.parent / "src"


@pytest.mark.parametrize("path", sorted(_AUTH.glob("*.json")), ids=lambda p: p.name)
def test_authenticated_vector(path):
    v = json.loads(path.read_text())
    if v["kind"] == "inclusion":
        r = authenticate_inclusion(v["proof"], trusted_public_key=v["trusted_public_key"], heads=v["heads"],
                                   record=v.get("record"), has_record="record" in v,
                                   leaf_hash_hex=v.get("leaf_hash"))
    else:
        r = authenticate_consistency(v["proof"], trusted_public_key=v["trusted_public_key"], heads=v["heads"])
    assert (r.status, r.reason) == (v["expect"]["status"], v["expect"]["reason"])


def test_bare_inclusion_proof_exits_3():
    env = dict(os.environ, PYTHONPATH=str(_SRC), PYTHONIOENCODING="utf-8")
    r = subprocess.run([sys.executable, "-m", "aqta_verify_receipt.verify_proof",
                        str(_TV / "transparency" / "valid" / "inclusion-05.json")], capture_output=True, env=env)
    assert r.returncode == 3
    assert r.stdout.decode().startswith("! not authenticated  inclusion proof: root not authenticated")


def test_record_leaf_hash_refusals():
    assert record_leaf_hash(None) == (None, "record must be an object")
    assert record_leaf_hash({"v": 1}) == (None, "record must carry a string signature")


def test_library_accepts_numeric_version_one():
    from aqta_verify_receipt import verify_receipt
    rec = json.loads((_TV / "valid" / "001-allowed.json").read_text())
    key = rec["public_key"]
    assert verify_receipt({**rec, "v": 1.0}, trusted_public_key=key).valid
    for bad, shown in ((True, "True"), ("1", "'1'"), (2.0, "2"), (1.5, "1.5")):
        r = verify_receipt({**rec, "v": bad}, trusted_public_key=key)
        assert (r.valid, r.reason) == (False, f"unsupported version: {shown}")
