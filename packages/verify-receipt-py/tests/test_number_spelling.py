"""How a size in a head or proof wrapper is read when its JSON spelling varies
(1.5.1). json.loads returns a float for 11.0 and 1.1e1, and until 1.5.1 this
verifier refused them where the TypeScript verifier accepted them. The vectors
are read from disk by the command itself, as bytes: json.dumps cannot write
11.0, so a test that re-serialises a vector tests nothing. Shared with the
TypeScript suite and scripts/number-spelling-interop-sweep.mjs."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from aqta_verify_receipt.transparency import _as_size, verify_signed_tree_head

_NS = Path(__file__).resolve().parent.parent.parent.parent / "test-vectors" / "number-spelling"
_SRC = Path(__file__).resolve().parent.parent / "src"
_MANIFEST = json.loads((_NS / "manifest.json").read_text())


def _run(m):
    path = str(_NS / m["file"])
    if m["tool"] == "witnessed":
        argv = ["-m", "aqta_verify_receipt", path, "--json", "--profile", "witnessed", "--key", m["key"],
                "--witness-keys", ",".join(m["witness_keys"]), "--tolerance", str(m["tolerance_seconds"])]
    else:
        argv = ["-m", "aqta_verify_receipt.verify_proof", path, "--json", "--key", m["key"]]
        for s in m.get("sth", []):
            argv += ["--sth", str(_NS / s)]
        if m.get("leaf_hash"):
            argv += ["--leaf-hash", m["leaf_hash"]]
    env = dict(os.environ, PYTHONPATH=str(_SRC), PYTHONIOENCODING="utf-8")
    return subprocess.run([sys.executable, *argv], capture_output=True, env=env)


@pytest.mark.parametrize("m", _MANIFEST, ids=lambda m: m["file"])
def test_vector(m):
    r = _run(m)
    out = json.loads(r.stdout.decode())
    got = {k: (r.returncode if k == "exit" else out.get(k)) for k in m["expect"]}
    assert got == m["expect"]


def test_the_directories_hold_what_the_manifest_lists():
    on_disk = sorted(f"{d}/{p.name}" for d in ("pass", "fail") for p in (_NS / d).glob("*.json"))
    assert on_disk == sorted(m["file"] for m in _MANIFEST)
    assert sum(m["file"].startswith("pass/") for m in _MANIFEST) == 7
    assert sum(m["file"].startswith("fail/") for m in _MANIFEST) == 11


@pytest.mark.parametrize("value,expected", [
    (0, 0), (11, 11), (11.0, 11), (1.1e1, 11), (-0.0, 0), (2**53 - 1, 2**53 - 1), (float(2**53 - 1), 2**53 - 1),
    (11.5, None), (-1, None), (-1.0, None), (2**53, None), (float(2**53), None), (1e16, None),
    (float("inf"), None), (float("nan"), None), (True, None), (False, None), ("11", None), (None, None),
    ([11], None), ({}, None),
])
def test_as_size(value, expected):
    got = _as_size(value)
    assert got == expected and (got is None or type(got) is int)


def test_the_preimage_uses_the_integer():
    """str(11.0) is '11.0'. A head whose tree_size parses to a float verifies
    only if the preimage is built from the integer."""
    head = json.loads((_NS / "pass" / "001-head-tree-size-decimal-point.json").read_text())
    assert type(head["tree_size"]) is float
    key = next(m["key"] for m in _MANIFEST if m["file"].startswith("pass/001"))
    assert verify_signed_tree_head(head, key).valid
