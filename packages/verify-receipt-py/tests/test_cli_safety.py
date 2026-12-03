"""What the CLIs print from a record.

Member names, the outcome, the version and the id are the record's own text;
none of it may reach a terminal as a control, C1 or bidirectional formatting
character (red-team finding, 5 December 2026). The TypeScript suite has the
same tests (cli-safety.test.ts), and scripts/bytes-interop-sweep.mjs checks
both CLIs over every byte vector.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from aqta_verify_receipt._clitext import MAX_NESTING, json_line, term_text, too_deep

_ROOT = Path(__file__).resolve().parent.parent.parent.parent
_TV = _ROOT / "test-vectors"
_SRC = Path(__file__).resolve().parent.parent / "src"
_POC = _TV / "cli" / "t07-forged-valid-line.json"
_PROD = "9Y3Eiq6V8QjRDUM5nPqSwKIOPQaoEU4SbagfYFdvWa4"
_VKEY = "alWzEnrA_z9McN9z_MFfQCnH9mVgOwRZ26wrI7oix4E"
_UNSAFE = re.compile("[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]")


def _run(module, args):
    env = {k: v for k, v in os.environ.items() if k != "NO_COLOR"}
    env.update(PYTHONPATH=str(_SRC), LANG="en_US.UTF-8", LC_ALL="en_US.UTF-8", PYTHONIOENCODING="utf-8")
    r = subprocess.run([sys.executable, "-m", module, *map(str, args)], capture_output=True, env=env)
    return r.returncode, r.stdout.decode("utf-8"), r.stderr.decode("utf-8")


@pytest.mark.parametrize("mode", [[], ["--json"], ["--pretty"]])
def test_t07_forged_green_line_is_inert(mode):
    code, out, err = _run("aqta_verify_receipt", [_POC, "--key", _PROD, *mode])
    assert code == 1
    assert not _UNSAFE.search(out) and not _UNSAFE.search(err)


def test_t07_compact_line():
    _, out, _ = _run("aqta_verify_receipt", [_POC, "--key", _PROD])
    assert out.startswith("✕ invalid  unknown top-level field: ??[2K?[32m✓ valid?[0m"), out


def test_duplicate_name_on_stderr_is_inert():
    code, _, err = _run("aqta_verify_receipt", [_TV / "bytes" / "012-terminal-escape-in-duplicate-name.bin", "--key", _VKEY])
    assert code == 2
    assert err.startswith("aqta-verify-receipt: duplicate member name: ??[2K"), err
    assert not _UNSAFE.search(err)


def test_nesting_limit():
    code, _, err = _run("aqta_verify_receipt", [_TV / "bytes" / "010-nesting-over-limit.bin", "--key", _VKEY])
    assert (code, err) == (2, "aqta-verify-receipt: input too deeply nested\n")
    assert _run("aqta_verify_receipt", [_TV / "bytes" / "009-nesting-at-limit.bin", "--key", _VKEY])[0] == 1
    code, _, err = _run("aqta_verify_receipt.verify_proof", [_TV / "bytes" / "010-nesting-over-limit.bin"])
    assert (code, err) == (2, "aqta-verify-proof: input too deeply nested\n")


@pytest.mark.parametrize("name", ["007-version-float-one.bin", "008-version-exponent-one.bin"])
def test_version_spelled_as_float_verifies(name):
    assert _run("aqta_verify_receipt", [_TV / "bytes" / name, "--key", _VKEY])[0] == 0


def test_valid_line_names_action_profile():
    code, out, _ = _run("aqta_verify_receipt", [_TV / "action" / "valid" / "001-allowed.json", "--key",
                                                "pOaccW6Csyo1POtxjixPH80oux9--YC1tzzaENT4vQ0", "--profile", "action-1"])
    assert code == 0
    assert out.rstrip().endswith("pinned issuer key, profile ACTION-v1"), out


def test_clitext_helpers():
    assert term_text("a\x1b[31mb\u202ec\u0085d") == "a?[31mb?c?d"
    assert term_text("é", True) == "?"
    assert json_line({"s": "\x7f\u202e\u2028"}) == '{"s":"\\u007f\\u202e\\u2028"}'
    assert json_line({"s": "\ud800"}) == '{"s":"\\ud800"}'
    assert not too_deep("[" * MAX_NESTING)
    assert too_deep("[" * (MAX_NESTING + 1))
    assert not too_deep('"' + "[" * 200 + '"')
