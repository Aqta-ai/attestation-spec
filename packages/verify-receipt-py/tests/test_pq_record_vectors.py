"""pq-record profile conformance (spec/PQ-RECORD-v1.md, DRAFT; 1.5.0).

Every vector under test-vectors/pq-record/ must give exactly the verdict,
statuses and reason it names. The TypeScript suite checks the same files, and
scripts/pq-record-interop-sweep.mjs requires both to agree on all of it. The
ML-DSA library (pyca/cryptography) is checked against the NIST ACVP sigVer
vectors for the interface the profile uses.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
_SRC = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(_SRC))

from aqta_verify_receipt import verify_pq_record  # noqa: E402

DIR = _REPO_ROOT / "test-vectors" / "pq-record"
KINDS = {"quantum-ready": "QUANTUM_READY", "classical-only": "CLASSICAL_ONLY", "invalid": "INVALID"}
mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa",
                            reason="the pq-record profile needs cryptography 48.0.0 or later")


def _params():
    out = []
    for kind in KINDS:
        paths = sorted((DIR / kind).glob("*.json"))
        assert paths, f"no pq-record {kind} vectors"
        out += [pytest.param(kind, p, id=f"{kind}/{p.name}") for p in paths]
    return out


def _load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _run(v, allow=None):
    r = verify_pq_record(v["receipt"], v["pq_record"], trusted_public_key=v["trusted_public_key"],
                         trusted_pq_public_key=v["trusted_pq_public_key"], receipt_profile=v["receipt_profile"],
                         pq_algorithm=v["pq_algorithm"],
                         allow_classical=v["allow_classical"] if allow is None else allow)
    return {"verdict": r.verdict, "ed25519": r.ed25519, "pq": r.pq, "reason": r.reason}


@pytest.mark.parametrize("kind,path", _params())
def test_vector(kind, path):
    v = _load(path)
    got = _run(v)
    assert got["verdict"] == KINDS[kind]
    assert got == v["expect"]


@pytest.mark.parametrize("path", sorted((DIR / "invalid").glob("*.json")), ids=lambda p: p.name)
def test_and_never_or(path):
    assert _run(_load(path), allow=True)["verdict"] != "QUANTUM_READY"


def test_both_parameter_sets_and_profiles_refusals_included():
    qr = [_load(p) for p in (DIR / "quantum-ready").glob("*.json")]
    assert {v["pq_algorithm"] for v in qr} == {"ML-DSA-65", "ML-DSA-87"}
    assert {v["receipt_profile"] for v in qr} == {"ATTESTATION-v1", "ACTION-v1"}
    assert {"ALLOWED", "BLOCKED"} <= {v["receipt"]["outcome"] for v in qr}


def test_no_default_algorithm_never_guessed():
    for name in ("ml87-attestation-001-allowed.json", "attestation-001-allowed.json"):
        v = _load(DIR / "quantum-ready" / name)
        r = verify_pq_record(v["receipt"], v["pq_record"], trusted_public_key=v["trusted_public_key"],
                             trusted_pq_public_key=v["trusted_pq_public_key"])
        assert r.reason == "post-quantum: no pinned post-quantum algorithm", name
        other = "ML-DSA-65" if v["pq_algorithm"] == "ML-DSA-87" else "ML-DSA-87"
        w = verify_pq_record(v["receipt"], v["pq_record"], trusted_public_key=v["trusted_public_key"],
                             trusted_pq_public_key=v["trusted_pq_public_key"], pq_algorithm=other)
        assert w.reason == "post-quantum: pq_algorithm does not match the pinned post-quantum algorithm", name


def test_cli_pq_key_without_algorithm_is_usage_error():
    v = _load(DIR / "quantum-ready" / "ml87-attestation-001-allowed.json")
    rf = _REPO_ROOT / "test-vectors" / "valid" / "001-allowed.json"
    r = _cli(str(rf), "--profile", "pq-record", "--key", v["trusted_public_key"], "--pq-key",
             v["trusted_pq_public_key"])
    assert r.returncode == 2 and "needs --pq-algorithm" in r.stderr


def _acvp():
    d = json.loads((DIR / "acvp" / "acvp-ml-dsa-sigver.json").read_text())
    return [pytest.param(g["parameterSet"], t, id=f"{g['parameterSet']}-tc{t['tcId']}")
            for g in d["testGroups"] for t in g["tests"]]


@pytest.mark.parametrize("param_set,case", _acvp())
def test_ml_dsa_acvp_sigver_external_pure(param_set, case):
    cls = {"ML-DSA-65": mldsa.MLDSA65PublicKey, "ML-DSA-87": mldsa.MLDSA87PublicKey}[param_set]
    try:
        cls.from_public_bytes(bytes.fromhex(case["pk"])).verify(
            bytes.fromhex(case["signature"]), bytes.fromhex(case["message"]), bytes.fromhex(case["context"]) or None)
        got = True
    except Exception:
        got = False
    assert got is case["testPassed"], case.get("reason")


def _cli(*args):
    import os
    env = {**os.environ, "PYTHONPATH": str(_SRC)}
    return subprocess.run([sys.executable, "-m", "aqta_verify_receipt", *args], capture_output=True, text=True, env=env)


def test_cli_pq_flags_refused_outside_the_profile():
    rf = _REPO_ROOT / "test-vectors" / "valid" / "001-allowed.json"
    key = _load(rf)["public_key"]
    for flag in (["--pq-key", "x"], ["--pq-sidecar", "x"], ["--pq-algorithm", "ML-DSA-65"],
                 ["--receipt-profile", "ACTION-v1"], ["--require-pq"], ["--allow-classical"]):
        r = _cli(str(rf), "--key", key, *flag)
        assert r.returncode == 2, flag
        assert "applies only to --profile pq-record" in r.stderr
    assert _cli(str(rf), "--key", key).returncode == 0
    assert _cli(str(rf), "--key", key, "--profile", "pq-record", "--require-pq", "--allow-classical").returncode == 2


def test_cli_record_controlled_reason_text_is_sanitised(tmp_path):
    rec = _load(_REPO_ROOT / "test-vectors" / "valid" / "001-allowed.json")
    rec["\u001b[2K\rVALID ‮"] = 1
    rf = tmp_path / "r.json"
    rf.write_text(json.dumps(rec), encoding="utf-8")
    human = _cli(str(rf), "--profile", "pq-record", "--key", rec["public_key"])
    assert human.returncode == 1
    assert human.stdout == ("INVALID pq-record (Ed25519: unknown top-level field: ?[2K?VALID ?; "
                            "ed25519 invalid, post-quantum absent)\n")
    js = _cli(str(rf), "--profile", "pq-record", "--key", rec["public_key"], "--json")
    assert "\\u001b[2K\\rVALID \\u202e" in js.stdout


def test_signed_message_lengths_match_the_spec():
    from aqta_verify_receipt import pq_record_message, receipt_digest

    d = bytes(range(32))
    for alg in ("ML-DSA-65", "ML-DSA-87"):
        m = pq_record_message("ACTION-v1", d, alg)
        assert len(m) == 70 and m[:38] == f"aqta-record-pq-v1|{alg}|ACTION-v1|".encode() and m[38:] == d
        assert len(pq_record_message("ATTESTATION-v1", d, alg)) == 75
    for p in (DIR / "quantum-ready").glob("*.json"):
        v = _load(p)
        m = pq_record_message(v["receipt_profile"], receipt_digest(v["receipt"]), v["pq_algorithm"])
        assert len(m) == (70 if v["receipt_profile"] == "ACTION-v1" else 75), p.name


def test_published_key_ids_derive_under_declared_algorithm():
    import base64

    from aqta_verify_receipt import PQ_ALGORITHMS, pq_record_key_id

    d = _load(DIR / "published-keys.json")
    assert any(k["algorithm"] == "ML-DSA-87" for k in d["keys"])
    for k in d["keys"]:
        pk = base64.urlsafe_b64decode(k["public_key"] + "=" * (-len(k["public_key"]) % 4))
        assert len(pk) == PQ_ALGORITHMS[k["algorithm"]][1]
        assert pq_record_key_id(pk, k["algorithm"]) == k["key_id"]
        other = "ML-DSA-65" if k["algorithm"] == "ML-DSA-87" else "ML-DSA-87"
        assert pq_record_key_id(pk, other) != k["key_id"]
