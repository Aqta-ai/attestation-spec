"""Generate the number-spelling vectors in test-vectors/number-spelling.

A JSON number has more than one spelling: 11, 11.0 and 1.1e1 are one number.
A JavaScript parser returns the same value for all three. A Python parser
returns an int for the first and a float for the other two, and until 1.5.1
the Python proof verifier required an int, so a signed tree head whose size
was written 11.0 verified in TypeScript and was refused in Python.

These vectors pin the rule both verifiers now follow for the numeric members
of a tree head, an inclusion proof, a consistency proof, a history bundle and
a witnessed bundle: an integer-valued number in the safe range is that
integer however it is spelled, and anything else is refused.

The files are written as text, never through json.dumps, because json.dumps
cannot emit 11.0 for an int and the spelling is the whole point. A document
is built with placeholder strings and each placeholder is then replaced by
the literal token. For the same reason a harness must hand each file to a
verifier as bytes: parsing a vector and serialising it again erases what it
tests.

Heads are signed with the throwaway key the adversary vectors use (private
bytes 0..31). The witnessed vectors are derived from
test-vectors/witnessed/pass/005-one-record.json and keep its throwaway keys.
Nothing here is secret and none of these is a production key.

Every vector is checked with the Python verifier before it is written, so the
corpus cannot drift from the implementation that generated it. The sweep
scripts/number-spelling-interop-sweep.mjs then holds both command-line
verifiers to the same exit code, verdict and reason on the same bytes.

  PYTHONPATH=packages/verify-receipt-py/src python3 scripts/make-number-spelling-vectors.py
"""
import base64
import json
import pathlib
import shutil
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "packages" / "verify-receipt-py" / "src"))
from make_transparency_vectors_lib import consistency_path, inclusion_path, leaf_hash, merkle_root  # noqa: E402
from aqta_verify_receipt import verify_witnessed  # noqa: E402
from aqta_verify_receipt.proof_auth import authenticate_consistency, authenticate_inclusion  # noqa: E402
from aqta_verify_receipt.transparency import assess_history, verify_signed_tree_head  # noqa: E402

OUT = ROOT / "test-vectors" / "number-spelling"
KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
PUB = base64.urlsafe_b64encode(KEY.public_key().public_bytes_raw()).decode().rstrip("=")
LEAVES = [leaf_hash(f"receipt-{i:04d}".encode()) for i in range(11)]

WITNESSED_BASE = ROOT / "test-vectors" / "witnessed" / "pass" / "005-one-record.json"
WITNESSED_PIN = (ROOT / "test-vectors" / "witnessed" / "INDEX.md").read_text().split(
    "Vector issuer key (pin it): `")[1].split("`")[0]


class Raw:
    """A literal JSON token to be written exactly as given."""

    def __init__(self, token: str):
        self.token = token


def to_text(doc) -> str:
    """json.dumps, with every Raw written as its literal token."""
    raws = []

    def default(o):
        if isinstance(o, Raw):
            raws.append(o.token)
            return f"@@RAW{len(raws) - 1}@@"
        raise TypeError(type(o))

    text = json.dumps(doc, indent=2, sort_keys=True, default=default)
    for i, token in enumerate(raws):
        placeholder = f'"@@RAW{i}@@"'
        assert text.count(placeholder) == 1
        text = text.replace(placeholder, token)
    return text + "\n"


def head(n: int, stamp: str, spelled=None, signed_size=None) -> dict:
    """A public head over the first n leaves. `spelled` is the token written for
    tree_size; the signature always covers the decimal integer `signed_size`."""
    root = merkle_root(LEAVES[:n]) if n <= len(LEAVES) else merkle_root(LEAVES)
    size = n if signed_size is None else signed_size
    signed = b"aqta-sth-public-v1|" + str(size).encode() + b"|" + root + b"|" + stamp.encode()
    return {
        "v": 1, "log": "public", "tree_size": n if spelled is None else Raw(spelled), "root_hash": root.hex(),
        "timestamp": stamp,
        "signature": base64.urlsafe_b64encode(KEY.sign(signed)).decode().rstrip("="),
    }


def inclusion(index: int, n: int = 11, size=None, idx=None) -> dict:
    leaves = LEAVES[:n]
    return {
        "leaf_index": index if idx is None else Raw(idx), "tree_size": n if size is None else Raw(size),
        "leaf_hash": leaves[index].hex(), "root_hash": merkle_root(leaves).hex(),
        "audit_path": [h.hex() for h in inclusion_path(leaves, index)],
    }


def consistency(old: int, new: int = 11, old_spelled=None, new_spelled=None) -> dict:
    return {
        "old_size": old if old_spelled is None else Raw(old_spelled),
        "new_size": new if new_spelled is None else Raw(new_spelled),
        "old_root": merkle_root(LEAVES[:old]).hex(), "new_root": merkle_root(LEAVES[:new]).hex(),
        "consistency_path": [h.hex() for h in consistency_path(LEAVES, old, new)],
    }


VECTORS = []   # (bucket, name, why, text, run, expect)
SUPPORT = {}   # name -> text


def support(name: str, doc) -> str:
    SUPPORT[name] = to_text(doc)
    return f"support/{name}"


def add(bucket: str, name: str, why: str, doc, run: dict, expect: dict) -> None:
    VECTORS.append((bucket, name, why, to_text(doc), run, expect))


def build() -> None:
    h11 = support("head-11.json", head(11, "2026-12-06T12:11:00Z"))
    h4 = support("head-04.json", head(4, "2026-12-06T12:04:00Z"))
    h11_exp = support("head-11-exponent.json", head(11, "2026-12-06T12:11:00Z", spelled="1.1e1"))
    proof_key = {"tool": "proof", "key": PUB}

    # ---- pass: one integer, several spellings -------------------------------
    ok = {"exit": 0, "valid": True, "reason": None}
    add("pass", "001-head-tree-size-decimal-point",
        "A public tree head whose tree_size is written 11.0. The signature covers the decimal string 11.",
        head(11, "2026-12-06T12:11:00Z", spelled="11.0"), proof_key, ok)
    add("pass", "002-head-tree-size-exponent",
        "The same head with tree_size written 1.1e1.",
        head(11, "2026-12-06T12:11:00Z", spelled="1.1e1"), proof_key, ok)
    add("pass", "003-inclusion-sizes-decimal-point",
        "An inclusion proof with tree_size 11.0 and leaf_index 5.0, against a signed head at size 11 and the "
        "leaf hash it is about.",
        inclusion(5, size="11.0", idx="5.0"),
        {**proof_key, "sth": [h11], "leaf_hash": LEAVES[5].hex()}, {**ok, "status": "valid"})
    add("pass", "004-inclusion-against-head-spelled-otherwise",
        "An inclusion proof with tree_size 11 against a signed head whose tree_size is written 1.1e1: the two "
        "name one size.",
        inclusion(5), {**proof_key, "sth": [h11_exp], "leaf_hash": LEAVES[5].hex()}, {**ok, "status": "valid"})
    add("pass", "005-consistency-sizes-decimal-point",
        "A consistency proof with old_size 4.0 and new_size 1.1e1, against signed heads at sizes 4 and 11.",
        consistency(4, old_spelled="4.0", new_spelled="1.1e1"),
        {**proof_key, "sth": [h4, h11]}, {**ok, "status": "valid"})
    add("pass", "006-history-sizes-decimal-point",
        "A history bundle in which every size and index is written with a decimal point: two heads, the "
        "consistency proof between them and one inclusion proof.",
        {"heads": [head(5, "2026-12-06T12:05:00Z", spelled="5.0"), head(11, "2026-12-06T12:11:00Z", spelled="11.0")],
         "consistency": [consistency(5, old_spelled="5.0", new_spelled="11.0")],
         "inclusions": [{"proof": inclusion(2, size="11.0", idx="2.0"), "record_timestamp": "2026-12-06T12:02:00Z"}]},
        proof_key, {**ok, "verdict": "consistent"})

    # ---- fail: not an integer in the safe range -----------------------------
    bad_head = {"exit": 1, "valid": False, "reason": "head must carry an integer tree_size"}
    add("fail", "001-head-tree-size-fraction",
        "tree_size 11.5. The signature covers 11, so a verifier that truncates accepts a head nobody signed.",
        head(11, "2026-12-06T12:11:00Z", spelled="11.5"), proof_key, bad_head)
    add("fail", "002-head-tree-size-past-the-safe-range",
        "tree_size 9007199254740992.0, which is 2^53: one past the largest size both verifiers represent "
        "exactly. The signature covers that integer.",
        head(11, "2026-12-06T12:11:00Z", spelled="9007199254740992.0", signed_size=9007199254740992),
        proof_key, bad_head)
    add("fail", "003-head-tree-size-true",
        "tree_size true, on a head signed at size 1. A verifier that reads a boolean as a number accepts it.",
        head(1, "2026-12-06T12:01:00Z", spelled="true"), proof_key, bad_head)
    add("fail", "004-head-tree-size-string",
        "tree_size \"11\", a string. The signature covers 11.",
        head(11, "2026-12-06T12:11:00Z", spelled='"11"'), proof_key, bad_head)
    inc_run = {**proof_key, "sth": [h11], "leaf_hash": LEAVES[5].hex()}
    add("fail", "005-inclusion-tree-size-fraction",
        "An inclusion proof with tree_size 11.5, against a signed head at size 11.",
        inclusion(5, size="11.5"), inc_run,
        {"exit": 1, "valid": False, "status": "invalid", "reason": "tree_size must be a positive integer"})
    add("fail", "006-inclusion-leaf-index-true",
        "An inclusion proof for leaf 1 with leaf_index true.",
        inclusion(1, idx="true"), {**proof_key, "sth": [h11], "leaf_hash": LEAVES[1].hex()},
        {"exit": 1, "valid": False, "status": "invalid", "reason": "leaf_index must be an integer inside the tree"})
    add("fail", "007-inclusion-tree-size-string",
        "An inclusion proof with tree_size \"11\", a string.",
        inclusion(5, size='"11"'), inc_run,
        {"exit": 1, "valid": False, "status": "invalid", "reason": "tree_size must be a positive integer"})
    add("fail", "008-consistency-old-size-fraction",
        "A consistency proof with old_size 4.5, against signed heads at sizes 4 and 11.",
        consistency(4, old_spelled="4.5"), {**proof_key, "sth": [h4, h11]},
        {"exit": 1, "valid": False, "status": "invalid", "reason": "old_size must be a positive integer"})
    add("fail", "009-history-consistency-old-size-true",
        "A history bundle with signed heads at sizes 1 and 11 and a consistency proof whose old_size is true. "
        "No head has the size true, so the endpoint is unsigned. Until 1.5.1 the Python verifier matched true "
        "to the head of size 1 and named a fork where the TypeScript verifier named an unsigned root.",
        {"heads": [head(1, "2026-12-06T12:01:00Z"), head(11, "2026-12-06T12:11:00Z")],
         "consistency": [consistency(1, old_spelled="true")]},
        proof_key,
        {"exit": 1, "valid": False, "verdict": "unsigned_root",
         "reason": "consistency 0: an endpoint is not a signed head in this bundle"})

    # ---- witnessed profile ---------------------------------------------------
    base = json.loads(WITNESSED_BASE.read_text())
    w_run = {"tool": "witnessed", "key": WITNESSED_PIN, "witness_keys": base["witness_keys"],
             "tolerance_seconds": base["tolerance_seconds"]}

    def witnessed(change) -> dict:
        b = json.loads(json.dumps(base["bundle"]))
        change(b)
        return b

    def all_floats(b):
        b["head"]["tree_size"] = Raw(f'{b["head"]["tree_size"]}.0')
        for c in b["consistency"]:
            c["old_size"], c["new_size"] = Raw(f'{c["old_size"]}.0'), Raw(f'{c["new_size"]}.0')
        for r in b["records"]:
            p = r["proof"]
            p["tree_size"], p["leaf_index"] = Raw(f'{p["tree_size"]}.0'), Raw(f'{p["leaf_index"]}.0')

    add("pass", "007-witnessed-sizes-decimal-point",
        "witnessed/pass/005-one-record with the head's tree_size, every consistency size and the record "
        "proof's tree_size and leaf_index written with a decimal point.",
        witnessed(all_floats), w_run, {"exit": 0, "verdict": "PASS", "reason": None})

    def proof_fraction(b):
        p = b["records"][0]["proof"]
        p["tree_size"] = Raw(f'{p["tree_size"]}.5')

    add("fail", "010-witnessed-proof-tree-size-fraction",
        "witnessed/pass/005-one-record with the record proof's tree_size written with .5.",
        witnessed(proof_fraction), w_run,
        {"exit": 1, "verdict": "FAIL", "reason": "records[0].proof does not target the head"})

    def proof_string(b):
        p = b["records"][0]["proof"]
        p["tree_size"] = Raw(f'"{p["tree_size"]}"')

    add("fail", "011-witnessed-proof-tree-size-string",
        "witnessed/pass/005-one-record with the record proof's tree_size written as a string.",
        witnessed(proof_string), w_run,
        {"exit": 1, "verdict": "FAIL", "reason": "records[0].proof does not target the head"})


def python_says(text: str, run: dict) -> dict:
    """What the Python library answers for the parsed text, in the manifest's terms."""
    doc = json.loads(text)
    if run["tool"] == "witnessed":
        r = verify_witnessed(doc, trusted_public_key=run["key"], witness_keys=run["witness_keys"],
                             tolerance_seconds=run["tolerance_seconds"])
        return {"verdict": r.verdict, "reason": r.reason}
    if "heads" in doc:
        r = assess_history(doc, run["key"])
        return {"valid": r.valid, "verdict": r.verdict, "reason": r.reason}
    heads = [json.loads(SUPPORT[s.split("/", 1)[1]]) for s in run.get("sth", [])]
    if "audit_path" in doc:
        r = authenticate_inclusion(doc, trusted_public_key=run["key"], heads=heads, leaf_hash_hex=run.get("leaf_hash"))
        return {"valid": r.status == "valid", "status": r.status, "reason": r.reason}
    if "consistency_path" in doc:
        r = authenticate_consistency(doc, trusted_public_key=run["key"], heads=heads)
        return {"valid": r.status == "valid", "status": r.status, "reason": r.reason}
    r = verify_signed_tree_head(doc, run["key"])
    return {"valid": r.valid, "reason": r.reason}


def main() -> None:
    build()
    if OUT.exists():
        shutil.rmtree(OUT)
    (OUT / "support").mkdir(parents=True)
    for name, text in SUPPORT.items():
        (OUT / "support" / name).write_text(text)
    manifest, rows = [], []
    for bucket, name, why, text, run, expect in VECTORS:
        got = python_says(text, run)
        for k, v in got.items():
            assert expect.get(k) == v, f"{bucket}/{name}: python says {k}={v!r}, expected {expect.get(k)!r}"
        (OUT / bucket).mkdir(exist_ok=True)
        (OUT / bucket / f"{name}.json").write_text(text)
        manifest.append({"file": f"{bucket}/{name}.json", **run, "expect": expect})
        rows.append(f"| {bucket}/{name} | {why} |")
        print(f"  {bucket}/{name}")
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    (OUT / "INDEX.md").write_text(
        "# number-spelling vectors: generated index\n\n"
        "Generated by `scripts/make-number-spelling-vectors.py`; do not edit by hand.\n\n"
        f"Proof vectors are checked under the throwaway key `{PUB}`; witnessed vectors under the witnessed "
        f"corpus's issuer key `{WITNESSED_PIN}`. `manifest.json` carries the exact arguments and the expected "
        "exit code, verdict and reason for each file.\n\n"
        "| Vector | What it pins |\n|---|---|\n" + "\n".join(rows) + "\n")
    print(f"number-spelling: {sum(1 for v in VECTORS if v[0] == 'pass')} pass, "
          f"{sum(1 for v in VECTORS if v[0] == 'fail')} fail, {len(SUPPORT)} support")


if __name__ == "__main__":
    main()
