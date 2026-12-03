"""Generate conformance vectors for the pq-record profile (spec/PQ-RECORD-v1.md).

    python3 scripts/make-pq-record-vectors.py [--issuer-module PATH/TO/pq_record.py]

Writes test-vectors/pq-record/{quantum-ready,classical-only,invalid}/*.json and
test-vectors/pq-record/keys.json.

Receipts are the existing ATTESTATION-v1 and ACTION-v1 conformance vectors,
unchanged, with their own Ed25519 signatures. Post-quantum keys come from fixed
seeds (SHA-256 of a label, the 32-byte FIPS 204 seed) through pyca/cryptography,
the library the issuer uses. ML-DSA signing there is hedged, so a rerun gives
new signature bytes for the same keys; every expectation still holds.

With --issuer-module (the issuer's own pq_record.py), the ML-DSA-65 companions
are made by the issuer's make_companion, and for every receipt the generator
asserts that the issuer's record_digest and record_message give exactly the
bytes this verifier package computes. Without it the construction from the
spec is used. Never pass a production key: the seeds here are public.

Every invalid vector is a genuine quantum-ready pair changed in one respect.
Expected verdicts, statuses and reasons are written here by hand; only the
Ed25519 reason text is taken from the existing verifier, whose reasons the
ATTESTATION-v1 and ACTION-v1 sweeps already pin.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import importlib.util
import json
import os
import shutil
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "packages/verify-receipt-py/src"))

from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: E402

from aqta_verify_receipt import verify_receipt  # noqa: E402
from aqta_verify_receipt.pq_record import pq_record_key_id, pq_record_message, receipt_digest  # noqa: E402

OUT = ROOT / "test-vectors/pq-record"
ML65, ML87 = "ML-DSA-65", "ML-DSA-87"
PRIV = {"ML-DSA-44": mldsa.MLDSA44PrivateKey, ML65: mldsa.MLDSA65PrivateKey, ML87: mldsa.MLDSA87PrivateKey}


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def fromb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def seed(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()


class Key:
    def __init__(self, alg: str, label: str):
        self.alg, self.label = alg, label
        self.sk = PRIV[alg].from_seed_bytes(seed(label))
        self.pk = self.sk.public_key().public_bytes_raw()
        self.pin = b64u(self.pk)

    def sign(self, msg: bytes, ctx: bytes | None = None) -> bytes:
        return self.sk.sign(msg, ctx) if ctx else self.sk.sign(msg)


KEY65 = Key(ML65, "pq-record-vectors-ml-dsa-65")
OTHER65 = Key(ML65, "pq-record-vectors-other-ml-dsa-65")
KEY87 = Key(ML87, "pq-record-vectors-ml-dsa-87")
OTHER87 = Key(ML87, "pq-record-vectors-other-ml-dsa-87")
KEY44 = Key("ML-DSA-44", "pq-record-vectors-ml-dsa-44")
DEFAULT_KEY = {ML65: KEY65, ML87: KEY87}

ISSUER = None  # the issuer's pq_record module, when given


def load_issuer(path: Path):
    """Load the issuer's pq_record.py with its one relative import
    (`.attestation._canonical`) resolved to the issuer's own attestation.py."""
    for k in [k for k in os.environ if k.startswith(("AQTA_", "SEAL_PQ"))]:
        del os.environ[k]  # never let a real key into this process
    app_dir = path.resolve().parent
    pkg = types.ModuleType("_issuer_app")
    pkg.__path__ = [str(app_dir)]
    sys.modules["_issuer_app"] = pkg
    mods = {}
    for name in ("canonical", "attestation", "pq_record"):
        spec = importlib.util.spec_from_file_location(f"_issuer_app.{name}", app_dir / f"{name}.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[f"_issuer_app.{name}"] = mod
        spec.loader.exec_module(mod)
        mods[name] = mod
    return mods["pq_record"]


def companion(receipt, profile, *, key=None, alg=ML65, label=None, msg=None, ctx=None, d=None, key_id_alg=None):
    """A companion. alg picks the default signing key; label is the pq_algorithm written."""
    k = key or DEFAULT_KEY[alg]
    lab = label or k.alg
    if ISSUER is not None and k is KEY65 and lab == ML65 and msg is None and ctx is None and d is None:
        signer = ISSUER.PQRecordSigner(ML65, seed(k.label))
        assert signer.public_key == k.pk
        c = ISSUER.make_companion(receipt, profile, signer)
        assert c["pq_key_id"] == pq_record_key_id(k.pk, ML65)
        return c
    dg = d if d is not None else receipt_digest(receipt)
    m = msg if msg is not None else pq_record_message(profile, dg, k.alg)
    return {
        "v": "pq-record-1", "receipt_profile": profile, "receipt_sha256": dg.hex(), "pq_algorithm": lab,
        "pq_key_id": key_id(k.pk, key_id_alg or lab), "pq_signature": b64u(k.sign(m, ctx)),
    }


def key_id(pk: bytes, alg: str) -> str:
    prefix = {ML65: "aqta-pqr-", ML87: "aqta-pqr87-"}.get(alg, "aqta-pqr-")
    return prefix + hashlib.sha256(pk).hexdigest()[:16]


def ed_reason(receipt, profile, pin):
    r = verify_receipt(receipt, trusted_public_key=pin, profile="ACTION-v1" if profile == "ACTION-v1" else None)
    assert not r.valid, "expected an Ed25519 failure"
    return f"Ed25519: {r.reason}"


def E(verdict, ed25519, pq, reason=None):
    return {"verdict": verdict, "ed25519": ed25519, "pq": pq, "reason": reason}


QR = E("QUANTUM_READY", "valid", "valid")
count = 0


def write(kind, name, note, receipt, pq, expect, *, profile="ATTESTATION-v1", ed="__receipt__", pq_pin="__default__",
          alg=ML65, allow=False):
    global count
    if ed == "__receipt__":
        ed = receipt.get("public_key") if isinstance(receipt, dict) else None
    if pq_pin == "__default__":
        pq_pin = DEFAULT_KEY[alg].pin if alg in DEFAULT_KEY else KEY65.pin
    (OUT / kind).mkdir(parents=True, exist_ok=True)
    vec = {"_note": note, "receipt": receipt, "pq_record": pq, "receipt_profile": profile, "trusted_public_key": ed,
           "trusted_pq_public_key": pq_pin, "pq_algorithm": alg, "allow_classical": allow, "expect": expect}
    (OUT / kind / f"{name}.json").write_text(json.dumps(vec, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    count += 1


def load(d):
    return [(p.stem, json.loads(p.read_text(encoding="utf-8"))) for p in sorted((ROOT / d).glob("*.json"))]


def flip(s, at=None):
    b = bytearray(fromb64u(s))
    b[len(b) // 2 if at is None else at] ^= 1
    return b64u(bytes(b))


def main():
    global ISSUER
    ap = argparse.ArgumentParser()
    ap.add_argument("--issuer-module", type=Path, default=None)
    a = ap.parse_args()
    if a.issuer_module is not None:
        ISSUER = load_issuer(a.issuer_module)

    for kind in ("quantum-ready", "classical-only", "invalid"):
        shutil.rmtree(OUT / kind, ignore_errors=True)
    ATT = load("test-vectors/valid")
    ACT = load("test-vectors/action/valid")

    if ISSUER is not None:
        # The issuer's bytes are this package's bytes, for every receipt.
        for profile, vs in (("ATTESTATION-v1", ATT), ("ACTION-v1", ACT)):
            for _, r in vs:
                assert ISSUER.record_digest(r) == receipt_digest(r)
                assert ISSUER.record_message(ML65, profile, receipt_digest(r)) == \
                    pq_record_message(profile, receipt_digest(r), ML65)

    for alg, tag in ((ML65, ""), (ML87, "ml87-")):
        for name, r in ATT:
            write("quantum-ready", f"{tag}attestation-{name}",
                  f"ATTESTATION-v1 vector {name}, unchanged, with an {alg} companion.", r,
                  companion(r, "ATTESTATION-v1", alg=alg), QR, alg=alg)
        for name, r in ACT:
            write("quantum-ready", f"{tag}action-{name}",
                  f"ACTION-v1 vector {name}, unchanged, with an {alg} companion.", r,
                  companion(r, "ACTION-v1", alg=alg), QR, profile="ACTION-v1", alg=alg)

    att, att2, act, act_blocked = ATT[0][1], ATT[1][1], ACT[0][1], ACT[1][1]
    assert att2["outcome"] == "BLOCKED" and act_blocked["outcome"] == "BLOCKED"
    good = companion(att, "ATTESTATION-v1")
    good87 = companion(att, "ATTESTATION-v1", alg=ML87)
    good_act = companion(act, "ACTION-v1")
    write("quantum-ready", "allow-classical-set", "allow_classical changes only what an ABSENT companion means.",
          att, good, QR, allow=True)

    CO = E("CLASSICAL_ONLY", "valid", "absent", "no post-quantum signature; classical only")
    write("classical-only", "attestation-no-companion-allowed",
          "No companion, and the caller explicitly allowed classical receipts.", att, None, CO, allow=True)
    write("classical-only", "action-no-companion-allowed", "ACTION-v1, no companion, classical explicitly allowed.",
          act, None, CO, profile="ACTION-v1", allow=True)

    def inv(name, note, receipt, pq, expect, **o):
        write("invalid", name, note, receipt, pq, expect, **o)

    def ML(reason):
        return E("INVALID", "valid", "invalid", f"post-quantum: {reason}")

    MISSING = E("INVALID", "valid", "absent", "post-quantum signature missing; the pq-record profile requires it")
    inv("companion-missing", "No companion under the default profile is INVALID, never a pass.", att, None, MISSING)
    inv("action-companion-missing", "ACTION-v1 with no companion under the default profile.", act, None, MISSING,
        profile="ACTION-v1")
    inv("action-refused-companion-missing", "A refused ACTION-v1 record with no companion.", act_blocked, None,
        MISSING, profile="ACTION-v1")

    # Wrong record: digest mismatch.
    inv("bound-to-another-receipt", "A genuine companion for a different receipt (digest mismatch).", att,
        companion(att2, "ATTESTATION-v1"), ML("pq-record is bound to a different receipt"))
    inv("action-bound-to-refused-record", "The companion of the refused ACTION-v1 record offered for the allowed one.",
        act, companion(act_blocked, "ACTION-v1"), ML("pq-record is bound to a different receipt"), profile="ACTION-v1")
    inv("binds-fields-not-signature",
        "Signed over the receipt without its signature member, so it does not bind the Ed25519 signature.", att,
        companion(att, "ATTESTATION-v1", d=receipt_digest({k: v for k, v in att.items() if k != "signature"})),
        ML("pq-record is bound to a different receipt"))
    wrong_digest = copy.deepcopy(good)
    wrong_digest["receipt_sha256"] = hashlib.sha256(b"another record").hexdigest()
    inv("receipt-sha256-wrong", "receipt_sha256 names another digest.", att, wrong_digest,
        ML("pq-record is bound to a different receipt"))
    upper = copy.deepcopy(good)
    upper["receipt_sha256"] = good["receipt_sha256"].upper()
    inv("receipt-sha256-uppercase", "Digest spelled in upper-case hex.", att, upper,
        ML("receipt_sha256 must be 64 lowercase hex characters"))

    # Record changed after signing: Ed25519 fails, and a PQ pass never rescues it.
    tampered = copy.deepcopy(att)
    tampered["model"] = "gpt-4o-mini"
    inv("receipt-tampered", "model changed after both signatures were made.", tampered, good,
        E("INVALID", "invalid", "invalid", ed_reason(tampered, "ATTESTATION-v1", att["public_key"])))
    inv("receipt-tampered-companion-resigned",
        "model changed and the companion re-signed over the changed receipt: a valid post-quantum signature never "
        "rescues a failed Ed25519 one.", tampered, companion(tampered, "ATTESTATION-v1"),
        E("INVALID", "invalid", "valid", ed_reason(tampered, "ATTESTATION-v1", att["public_key"])))
    act_t = copy.deepcopy(act_blocked)
    act_t["outcome"] = "ALLOWED"
    inv("action-refusal-flipped-to-allowed", "A refused ACTION-v1 record relabelled ALLOWED after both signatures.",
        act_t, companion(act_blocked, "ACTION-v1"),
        E("INVALID", "invalid", "invalid", ed_reason(act_t, "ACTION-v1", act["public_key"])), profile="ACTION-v1")
    ed_bad = copy.deepcopy(att)
    ed_bad["signature"] = flip(att["signature"], 5)
    inv("ed25519-signature-swapped", "Ed25519 signature changed; the companion binds the original, so both fail.",
        ed_bad, good, E("INVALID", "invalid", "invalid", ed_reason(ed_bad, "ATTESTATION-v1", att["public_key"])))
    inv("wrong-ed25519-pin", "The relying party pinned another Ed25519 key.", att, good,
        E("INVALID", "invalid", "valid", ed_reason(att, "ATTESTATION-v1", act["public_key"])), ed=act["public_key"])
    inv("no-ed25519-pin", "No Ed25519 key pinned.", att, good,
        E("INVALID", "invalid", "valid", "Ed25519: no pinned Ed25519 key"), ed=None)

    # One-bit flips in the signature.
    for name, a, comp, prof, rec in (("pq-signature-bit-flip", ML65, good, "ATTESTATION-v1", att),
                                     ("action-pq-signature-bit-flip", ML65, good_act, "ACTION-v1", act),
                                     ("ml87-pq-signature-bit-flip", ML87, good87, "ATTESTATION-v1", att)):
        c = copy.deepcopy(comp)
        c["pq_signature"] = flip(comp["pq_signature"])
        inv(name, f"One bit of the {a} signature flipped.", rec, c, ML("post-quantum signature check failed"),
            profile=prof, alg=a)
    for at, part in ((3, "commitment hash"), (100, "response z"), (3309 - 3, "hint")):
        c = copy.deepcopy(good)
        c["pq_signature"] = flip(good["pq_signature"], at)
        inv(f"pq-signature-bit-flip-{part.split()[-1]}", f"One bit of the ML-DSA-65 {part} flipped.", att, c,
            ML("post-quantum signature check failed"))
    refused = companion(act_blocked, "ACTION-v1")
    write("quantum-ready", "action-refused-with-companion",
          "A refused (BLOCKED) ACTION-v1 record carries the same companion as an allowed one.", act_blocked, refused,
          QR, profile="ACTION-v1")
    c = copy.deepcopy(refused)
    c["pq_signature"] = flip(refused["pq_signature"])
    inv("action-refused-pq-signature-bit-flip", "A refused ACTION-v1 record: one bit of the ML-DSA signature flipped.",
        act_blocked, c, ML("post-quantum signature check failed"), profile="ACTION-v1")

    # Key id.
    for name, note, kid in (
        ("pq-key-id-wrong", "pq_key_id names another key; the signature is genuine.", key_id(OTHER65.pk, ML65)),
        ("pq-key-id-wrong-prefix", "pq_key_id carries the ML-DSA-87 prefix for an ML-DSA-65 key.",
         key_id(KEY65.pk, ML87)),
        ("pq-key-id-ed25519-style", "pq_key_id in the Ed25519 issuer key id format.",
         "aqta-att-" + hashlib.sha256(KEY65.pk).hexdigest()[:16]),
        ("pq-key-id-uppercase", "pq_key_id hex in upper case.", key_id(KEY65.pk, ML65).upper()),
    ):
        c = copy.deepcopy(good)
        c["pq_key_id"] = kid
        inv(name, note, att, c, ML("pq_key_id does not match the pinned post-quantum key"))
    inv("wrong-pq-key", "Signed by a key the relying party did not pin.", att,
        companion(att, "ATTESTATION-v1", key=OTHER65), ML("pq_key_id does not match the pinned post-quantum key"))
    relabel = companion(att, "ATTESTATION-v1", key=OTHER65)
    relabel["pq_key_id"] = key_id(KEY65.pk, ML65)
    inv("wrong-pq-key-relabelled", "Signed by another key, relabelled with the pinned key id.", att, relabel,
        ML("post-quantum signature check failed"))
    inv("pq-present-no-pinned-pq-key", "A companion is present but no post-quantum key is pinned.", att, good,
        ML("no pinned post-quantum key"), pq_pin=None)

    # Canonical base64url, the 1.4.3 rule.
    def with_sig(s, base=good):
        c = copy.deepcopy(base)
        c["pq_signature"] = s
        return c

    sig = good["pq_signature"]
    assert len(sig) % 4 == 0 and len(fromb64u(sig)) == 3309
    # 3309 bytes = 4412 characters, a multiple of four, so it has no unused bits. Two
    # dropped bytes leave 3307 = 4410 characters ending in 2 unused bits: those carry
    # the zero-trailing-bit case with a length the verifier would otherwise reach.
    inv("pq-signature-padded", "Signature with base64 padding.", att, with_sig(sig + "=="),
        ML("pq_signature: not base64url"))
    std = base64.b64encode(fromb64u(sig)).decode().rstrip("=")
    assert "+" in std or "/" in std
    inv("pq-signature-standard-alphabet", "Signature in the standard base64 alphabet.", att, with_sig(std),
        ML("pq_signature: not base64url"))
    inv("pq-signature-whitespace", "Signature with a trailing line feed.", att, with_sig(sig + "\n"),
        ML("pq_signature: not base64url"))
    inv("pq-signature-length-1-mod-4", "One extra character: no byte string has this length.", att,
        with_sig(sig + "A"), ML("pq_signature: not base64url"))
    short = b64u(fromb64u(sig)[:3307])
    nz = short[:-1] + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".index(short[-1]) | 1]
    assert nz != short
    inv("pq-signature-nonzero-trailing-bits",
        "A 3307-byte signature spelled with a non-zero unused low bit in its final character.", att, with_sig(nz),
        ML("pq_signature: non-canonical base64url"))
    inv("pq-signature-non-canonical-extra", "Two extra characters whose unused low bits are not zero.", att,
        with_sig(sig + "AB"), ML("pq_signature: non-canonical base64url"))
    pk_nz = KEY65.pin[:-1] + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".index(KEY65.pin[-1]) | 1]
    assert len(KEY65.pin) % 4 != 0 and pk_nz != KEY65.pin
    inv("pinned-pq-key-nonzero-trailing-bits",
        "The pinned ML-DSA-65 key spelled with a non-zero unused low bit.", att, good,
        ML("pinned post-quantum key: non-canonical base64url"), pq_pin=pk_nz)
    inv("pinned-pq-key-padded", "The pinned ML-DSA-65 key with padding.", att, good,
        ML("pinned post-quantum key: not base64url"), pq_pin=KEY65.pin + "=")

    # Lengths: truncated, too long.
    inv("pq-signature-truncated", "Last three bytes removed.", att, with_sig(b64u(fromb64u(sig)[:3306])),
        ML("pq_signature length != 3309 bytes"))
    inv("pq-signature-truncated-half", "Signature cut to half its length.", att, with_sig(b64u(fromb64u(sig)[:1654])),
        ML("pq_signature length != 3309 bytes"))
    inv("pq-signature-too-long", "One extra zero byte, canonically encoded.", att,
        with_sig(b64u(fromb64u(sig) + b"\0")), ML("pq_signature length != 3309 bytes"))
    inv("ml87-pq-signature-truncated", "ML-DSA-87: last three bytes removed.", att,
        with_sig(b64u(fromb64u(good87["pq_signature"])[:4624]), good87), ML("pq_signature length != 4627 bytes"),
        alg=ML87)

    # Algorithm strings.
    def alg_label(a, base=good):
        c = copy.deepcopy(base)
        c["pq_algorithm"] = a
        return c

    for name, a in (("lowercase", "ml-dsa-65"), ("ml-dsa-44", "ML-DSA-44"), ("slh-dsa", "SLH-DSA-SHA2-128s"),
                    ("no-hyphen", "MLDSA65"), ("dilithium3", "Dilithium3"), ("trailing-space", "ML-DSA-65 "),
                    ("empty", "")):
        inv(f"pq-algorithm-{name}", f"pq_algorithm spelled {a!r}: not an algorithm this profile defines.", att,
            alg_label(a), ML("unsupported pq_algorithm"))
    inv("alg-not-pinned",
        "A genuine ML-DSA-87 companion, but the caller named no pinned algorithm: there is no default, and the "
        "algorithm is never inferred from the companion or from a length.", att, good87,
        ML("no pinned post-quantum algorithm"), alg=None, pq_pin=KEY87.pin)
    inv("alg-not-pinned-ml65", "The same for a genuine ML-DSA-65 companion.", att, good,
        ML("no pinned post-quantum algorithm"), alg=None, pq_pin=KEY65.pin)
    write("classical-only", "no-companion-no-pq-pin-allowed",
          "No companion, no post-quantum key or algorithm pinned, classical explicitly allowed.", att, None,
          E("CLASSICAL_ONLY", "valid", "absent", "no post-quantum signature; classical only"), alg=None, pq_pin=None,
          allow=True)
    inv("alg-pinned-unknown", "The relying party names an algorithm this profile does not define.", att, good,
        E("INVALID", "not_checked", "not_checked", "unsupported pinned post-quantum algorithm"), alg="ML-DSA-44",
        pq_pin=KEY65.pin)

    # Parameter-set confusion between ML-DSA-65 and ML-DSA-87 (and 44): the declared
    # algorithm decides, lengths are checked against it, never used to guess it.
    MISMATCH = ML("pq_algorithm does not match the pinned post-quantum algorithm")
    inv("alg-65-companion-pinned-87", "A genuine ML-DSA-65 companion; the relying party pinned an ML-DSA-87 key.",
        att, good, MISMATCH, alg=ML87)
    inv("alg-87-companion-pinned-65", "A genuine ML-DSA-87 companion; the relying party pinned an ML-DSA-65 key.",
        att, good87, MISMATCH)
    inv("alg-65-signature-declared-87",
        "An ML-DSA-65 signature and key id declared ML-DSA-87; ML-DSA-87 key pinned. The 3309-byte signature is not "
        "an ML-DSA-87 signature.", att,
        companion(att, "ATTESTATION-v1", key=KEY65, label=ML87, key_id_alg=ML87),
        ML("pq_signature length != 4627 bytes"), alg=ML87)
    inv("alg-87-signature-declared-65",
        "An ML-DSA-87 signature declared ML-DSA-65; ML-DSA-65 key pinned. The 4627-byte signature is not an "
        "ML-DSA-65 signature.", att, companion(att, "ATTESTATION-v1", key=KEY87, label=ML65),
        ML("pq_signature length != 3309 bytes"))
    inv("alg-65-key-pinned-as-87", "Declared and pinned ML-DSA-87, but the pinned key is an ML-DSA-65 key.", att,
        good87, ML("pinned post-quantum key length != 2592 bytes"), alg=ML87, pq_pin=KEY65.pin)
    inv("alg-87-key-pinned-as-65", "Declared and pinned ML-DSA-65, but the pinned key is an ML-DSA-87 key.", att,
        good, ML("pinned post-quantum key length != 1952 bytes"), pq_pin=KEY87.pin)
    inv("alg-44-key-pinned-as-65", "Declared and pinned ML-DSA-65, but the pinned key is an ML-DSA-44 key.", att,
        good, ML("pinned post-quantum key length != 1952 bytes"), pq_pin=KEY44.pin)
    inv("alg-44-signature-declared-65", "An ML-DSA-44 signature declared ML-DSA-65.", att,
        companion(att, "ATTESTATION-v1", key=KEY44, label=ML65), ML("pq_signature length != 3309 bytes"))
    inv("alg-87-signature-padded-to-65-length",
        "An ML-DSA-87 key and signature trimmed to ML-DSA-65 lengths and declared ML-DSA-65: the lengths now match, "
        "the signature still fails.", att,
        companion(att, "ATTESTATION-v1", key=KEY87, label=ML65) | {
            "pq_key_id": key_id(KEY65.pk, ML65),
            "pq_signature": b64u(KEY87.sign(pq_record_message("ATTESTATION-v1", receipt_digest(att), ML65))[:3309])},
        ML("post-quantum signature check failed"))
    inv("alg-name-inside-signed-bytes",
        "Signed with the pinned ML-DSA-65 key over a message naming ML-DSA-87: the algorithm name is inside the "
        "signed bytes.", att,
        companion(att, "ATTESTATION-v1", msg=pq_record_message("ATTESTATION-v1", receipt_digest(att), ML87)),
        ML("post-quantum signature check failed"))

    # Domain separation and context.
    inv("signed-without-domain-separation", "ML-DSA over the bare receipt digest, with no prefix.", att,
        companion(att, "ATTESTATION-v1", msg=receipt_digest(att)), ML("post-quantum signature check failed"))
    inv("head-prefix-message-reused", "ML-DSA over the same digest under a public head prefix.", att,
        companion(att, "ATTESTATION-v1", msg=b"aqta-sth-pq-v1|ML-DSA-65|ATTESTATION-v1|" + receipt_digest(att)),
        ML("post-quantum signature check failed"))
    inv("signed-with-context", "ML-DSA with a non-empty context string; the profile requires the empty context.",
        att, companion(att, "ATTESTATION-v1", ctx=b"aqta"), ML("post-quantum signature check failed"))
    inv("profile-name-not-signed-as-claimed", "Signed as an ACTION-v1 companion, labelled ATTESTATION-v1.", att,
        companion(att, "ATTESTATION-v1", msg=pq_record_message("ACTION-v1", receipt_digest(att), ML65)),
        ML("post-quantum signature check failed"))
    prof = copy.deepcopy(good)
    prof["receipt_profile"] = "ACTION-v1"
    inv("companion-names-other-profile", "The companion names ACTION-v1; the caller verifies ATTESTATION-v1.", att,
        prof, ML("pq-record names a different receipt profile"))
    inv("caller-profile-action-for-attestation", "The caller names ACTION-v1 for an ATTESTATION-v1 receipt.", att,
        companion(att, "ACTION-v1"), E("INVALID", "invalid", "valid", ed_reason(att, "ACTION-v1", att["public_key"])),
        profile="ACTION-v1")
    inv("unsupported-receipt-profile", "The caller names a profile this companion does not cover.", att, good,
        E("INVALID", "not_checked", "not_checked", "unsupported receipt profile"), profile="anchor-v1")

    # Companion shape.
    MEMBERS = ("pq-record members must be exactly v, receipt_profile, receipt_sha256, pq_algorithm, pq_key_id, "
               "pq_signature")
    inv("receipt-not-object", "The receipt is a list.", [att], good,
        E("INVALID", "not_checked", "not_checked", "receipt must be a JSON object"), ed=att["public_key"])
    inv("companion-not-object", "The companion is a list.", att, [good], ML("pq-record must be a JSON object"))
    inv("companion-extra-member", "An unknown member in the companion.", att, {**good, "note": "x"}, ML(MEMBERS))
    inv("companion-member-missing", "pq_key_id missing.", att, {k: v for k, v in good.items() if k != "pq_key_id"},
        ML(MEMBERS))
    inv("pq-signature-null", "pq_signature is null.", att, {**good, "pq_signature": None},
        ML("pq-record members must be strings"))
    inv("companion-version-unknown", "Unknown companion version.", att, {**good, "v": "pq-record-2"},
        ML("unsupported pq-record version"))
    inv("companion-member-terminal-escape",
        "pq_algorithm carries an ANSI escape; the reason names no record-controlled text.", att,
        {**good, "pq_algorithm": "\u001b[32mML-DSA-65"}, ML("unsupported pq_algorithm"))

    (OUT / "keys.json").write_text(json.dumps({
        "_note": "Test keys only. Each seed is SHA-256 of its label (the 32-byte FIPS 204 seed); "
                 "never use them for anything else.",
        "ml_dsa_65": {"public_key": KEY65.pin, "key_id": key_id(KEY65.pk, ML65), "seed_label": KEY65.label},
        "ml_dsa_65_other": {"public_key": OTHER65.pin, "seed_label": OTHER65.label},
        "ml_dsa_87": {"public_key": KEY87.pin, "key_id": key_id(KEY87.pk, ML87), "seed_label": KEY87.label},
        "ml_dsa_44": {"public_key": KEY44.pin, "seed_label": KEY44.label},
        "issuer_module_used": ISSUER is not None,
    }, indent=2) + "\n", encoding="utf-8")
    print(f"{count} vectors written to test-vectors/pq-record"
          + (" (ML-DSA-65 companions made by the issuer's make_companion)" if ISSUER is not None else ""))


if __name__ == "__main__":
    main()
