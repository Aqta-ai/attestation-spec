"""Canonical base64url (1.4.3).

The final character of an 86-character signature carries four unused bits and
of a 43-character key two. Before 1.4.3 both reference verifiers ignored them,
so one genuine signature had up to 16 accepted spellings. The TypeScript suite
(src/b64url.test.ts) asserts the same verdicts and reasons for the same files,
and scripts/b64url-interop-sweep.mjs compares the two implementations on every
signed field of every vector.
"""
import base64
import json
from pathlib import Path

import pytest

from aqta_verify_receipt import verify_receipt
from aqta_verify_receipt._b64url import _is_canonical_b64url
from aqta_verify_receipt.transparency import verify_signed_tree_head

V = Path(__file__).resolve().parents[3] / "test-vectors"
ATT_KEY = "alWzEnrA_z9McN9z_MFfQCnH9mVgOwRZ26wrI7oix4E"
ACT_KEY = "pOaccW6Csyo1POtxjixPH80oux9--YC1tzzaENT4vQ0"
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
DECODE = "signature decode error: not base64url"
MISMATCH = "public_key does not match trusted key"


def _load(rel):
    return json.loads((V / rel).read_text(encoding="utf-8"))


def _respellings(v):
    mask = 0x0F if len(v) % 4 == 2 else 0x03
    i = ALPHABET.index(v[-1])
    assert i & mask == 0
    return [v[:-1] + ALPHABET[i | m] for m in range(1, mask + 1)]


def test_canonical_values_pass_and_every_respelling_fails():
    sig = _load("valid/001-allowed.json")["signature"]
    assert _is_canonical_b64url(ATT_KEY) and _is_canonical_b64url(sig)
    assert len(_respellings(ATT_KEY)) == 3 and len(_respellings(sig)) == 15
    for s in _respellings(ATT_KEY) + _respellings(sig):
        assert not _is_canonical_b64url(s)
    for s in ["", "A", "AAAAA", ATT_KEY + "=", ATT_KEY + "\n", "ab+/", None, 7]:
        assert not _is_canonical_b64url(s), s
    for n in range(1, 70):
        s = base64.urlsafe_b64encode(bytes((i * 37 + n) & 0xFF for i in range(n))).decode().rstrip("=")
        assert _is_canonical_b64url(s), s


@pytest.mark.parametrize("rel,pinned_reason,embedded_reason", [
    ("invalid/024-signature-non-canonical-final-char.json", DECODE, DECODE),
    ("invalid/025-public-key-non-canonical-final-char.json", MISMATCH, DECODE),
    ("action/invalid/024-signature-non-canonical-final-char.json", DECODE, DECODE),
    ("action/invalid/025-public-key-non-canonical-final-char.json", MISMATCH, DECODE),
])
def test_vector_is_refused_pinned_and_integrity_only(rel, pinned_reason, embedded_reason):
    action = rel.startswith("action/")
    kw = {"profile": "ACTION-v1"} if action else {}
    rec = _load(rel)
    pinned = verify_receipt(rec, trusted_public_key=ACT_KEY if action else ATT_KEY, **kw)
    embedded = verify_receipt(rec, allow_untrusted_embedded_key=True, **kw)
    assert (pinned.valid, pinned.reason) == (False, pinned_reason)
    assert (embedded.valid, embedded.reason) == (False, embedded_reason)


def test_every_respelling_of_a_valid_receipt_signature_is_refused():
    rec = _load("valid/001-allowed.json")
    assert verify_receipt(rec, trusted_public_key=ATT_KEY).valid
    for s in _respellings(rec["signature"]):
        r = verify_receipt({**rec, "signature": s}, trusted_public_key=ATT_KEY)
        assert (r.valid, r.reason) == (False, DECODE)


def test_live_public_head_refuses_a_respelled_signature_or_pinned_key():
    head = _load("transparency/valid/sth-public-live.json")
    key = head["_trusted_public_key"]
    assert verify_signed_tree_head(head, key).valid
    reason = "signature and key must be base64url without padding"
    for s in _respellings(head["signature"]):
        assert verify_signed_tree_head({**head, "signature": s}, key).reason == reason
    for k in _respellings(key):
        assert verify_signed_tree_head(head, k).reason == reason
    for f in ["sth-public-signature-non-canonical.json", "sth-public-pinned-key-non-canonical.json"]:
        h = _load(f"transparency/invalid/{f}")
        assert verify_signed_tree_head(h, h["_trusted_public_key"]).reason == reason
