"""Canonical base64url (RFC 4648 section 5, no padding).

A string matching ``^[A-Za-z0-9_-]+$`` is not yet one spelling of one byte
string. When the byte count is not a multiple of three, the final character
carries unused low bits: two of them for a 32-byte Ed25519 key (43 characters),
four for a 64-byte signature (86 characters). A decoder ignores those bits, so
up to 16 spellings decode to the same signature. RFC 4648 section 3.5 lets a
decoder reject encodings whose pad bits are not zero; this format requires it,
so that every signature and key has exactly one accepted spelling. A length of
1 modulo 4 encodes no whole byte and is refused as well.

Pure character arithmetic, no decoding, so the TypeScript verifier applies the
identical rule (``isCanonicalB64url`` in src/b64url.ts).
"""

from __future__ import annotations

import re
from typing import Any

_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$", re.ASCII)


def _is_canonical_b64url(value: Any) -> bool:
    if not isinstance(value, str) or not _B64URL.fullmatch(value):
        return False
    rem = len(value) % 4
    if rem == 1:
        return False
    if rem == 0:
        return True
    last = _ALPHABET.index(value[-1])
    # rem 2: one byte, 4 unused bits. rem 3: two bytes, 2 unused bits.
    return (last & (0x0F if rem == 2 else 0x03)) == 0
