"""Shared rules for what the command-line tools print and what they will parse.

Everything a record carries is untrusted, and that includes its member names,
its outcome, its version and its id, all of which reach the terminal through
the one-line result or a stderr message. A record that put ESC, carriage
return or a bidirectional override in one of those strings could move the
cursor, recolour the line or reorder it, and print "valid" over a rejected
record (red-team finding, 5 December 2026). Every record-derived string goes
through term_text before it is printed. The TypeScript CLIs apply the
identical rule (src/clitext.ts).
"""
from __future__ import annotations

import json
import re
from typing import Any

#: The deepest array and object nesting either CLI will parse. RFC 8259
#: section 9 lets a parser set this limit. No record type nests deeper than a
#: few levels; json.loads raised RecursionError, a traceback, on input nested
#: 20,000 deep, so both CLIs refuse anything deeper than this, with the same
#: message, before parsing.
MAX_NESTING = 64


def is_unsafe_code_point(cp: int) -> bool:
    """C0 controls, DEL, C1 controls, unpaired surrogates, the bidirectional
    formatting characters (ALM, LRM, RLM, LRE to RLO, LRI to PDI) and the line
    and paragraph separators are never printed as themselves."""
    return (
        cp < 0x20
        or 0x7F <= cp <= 0x9F
        or 0xD800 <= cp <= 0xDFFF
        or cp in (0x061C, 0x200E, 0x200F)
        or 0x2028 <= cp <= 0x202E
        or 0x2066 <= cp <= 0x2069
    )


def term_text(s: str, ascii_only: bool = False) -> str:
    """A record-derived string made safe to print: every unsafe code point
    becomes '?', and so does anything outside printable ASCII when
    `ascii_only` is set."""
    return "".join(
        "?" if is_unsafe_code_point(ord(ch)) or (ascii_only and ord(ch) > 0x7E) else ch
        for ch in s
    )


_JSON_UNSAFE = re.compile("[\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")


def json_line(value: Any) -> str:
    """Machine JSON for stdout, byte-identical to the TypeScript CLIs'
    JSON.stringify output: compact separators, literal UTF-8, and DEL, C1, the
    bidirectional and separator characters and lone surrogates escaped, so the
    line is safe on a terminal and parses to the same values."""
    text = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    return _JSON_UNSAFE.sub(lambda m: "\\u%04x" % ord(m.group(0)), text)


def too_deep(raw: str) -> bool:
    """True when the text opens more than MAX_NESTING arrays or objects at
    once. Brackets inside strings do not count. Runs on any text, valid JSON or
    not, before the parser, in both CLIs."""
    depth = 0
    in_string = False
    i = 0
    n = len(raw)
    while i < n:
        c = raw[i]
        if in_string:
            if c == "\\":
                i += 1  # skip the escaped character
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c in "[{":
            depth += 1
            if depth > MAX_NESTING:
                return True
        elif c in "]}":
            depth -= 1
        i += 1
    return False
