"""aqta-verify-proof: check a transparency proof offline.

Separate from `aqta-verify-receipt` because the questions are different. A
receipt asks "did the issuer assert this". A proof asks "is this entry in the
issuer's log, and has that log only ever grown". Conflating them into one
command invites a reader to think a valid signature answered the second
question. It does not.

    aqta-verify-proof inclusion.json --sth sth.json --key <pinned> --record receipt.json
    aqta-verify-proof consistency.json --sth old.json --sth new.json --key <pinned>
    aqta-verify-proof sth.json --key <published key>
    curl -s https://api.aqta.ai/v1/public/transparency/proof/<id> |
      aqta-verify-proof - --sth sth.json --key <pinned> --record receipt.json

Verdicts, exit codes and the document sniffing match the TypeScript command of
the same name byte for byte, because a check that only one of the two
implementations can run cannot be compared across them.

Exit 0 valid, 1 invalid, 2 usage or IO, 3 not authenticated: an inclusion or
consistency proof whose arithmetic holds but whose root is not a signed head
verified under the pinned key, or (inclusion) whose leaf is not bound to a
record or leaf hash the caller supplied. Exit 3 is never a pass.
"""
from __future__ import annotations

import json
import sys
from typing import Any, Mapping, Optional

from ._clitext import json_line, term_text, too_deep
from .proof_auth import authenticate_consistency, authenticate_inclusion
from .transparency import assess_history, verify_signed_tree_head

USAGE = """aqta-verify-proof <file|-> [--key <base64url>] [--sth <head.json>]...
                  [--record <record.json> | --leaf-hash <hex>] [--json] [-q]

  Detects the document type from its fields:
    audit_path        an RFC 6962 inclusion proof
    consistency_path  an RFC 6962 consistency proof
    signature         a signed tree head, which needs --key
    heads             a history bundle (several heads, consistency and
                      inclusion proofs), which needs --key

  A proof document is not signed, so its own root proves nothing. An
  inclusion proof is valid only with a signed tree head at the same size
  (--sth, checked under --key) and the record it is about (--record) or its
  leaf hash (--leaf-hash). A consistency proof needs a signed head for each
  end. Without them the result is "not authenticated", exit 3.

  Exit 0 valid, 1 invalid, 2 usage or IO, 3 not authenticated.

  A proof establishes that what you were shown is in the log. It does not
  establish that what you were not shown is irrelevant.
"""


def _fail(msg: str) -> None:
    sys.stderr.write(f"aqta-verify-proof: {term_text(msg)}\n")
    raise SystemExit(2)


def _no_json5_constants(token):
    # RFC 8259 has no NaN or Infinity. Python's json accepts them as an
    # extension, so a proof carrying one verified here while the TypeScript
    # command refused the same bytes as not JSON.
    raise ValueError(f"not valid JSON: {token}")


def _read_json(file: str, what: str) -> Any:
    """Reads and parses one JSON document with the same rules for every input."""
    where = "stdin" if file == "-" else file
    try:
        if file == "-":
            raw = sys.stdin.read()
        else:
            with open(file, "r", encoding="utf-8") as fh:
                raw = fh.read()
    except UnicodeDecodeError:
        # A ValueError, not an OSError, so it escaped as a traceback and exit 1
        # where the TypeScript command exits 2. Same answer as aqta-verify-receipt.
        _fail(f"cannot read {where}: not valid UTF-8")
    except OSError:
        _fail(f"cannot read {where}")
    if too_deep(raw):
        _fail("input too deeply nested" if what == "input" else f"{what} {where}: input too deeply nested")
    try:
        return json.loads(raw, parse_constant=_no_json5_constants)
    except (ValueError, RecursionError):
        _fail("input is not valid JSON" if what == "input" else f"{what} {where}: not valid JSON")


def main(argv: Optional[list] = None) -> None:
    args = list(sys.argv[1:] if argv is None else argv)
    file = ""
    key: Optional[str] = None
    sth_files: list = []
    record_file: Optional[str] = None
    leaf_hash_arg: Optional[str] = None
    as_json = False
    quiet = False

    i = 0
    while i < len(args):
        a = args[i]
        if a == "--key":
            i += 1
            key = args[i] if i < len(args) else None
        elif a == "--sth":
            i += 1
            if i >= len(args):
                _fail("--sth needs a file")
            sth_files.append(args[i])
        elif a == "--record":
            i += 1
            if i >= len(args):
                _fail("--record needs a file")
            record_file = args[i]
        elif a == "--leaf-hash":
            i += 1
            if i >= len(args):
                _fail("--leaf-hash needs a value")
            leaf_hash_arg = args[i]
        elif a == "--json":
            as_json = True
        elif a in ("-q", "--quiet"):
            quiet = True
        elif a in ("-h", "--help"):
            sys.stdout.write(USAGE)
            raise SystemExit(0)
        elif not file:
            file = a
        else:
            _fail(f"unexpected argument {a}")
        i += 1

    if not file:
        sys.stderr.write(USAGE)
        raise SystemExit(2)
    if sth_files and not key:
        _fail("--sth needs --key <published key> to check the head")
    if record_file is not None and leaf_hash_arg is not None:
        _fail("use --record or --leaf-hash, not both")
    if [file, *sth_files, *([record_file] if record_file is not None else [])].count("-") > 1:
        _fail("only one input can be read from stdin")

    doc: Any = _read_json(file, "input")
    if not isinstance(doc, Mapping):
        _fail("input must be a JSON object")

    # Some endpoints wrap the proof in an envelope; accept either shape. Only
    # a mapping counts as an envelope: a signed tree head carries a string
    # "proof" hint naming the endpoint, and treating that as the document
    # refused a valid head (4 Sep 2026). The TypeScript build crashed on the
    # same bytes; both now fall through to the document itself.
    candidates = (doc.get("proof"), doc.get("inclusion_proof"), doc.get("consistency_proof"))
    inner = next((c for c in candidates if isinstance(c, Mapping)), doc)

    status: Optional[str] = None
    is_proof = "heads" not in inner and ("audit_path" in inner or "consistency_path" in inner)
    if not is_proof and (sth_files or record_file is not None or leaf_hash_arg is not None):
        _fail("--sth, --record and --leaf-hash apply only to an inclusion or consistency proof")
    if is_proof and "audit_path" not in inner and (record_file is not None or leaf_hash_arg is not None):
        _fail("--record and --leaf-hash apply only to an inclusion proof")

    if "heads" in inner:
        kind = "history bundle"
        if not key:
            _fail("a history bundle needs --key <published key>")
        result = assess_history(inner, key)
        valid, reason, verdict = result.valid, result.reason, result.verdict
    elif is_proof:
        heads = [_read_json(f, "signed head") for f in sth_files]
        if "audit_path" in inner:
            kind = "inclusion proof"
            record = _read_json(record_file, "record") if record_file is not None else None
            r = authenticate_inclusion(
                inner, trusted_public_key=key, heads=heads, record=record,
                has_record=record_file is not None, leaf_hash_hex=leaf_hash_arg,
            )
        else:
            kind = "consistency proof"
            r = authenticate_consistency(inner, trusted_public_key=key, heads=heads)
        status = r.status
        valid, reason, verdict = r.status == "valid", r.reason, None
    elif "signature" in inner and "root_hash" in inner:
        kind = "signed tree head"
        if not key:
            _fail("a signed tree head needs --key <published key>")
        result = verify_signed_tree_head(inner, key)
        valid, reason, verdict = result.valid, result.reason, None
    else:
        _fail("unrecognised document: expected audit_path, consistency_path, or a signed tree head")

    if not quiet:
        if as_json:
            out = {"valid": valid, "kind": kind}
            if status is not None:
                out["status"] = status
            out["reason"] = None if valid else (reason or "verification failed")
            if verdict:
                out["verdict"] = verdict
            # Byte-identical to the TypeScript command's output. Two commands
            # that disagree on whitespace are two commands to diff.
            sys.stdout.write(json_line(out) + "\n")
        else:
            unauth = status == "unauthenticated"
            mark = "✓ valid" if valid else ("! not authenticated" if unauth else "✕ invalid")
            vtext = f" [{verdict}]" if verdict else ""
            signed = ""
            if valid and status == "valid":
                signed = (": root signed by the pinned key, leaf bound" if kind == "inclusion proof"
                          else ": both roots signed by the pinned key")
            detail = f"{kind}{vtext}{signed}" if valid else f"{kind}{vtext}: {reason or 'verification failed'}"
            sys.stdout.write(f"{mark}  {term_text(detail)}\n")

    raise SystemExit(0 if valid else (3 if status == "unauthenticated" else 1))


if __name__ == "__main__":
    main()
