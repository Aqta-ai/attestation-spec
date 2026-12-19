# Changelog

All notable changes to this repository are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this repository adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
at the repository-release level. The ATTESTATION format itself has its
own versioning contract described in [CONFORMANCE.md](./CONFORMANCE.md).

## [Unreleased]

### Changed, chain profile (DRAFT), not yet released

- **Arguments holding a whole number beyond 2^53 - 1 are refused** by `--profile chain` in both verifiers,
  with one reason: `actions[i].args hold an integer outside the exact range`. JSON numbers are binary64
  (spec section 6), so `9007199254740992` and `9007199254740993` are one number and one `args_hash`; a
  record cannot bind such a value exactly, and exact values that large travel as strings. The check
  covers negative values, values nested in arrays and objects, and a number written with a decimal point or
  an exponent (`9007199254740992.0`, `1e21`). USE-v1 section 9.3 step 3 now states the rule, its order and its
  reason. The canonical form, ATTESTATION-v1 and ACTION-v1 verification are unchanged, so every
  ATTESTATION-v1 and ACTION-v1 record that verified before still verifies. Acceptance
  change for the draft chain profile only: a bundle whose args carry such a number moved from PASS to FAIL.
  Vectors: chain `fail/054` to `060`, `pass/011` to `013`; the chain interop sweep is clean. Reported by an
  outside reader of draft revision 06 on 19 Dec 2026.

### Proposed, not in 1.4.4 or 1.5.0

- **Type-check `attestation_id`, `trace_id`, `org_id` and `model` as strings** (spec section 4 types
  them so). Today both verifiers accept `null`, numbers and objects in these four fields, and agree on
  doing so. Not done in a patch release because it would make a record that verifies under 1.4.3
  stop verifying, and the reference issuer passes `trace_id` and `model` through from its caller, so
  whether every issued receipt carries strings has to be established from the log first. Needs: that
  audit, a vector per field and type, and a note that the change is an acceptance change.
- **Reject impossible calendar dates** such as `2026-02-31T23:59:60Z`. The shared timestamp pattern
  range-checks the day as 01 to 31 for every month. RFC 3339 section 5.7 limits the day by month and
  year. No vector in the repository (1,779 dates scanned) and no reference-issuer output is affected,
  but the pattern is shared by every record type and profile, so it belongs with the batch above
  rather than in a patch. `:60` stays accepted, since leap seconds cannot be known offline.

## [1.5.3] - 2026-12-10

### Security (both verifiers)

- **Small-order Ed25519 points are refused.** A public key of order 1, 2, 4 or 8 lets a signature with
  S = 0 satisfy the cofactorless check for any message. Through 1.5.2 both verifiers accepted 5 of the 16
  small-order key and R combinations for ACTION-v1 and 4 for ATTESTATION-v1, and agreed on which, when the
  caller pinned that small-order key itself (Chalkias et al., eprint 2020/1244). A caller pinning Aqta's
  published key, or any key from a real keypair, was never exposed: the issuer cannot choose a small-order
  key for it. Both verifiers now refuse a small-order public key (`small-order public key`) and a
  small-order R (`small-order signature R`) before the signature check, on every receipt, action and
  foreign-envelope path. The chain profile and signed tree heads refuse them with their existing reasons
  (`signature check failed`, `tree head signature check failed`). Non-canonical spellings of those points
  (y + p) are caught as well. New vectors: `invalid/030-small-order-public-key.json`,
  `action/invalid/029-small-order-public-key.json`; tests in both packages pin all 100 key and R pairs.

## [1.5.2] - 2026-12-10

### Fixed (Python)

- **The pyca/cryptography floor rises from 47.0.0 to 48.0.0.** On macOS arm64, the 47.0.0 wheel imports
  `cryptography.hazmat.primitives.asymmetric.mldsa` but raises `UnsupportedAlgorithm` on every key load, so
  1.5.1 reported a valid PQ-RECORD-v1 companion as `post-quantum signature check failed`. The failure
  direction was a reject, never an accept. Linux and Windows 47.0.0 wheels were not tested.
- **An ML-DSA build that cannot load keys is now reported as unavailable**, with the reason
  `ML-DSA-87 unavailable in this cryptography build: needs cryptography 48.0.0 or later`, not as a bad
  signature. The verdict stays invalid (fail closed). Any other key-load error reads
  `post-quantum public key could not be loaded`.
- The TypeScript package changes version only, so both registries stay at the same number.

## [1.5.1] - 2026-12-06

One fix, in the Python verifier only. The TypeScript verifier's behaviour is unchanged. No record format and no
wire format changes, and neither verifier accepts anything in 1.5.1 that both refused in 1.5.0.

### Fixed

- **The two verifiers disagreed on a size written as `11.0` or `1.1e1`.** A JSON number has more than one
  spelling. A JavaScript parser returns the same value for `11`, `11.0` and `1.1e1`, so the TypeScript verifier
  accepts all three. A Python parser returns a float for the last two, and the Python verifier required an `int`,
  so it refused a signed tree head, an inclusion proof, a consistency proof, a history bundle or a `witnessed`
  bundle that TypeScript accepted, with `head must carry an integer tree_size` and its siblings. Python now reads
  `tree_size`, `leaf_index`, `old_size` and `new_size` through one helper: an integer, or a finite integer-valued
  float, from 0 to 2^53 - 1, is that integer; anything else, booleans included, is refused. The integer is what
  enters the signed head preimage, where `str(11.0)` would have written `11.0`. Python was the stricter side, so
  this was a false refusal and never a false acceptance. Reported by review, not seen in issued data: the
  reference issuer writes sizes as plain integers.
- **A history bundle whose consistency proof carried `true` as a size got two different verdicts.** In Python
  `True == 1`, so `"old_size": true` matched a signed head of size 1 and the bundle was reported as `fork`;
  TypeScript compared strictly and reported `unsigned_root`. Python now reports `unsigned_root`. Both verdicts
  were refusals. Found by the sweep below, pinned by `number-spelling/fail/009`.
- `aqta_verify_receipt.__version__` said `1.4.4` in the 1.5.0 wheel. It now matches the package version.

### Added

- `test-vectors/number-spelling/`: 7 passing and 11 failing vectors with a manifest of the exact command-line
  arguments, exit code, verdict and reason for each. They are written as text by
  `scripts/make-number-spelling-vectors.py`, because a JSON serialiser will not write `11.0`.
- `scripts/number-spelling-interop-sweep.mjs`, in CI with the other sweeps. It rewrites every numeric member of
  the head, proof, history and `witnessed` vectors in each spelling and gives both implementations the bytes.
  Earlier sweeps parsed each vector in JavaScript and handed Python the re-serialised result, which writes `11`
  whatever the file said, so they could not see this class.
- WITNESS-v1 section 7.2 gains one normative sentence on how a size in a head or proof wrapper is read.

## [1.5.0] - 2026-12-05

Open verification of Seal's post-quantum companion signatures. Additive and opt-in: without
`--profile pq-record` both verifiers behave exactly as 1.4.x, and every pq-record flag is refused
elsewhere.

### Added

- **PQ-RECORD-v1 (DRAFT, not frozen) and the `pq-record` profile, in both reference verifiers.** A
  companion is a detached six-member JSON record carrying an ML-DSA-65 or ML-DSA-87 signature (FIPS 204,
  pure, empty context) over `"aqta-record-pq-v1|" || pq_algorithm || "|" || receipt_profile || "|" ||
  SHA-256(canonical record, Ed25519 signature included)`. ATTESTATION-v1 and ACTION-v1 records are
  unchanged. AND, never OR: `QUANTUM_READY` only when the Ed25519 record signature and the ML-DSA
  companion both verify under keys the caller pinned; a missing companion is `INVALID` unless
  `--allow-classical`, and then `CLASSICAL_ONLY`. Refused (BLOCKED) records carry companions like
  allowed ones. `spec/PQ-RECORD-v1.md`; ATTESTATION-v1 section 12.2.1 points to it.
- **CLI:** `--profile pq-record --key <Ed25519> --pq-key <ML-DSA> --pq-sidecar <companion.json>
  [--pq-algorithm ML-DSA-65|ML-DSA-87] [--receipt-profile ATTESTATION-v1|ACTION-v1]
  [--require-pq | --allow-classical] [--json | -q]`. Exit 0 `QUANTUM_READY`, 1 `INVALID`,
  3 `CLASSICAL_ONLY`, 2 usage or IO. `--require-pq` states the default; it cannot be combined with
  `--allow-classical`. A companion file that is not UTF-8 JSON or repeats a member name is exit 2.
  `--pretty` is not offered for this profile yet.
- **Algorithm agility without guessing.** The pinned algorithm (`--pq-algorithm`, required with
  `--pq-key` or `--pq-sidecar`; no default, since Seal moved from ML-DSA-65 to ML-DSA-87 on
  3 December 2026 and a stale default would mismatch) and the companion's declared `pq_algorithm` must be equal; key and signature lengths are checked
  against that algorithm and never used to pick one. Key ids: `aqta-pqr-` (ML-DSA-65) or
  `aqta-pqr87-` (ML-DSA-87) plus 16 hex characters of SHA-256 over the raw key. SLH-DSA-SHA2-128s is
  reserved (`aqta-pqrh-`) and refused by 1.5.0.
- **Strict encoding.** `pq_signature` and the pinned post-quantum key follow the 1.4.3 canonical
  base64url rule (no padding, URL alphabet only, length not 1 mod 4, unused trailing bits zero).
- **Libraries, no home-grown lattice code.** TypeScript: `@noble/post-quantum` pinned to 0.7.1
  (ESM-only, so this profile needs Node 20.19 or later and fails closed on older Node; other
  profiles unaffected). Python: pyca/cryptography; the minimum rises from 42 to **47.0.0**, the first
  release with ML-DSA. Both are checked against the NIST ACVP ML-DSA sigVer vectors (external, pure:
  15 ML-DSA-65 and 15 ML-DSA-87 cases), and the TypeScript suite also checks every companion with
  OpenSSL through `node:crypto` where the runtime has ML-DSA.
- **121 conformance vectors** in `test-vectors/pq-record/` (44 quantum-ready: every ATTESTATION-v1 and
  ACTION-v1 conformance record under both parameter sets, refusals included; 3 classical-only;
  74 invalid): no pinned algorithm, wrong record (digest mismatch), one-bit signature flips, wrong and malformed key ids,
  non-canonical base64url (padding, standard alphabet, non-zero trailing bits, length 1 mod 4), wrong
  and misspelt algorithm strings, truncated and over-long signatures, ML-DSA-65 signatures declared
  ML-DSA-87 and the reverse, ML-DSA-44 and ML-DSA-87 keys pinned as ML-DSA-65, missing domain
  separation, a non-empty context, and Ed25519 failures a valid companion must not rescue. Generated by
  `scripts/make-pq-record-vectors.py`; the ML-DSA-65 companions were made by the issuer's own module,
  and the generator asserts the issuer's digest and signed message equal this package's for every
  conformance record. `published-keys.json` holds Seal's published keys (ML-DSA-87
  `aqta-pqr87-1a0647797db0ee4a` current, ML-DSA-65 `aqta-pqr-724aa6a92bb28f9e` retired) so both suites
  check key id derivation against real keys; the signed message length (70 bytes for ACTION-v1, 75 for
  ATTESTATION-v1) is pinned in both suites.
- **`scripts/pq-record-interop-sweep.mjs`, run in CI:** both implementations agree on verdict,
  statuses and reason for every vector and about 24,800 derived probes; no probe that changes a bound
  member, a pin or an option stays `QUANTUM_READY`; both CLIs give the same exit code and
  byte-identical default and `--json` output.

### Security

- The pq-record output uses the 1.4.4 CLI text rules (`clitext.ts`, `_clitext.py`): record-controlled
  text in a reason is printed inert on the human line and escaped in `--json`, identically in both
  CLIs, and a companion file deeper than the 1.4.4 nesting limit is refused (exit 2) before parsing.
- A `QUANTUM_READY` verdict does not replace the Ed25519 check (it includes it), and says nothing about
  when a companion was made, about record content, or about whether the pinned key is the issuer's.

## [1.4.4] - 2026-12-05

Fixes from a red-team review of both CLIs and both libraries. No record an honest issuer has produced
changes verdict. Two things now print differently: the CLIs never print a record's control characters,
and `aqta-verify-proof` no longer calls a proof valid on the strength of the unsigned document alone.

### Security

- **A record could print "valid" over its own rejection (HIGH, both CLIs).** The one-line result and
  stderr carried record-controlled text unescaped: in TypeScript the outcome, `v`, unknown member
  names, the record id and duplicate member names; in Python unknown and duplicate member names. A
  record whose extra member name was a carriage return, an erase-line sequence and a green
  "valid ... pinned issuer key" line was refused (exit 1) but displayed on a terminal as valid. Every
  record-derived string in the compact line, the profile lines, `--pretty` and stderr now goes through
  one rule, written once per language (`src/clitext.ts`, `aqta_verify_receipt/_clitext.py`): C0 and C1
  controls, DEL, lone surrogates, the bidirectional formatting characters (U+061C, U+200E, U+200F,
  U+202A to U+202E, U+2066 to U+2069) and U+2028/U+2029 print as `?`. `--json` escapes DEL, C1, the
  bidirectional and separator characters and lone surrogates as `\uXXXX`, byte-identically in both
  languages; the values parse unchanged. Python's profile `--json` lines now use compact separators and
  literal UTF-8, as TypeScript's always did. The `--pretty` card's sanitiser now also covers the
  bidirectional characters. Vectors: `test-vectors/cli/t07-forged-valid-line.json` (the proof of
  concept) and `test-vectors/bytes/011` to `013`; `scripts/bytes-interop-sweep.mjs` now fails if either
  CLI prints any of those characters in any output mode.
- **`aqta-verify-proof` reported "valid inclusion proof" for a forgery (MEDIUM, both).** It checked the
  audit path against the `root_hash` in the same unsigned document, so a self-consistent proof for a
  leaf the log never held passed; a `signature` with `--key` in that document was never checked. An
  inclusion proof is now valid only when its root is the root of a signed tree head that verifies under
  the pinned key at the same tree size (`--sth <file>`, repeatable, with `--key`; or a head signature
  the proof document carries, which is now checked), and its leaf is bound to the record
  (`--record <file>`, whose log entry is hashed) or a leaf hash (`--leaf-hash <hex>`). A consistency
  proof needs a signed head for each end. Missing evidence gives the new status **not authenticated,
  exit 3**, never valid; a signed head at the proof's size with a different root, or a leaf that is not
  the record's, is invalid (exit 1). `--json` adds `"status"` (`valid`, `invalid`, `unauthenticated`)
  for proofs. The documented `curl .../proof/<id> | aqta-verify-proof -` now needs
  `--sth sth.json --key <pinned> --record receipt.json`; on its own it exits 3 and names what is
  missing. Library: `authenticateInclusion`, `authenticateConsistency`, `recordLeafHash`
  (`authenticate_inclusion`, `authenticate_consistency`, `record_leaf_hash`); `verifyInclusionProof`
  and `verifyConsistencyProof` are unchanged and remain arithmetic-only. Receipt log entries are
  `0x00 || uint64be(0) || uint64be(len(payload)) || payload || utf8(signature)` (no anchor), checked
  against live entries; anchored receipts need `--leaf-hash`. Vectors:
  `test-vectors/transparency/authenticated/` (24, including the red team's forged proofs against the
  live head of 3 December 2026), held across both libraries and both CLIs by
  `scripts/transparency-interop-sweep.mjs`; generator `scripts/make-authenticated-proof-vectors.py`.
- **A signed tree head with L added to the signature scalar verified in TypeScript** and failed in
  Python. tweetnacl does not check S < L; the head check now does, with Python's reason. Python now
  checks it explicitly too (heads and the chain profile). Vector:
  `transparency/invalid/sth-public-signature-scalar-plus-l.json`.

### Fixed

- **`"v": 1.0` and `"v": 1e0` on a genuine receipt:** TypeScript valid, Python "unsupported version:
  1.0". Python now accepts a number whose value is 1, as the canonical form and spec section 6(3) imply
  (spec section 13 clarification); booleans, strings and other values are still refused. A wrong float
  version is worded as JavaScript writes it (`2`, not `2.0`). Vectors `bytes/007`, `bytes/008`.
- **Input nested 20,000 deep crashed the Python CLIs with a traceback** (RecursionError). Both CLIs, and
  both proof CLIs, now refuse input nested deeper than 64 arrays or objects before parsing: "input too
  deeply nested", exit 2. Both canonicalisers refuse the same depth, so the libraries never raise.
  Vectors `bytes/009` (at the limit) and `bytes/010`.
- **Deterministic reasons.** A missing field is named in the order of spec section 4 in both (Python
  iterated a set, so the name depended on the hash seed). Of several unknown members, both name the
  first by UTF-16 code unit (TypeScript used insertion order, which puts integer-like names first;
  Python used code points). A signature with L added to S is "non-canonical signature scalar" in both
  (Python said "signature check failed"). Vectors `invalid/026` to `029`, `action/invalid/026` to
  `028`.
- **Python's valid line for ACTION-v1 records now ends ", profile ACTION-v1"**, as TypeScript's does.

### Unchanged, noted

- A leading UTF-8 byte order mark is still "input is not valid JSON" (exit 2) in both CLIs
  (`bytes/002`); the browser verifier is to match that separately.

## [1.4.3] - 2026-12-02

A spelling fix. Every record an honest issuer has produced verifies exactly as before; what changes is
that a second spelling of the same signature or key is now refused.

### Fixed

- **Non-canonical base64url was accepted for every signature and key, in both reference verifiers.**
  The final character of an 86-character Ed25519 signature carries four unused bits, and of a
  43-character key two. Both verifiers matched `^[A-Za-z0-9_-]+$` and then decoded with a routine that
  ignores those bits, so one genuine signature had up to 16 accepted spellings and one key up to 4.
  Found on 2 December 2026 on the live public log head while building the post-quantum checkpoint
  prototype. **Not a forgery:** the decoded bytes are identical, and no signature verifies that did not
  before. It broke the rule, adopted in 1.1.2 for padding and the standard alphabet, that strict
  base64url gives each signature exactly one accepted spelling; `signature` is outside the signed bytes,
  so anyone could produce the other spellings. This is a well-known class of base64 decoder leniency
  (RFC 4648 section 3.5 lets a decoder reject non-zero pad bits). Both verifiers now require canonical
  encoding (unused bits zero; a length of 1 modulo 4 refused) on every signature and key they decode:
  ATTESTATION-v1 and ACTION-v1 `signature` and `public_key`; GRANT-v1, USE-v1 (including
  `approver_public_key`), CHECKPOINT-v1, EXECUTION-v1 and WITNESS-v1 (including `log_public_key` and
  `head_signature`) in the chain, complete and witnessed profiles; signed tree heads and the pinned key
  they verify under; and the relying party's `approver_keys`, `executor_keys` and `witness_keys`. The
  rule is pure character arithmetic, written once per language (`src/b64url.ts`,
  `aqta_verify_receipt/_b64url.py`). Reasons are the existing ones (`signature decode error: not
  base64url`, `signature and key must be base64url without padding`, `... must be a base64url Ed25519
  key`); no new reason string. Foreign envelopes (`anchor-v1`) keep their deliberately lenient decoding.
- **ATTESTATION-v1 section 6 now defines strict base64url**, including the canonical final character;
  ACTION-v1 section 7 and GRANT-v1 section 7 refer to it. No wire-format change and no record version
  change, because a standard encoder that strips padding always writes the canonical spelling.
- `action/invalid/001-tampered-signature` changed the last character of its signature in a way that
  also set unused bits, so it is now refused as `signature decode error: not base64url` rather than
  `signature check failed`. Still invalid in both implementations, with the same reason.

### Added

- 24 conformance vectors, each refused in both implementations with the same reason:
  `invalid/024`, `invalid/025` and `action/invalid/024`, `action/invalid/025` (a respelled signature;
  a record signed over a respelled `public_key`); `chain/fail/048` to `053`; `complete/fail/035` to
  `040`; `witnessed/fail/029` to `034`; `transparency/invalid/sth-public-signature-non-canonical` and
  `sth-public-pinned-key-non-canonical`, both built from the real public head of 1 September 2026.
- `scripts/b64url-interop-sweep.mjs`, in CI: every vector of every profile through both
  implementations (ATTESTATION-v1 and ACTION-v1 both pinned and integrity-only), plus one probe per
  non-zero pattern of unused bits on every signed field at any depth and on every relying-party key
  input. 315 vector runs and 25,680 probes; both implementations agree on verdict and reason on all
  25,995 items and no probe verifies. The same sweep run against the 1.4.1 verifiers (`SWEEP_IMPL_ROOT`)
  finds 2,113 non-canonical spellings accepted, by both implementations alike, and 9 of the new
  vectors wrongly verified.
- `src/b64url.test.ts` and `tests/test_canonical_b64url.py`.

## [1.4.2] - 2026-11-18

Presentation only. Verdicts, exit codes, the default one-line output, `--json` and `-q` are
byte-identical to 1.4.1 on every conformance vector.

### Changed

- **pretty card: block-letter header, emblem removed, --ascii fallback.** `--pretty` and `--help`
  open with "SEAL" in block letters and the line "offline receipt check · by Aqta"; the round
  ASCII emblem is gone from both reference verifiers. When output is not UTF-8 (Python: stdout
  does not encode UTF-8; Node: no UTF-8 locale), when `NO_UNICODE` is set, or with the new
  `--ascii` flag, both print the plain ASCII "Seal" letters instead, and all other marks fall back
  to ASCII as before. `NO_COLOR` is respected as before. `scripts/pretty-interop-sweep.mjs` now
  compares the two CLIs byte for byte in four modes (UTF-8, C locale, `--ascii`, `NO_UNICODE`).

## [1.4.1] - 2026-11-17

Presentation only. Verdicts, exit codes, the default one-line output, `--json` and `-q` are
byte-identical to 1.4.0 on every conformance vector.

### Changed

- **`--pretty` shows a boxed receipt card in both reference verifiers.** After the unchanged compact
  line comes a small Seal wordmark and a card: decision, issue time, issuer key (pinned or embedded),
  record id and format, then what a valid seal proves and what it does not (which model ran, that an
  invoice is genuine, that a payment settled, or that the issuer is honest). Invalid receipts show the
  reason and "do not rely on this receipt" without repeating the claimed decision. The chain, complete
  and witnessed profiles show PASS, FAIL or INCOMPLETE with their key rows. Plain ASCII frame, at most
  78 columns, colour only on a terminal and never under `NO_COLOR`, control characters in receipt
  values shown as `?`.
- **`--help` is grouped into sections under the wordmark.** Same options and contract text.
- **The two implementations print the same card.** `scripts/pretty-interop-sweep.mjs` compares
  them on every vector in UTF-8 and C locales and runs in CI.

### Fixed

- **ATTESTATION-v1 section 4, `policy_applied`:** the field description called the identifiers "ASCII" and said the ASCII restriction kept code-point and UTF-16 order identical, while `valid/007-non-ascii-policy` carries non-ASCII identifiers and both reference verifiers accept it. The text now allows any Unicode identifier and states UTF-16 code-unit order as the normative requirement. No change to the wire format, the vectors or either verifier: both already behaved this way. Non-ASCII identifiers are covered by `valid/007-non-ascii-policy`; the order rule across the Basic Multilingual Plane boundary by `action/valid/006-policy-non-bmp-sorted` and `action/invalid/016-policy-code-point-order`. Reported by Laurent Lemonnier (iSoluce), who built an independent verifier from the specification text alone; his interoperability report is at https://github.com/Laurent-Lemonnier/dps-scitt-decision-layer/tree/main/interop/aqta .

## [1.4.0] - 2026-10-23

Purely additive: two new opt-in profiles. CHECKPOINT-v1, EXECUTION-v1 and WITNESS-v1 ship as
**DRAFT specifications**, not frozen. Without `--profile complete` or `--profile witnessed` the 1.4.0
command lines answer exactly as 1.3.1 did.

### Added

- **`--profile complete` and `--profile witnessed` in both reference verifiers (drafts).** `complete`
  checks ACTION-v1 and USE-v1 records against the CHECKPOINT-v1 checkpoints covering a review window
  (a withheld record leaves a count that does not add up) and reconciles an executor's EXECUTION-v1
  log against them (an action the executor carried out, which the issuer never recorded, is FAIL;
  this needs the executor's cooperation and does not see refusals that never reached it). `witnessed`
  checks records against a chain of WITNESS-v1 statements and fails a record logged more than a
  stated tolerance (default 3600 seconds) after its claimed time; the Ed25519 statement stands in for
  the Sigstore-anchored countersignature and does not verify real Sigstore bundles. Specs
  `spec/CHECKPOINT-v1.md`, `spec/EXECUTION-v1.md`, `spec/WITNESS-v1.md`; vectors in
  `test-vectors/complete/` and `test-vectors/witnessed/`; `scripts/e79-interop-sweep.mjs` holds both
  implementations to one verdict and reason. Entry tag `0x04` for checkpoints in the public log.
  `assess_history` and the vector `a3-lag-is-not-backdating` are unchanged.

## [1.3.1] - 2026-10-22

Documentation only. No change to any verdict, reason string or API.

- READMEs (npm and PyPI) open with what the package checks and a 10-second demo against a published sample receipt.
- Module docstrings describe the package as an offline verifier.

## [1.3.0] - 2026-10-22

Purely additive: one new opt-in profile. GRANT-v1 and USE-v1 ship as **DRAFT specifications**.
They are not frozen, and their wire formats may change before they are; a frozen version will say
so in the specification. ATTESTATION-v1 and ACTION-v1 are unchanged. Without `--profile chain`
the 1.3.0 command lines return byte-identical output and exit codes to 1.2.7 on every existing
vector, in both languages (1,668 comparisons across six flag combinations, checked against the
published 1.2.7 packages before release).

### Added

- **`--profile chain` in both reference verifiers (draft).** Checks a bundle of GRANT-v1 approvals,
  USE-v1 records and the ACTION-v1 records they authorised, and returns PASS, FAIL or INCOMPLETE.
  Missing evidence is INCOMPLETE, never PASS; without a relying-party approver set an authorised
  action is INCOMPLETE. Explicit opt-in only. CLI exit codes for this profile: 0 PASS, 1 FAIL,
  3 INCOMPLETE. Specs `spec/GRANT-v1.md` and `spec/USE-v1.md`; 63 vectors in `test-vectors/chain/`;
  `scripts/chain-interop-sweep.mjs` requires the two verifiers to agree on verdict and reason on
  every vector and on about 23,000 mutations of them.

### Fixed

- **The reference issuer sorted object member names by code point.** `examples/reference-issuer.py`
  used `sorted()`, which reverses a non-BMP name against U+E000 to U+FFFF; both verifiers sort by
  UTF-16 code unit (RFC 8785). An argument object with such a key hashed to bytes neither verifier
  computes. Found by chain vector `pass/008`. No existing vector changed.

## [1.2.7] - 2026-09-29

### Fixed

- **The Python verifier accepted a trailing line feed that the TypeScript verifier rejected.**
  Found in internal adversarial review on 29 September 2026. The Python verifier applied its
  format patterns with `re.match` and a `$` anchor, and Python's `$` matches at the end of the
  string and also just before a final line feed. A record whose `request_hash`, `args_hash`,
  `intent_hash` or `timestamp` ended in `\n`, signed that way by the issuer, therefore verified
  in Python and failed in TypeScript, where `$` matches only at the end of the input. It is not
  a forgery path, because the line feed has to be inside what the issuer signed, but it broke
  the rule that both reference verifiers return the same verdict on the same bytes. Every
  pattern in the Python package is now applied with `fullmatch()`.
- **The Python verifier accepted non-ASCII digits in a timestamp.** Found in the same review by
  sweeping every pattern and string check in both packages for the class. Python's `\d` matches
  any Unicode decimal digit unless `re.ASCII` is set, and JavaScript's matches only `0` to `9`,
  so a signed timestamp written in fullwidth (`２０２６`), Arabic-Indic or Devanagari digits
  verified in Python and failed in TypeScript. Every pattern in the Python package is now
  compiled with `re.ASCII`, so the pattern text the two verifiers share also means the same
  thing in both.
- The same two defaults reached beyond those four fields. An `anchor-v1` envelope whose
  `signature_b64` was padded and ended in a line feed verified in Python and failed in
  TypeScript; that field is outside what is signed, so anyone holding a genuine envelope could
  produce the split, though only under the explicit `--envelope anchor-v1` opt-in. In history
  bundles, a head's timestamp or a `record_timestamp` ending in a line feed or written in
  non-ASCII digits returned `consistent` or `timestamp_contradiction` in Python where
  TypeScript returned `invalid_head` or `invalid_proof`; `record_timestamp` is signed by
  nothing in a bundle, so whoever assembles one controls it. A receipt signature or public key,
  or a tree head signature or key, ending in a line feed was already refused by both, for
  different reasons; both now give the TypeScript reason.
- **The Python verifier raised instead of returning a verdict on two inputs.** An ATTESTATION-v1
  `outcome` that was a list or an object raised `TypeError` from a set lookup, and a lone
  surrogate in `policy_applied`, under either profile, raised `UnicodeEncodeError` while
  building the UTF-16 sort key. TypeScript returned invalid for both. Python now checks the
  outcome's type first and builds the sort key with `surrogatepass`, which orders a lone
  surrogate by code unit exactly as JavaScript does.
- **A signed tree head holding a lone surrogate verified in TypeScript and crashed Python.** A
  head's signed bytes carry its `org_id` or `timestamp` as UTF-8, and a lone surrogate has no
  UTF-8 form: `TextEncoder` writes U+FFFD in its place and Python's encoder raises. A head
  signed over U+FFFD therefore verified in TypeScript under any lone-surrogate spelling of that
  character. Both verifiers now refuse it with `head contains an unpaired surrogate`.
- **The Python `aqta-verify-proof` did not read input as `aqta-verify-receipt` does.** Invalid
  UTF-8 escaped as a traceback with exit 1 where the TypeScript command exits 2, and `NaN` or
  `Infinity` was accepted, so a genuine proof with `"x": NaN` added verified in Python and was
  refused as not JSON by TypeScript. Both now exit 2, with the receipt command's messages.
- `examples/reference-action-issuer.py` and `examples/reference-acceptance-issuer.py` checked
  hashes with the same `match()` and could sign a hash ending in a line feed. They now use
  `fullmatch()` with `re.ASCII`.

### Added

- Conformance vectors for each class above, refused by both verifiers with the same reason:
  ATTESTATION-v1 `invalid/018` to `invalid/023` and ACTION-v1 `invalid/017` to `invalid/023`
  (a line feed after each hash, the timestamp and the signature; non-ASCII timestamp digits; a
  non-string outcome; a lone surrogate in `policy_applied`). Where the defect is in a signed
  field the vector carries a valid signature over it, so only the named rule can refuse it.
  The receipt suite is now 67 vectors: 33 ATTESTATION-v1 and 34 ACTION-v1.
- Four history bundles hold the bundle timestamp grammar to the whole string in ASCII digits,
  for a head's timestamp and for a record's claimed time, and two signed tree head vectors pin
  the lone surrogate case.
- History bundles, committed after 1.2.6 and first published in this release: `assessHistory`
  (TypeScript) and `assess_history` (Python) assess several signed heads, consistency proofs
  and inclusion proofs together and return a named verdict (`invalid_head`, `equivocation`,
  `unsigned_root`, `fork`, `invalid_proof`, `timestamp_contradiction`, `consistent`), in a
  fixed precedence both implementations share. `aqta-verify-proof` recognises a document
  carrying `heads` as a bundle and needs `--key`; its `--json` output gains `verdict`. Sixteen
  bundles in `test-vectors/transparency/adversary/` pin the adversary classes A1, A3, A4 and A6
  from ISSUER-ADVERSARY.md, including bundles that pin limits rather than detections: lag is
  not backdating, no A2 bundle exists, and the timestamp grammar is strict
  (`YYYY-MM-DDTHH:MM:SSZ`; builders normalise, verifiers never parse dates). The interop sweep
  covers the bucket.
- `scripts/differential-fuzz.mjs` re-signs a set of grammar mutants with the vector key, so a
  lenient grammar check shows as a divergence instead of hiding behind a failed signature:
  every timestamp digit rewritten in fullwidth and in Arabic-Indic, and five trailing
  characters on each hash and on the timestamp. Its `sig+nl` probe appended a backslash and the
  letter n rather than a line feed; it now appends a line feed. `scripts/bytes-interop-sweep.mjs`
  also runs both `aqta-verify-proof` commands over the byte vectors.

### Changed

- The TypeScript verifier's reason for a non-string ATTESTATION-v1 `outcome` is now `outcome
  must be a string`, the reason ACTION-v1 already gave and the Python verifier now gives. A
  string outside the enumeration still reads `invalid outcome: ...`.
- `spec/ATTESTATION-v1.md` and `spec/ACTION-v1.md` state in section 7 that the format checks
  match the whole value with ASCII digits. No wire-format change.

## [1.2.6] - 2026-09-12

### Fixed

- The TypeScript CLIs decoded input with replacement: `readFileSync(file, 'utf8')` turns any
  invalid byte sequence into U+FFFD instead of failing. A receipt whose signed `model` was
  U+FFFD, with the three signed bytes `EF BF BD` replaced on disk by the single invalid byte
  `80`, therefore decoded back onto the signed payload and verified as valid, while the Python
  CLI rejected the same bytes as not UTF-8. Bytes that were never signed produced a valid
  verdict on one implementation and malformed on the other. Both CLIs, `aqta-verify-receipt`
  and `aqta-verify-proof`, now read bytes and decode with a fatal, BOM-preserving decoder;
  invalid UTF-8 exits 2 with `not valid UTF-8`, and a byte order mark is left in the text so
  JSON parsing rejects it, as Python already did. The same lossy decode existed in the browser
  verifiers on aqta.ai and app.aqta.ai (`file.text()`, `readAsText`) and is fixed in those repos.
  Reported through the forgery bounty, 12 September 2026, under the verifier-divergence class.
  The reporter is credited by name once they agree to it.
  *Correction, 22 September 2026: this entry previously read "the second confirmed report in that
  class". That counted from the 9 September report and was inaccurate. The class was first claimed
  on 28 August 2026 (two reports, both fixed in 1.2.3); the 9 September and 12 September reports
  were the third and fourth confirmed reports in it. Recorded here rather than silently edited.*

### Added

- `test-vectors/bytes/`: seven byte-level vectors that cannot be expressed as JSON because they
  are not valid UTF-8 (the reported case, a BOM, a truncated sequence, an overlong encoding, an
  encoded surrogate, an invalid byte inside an ASCII value, and a clean control), with
  `expected.json` pinning the exit code. `scripts/bytes-interop-sweep.mjs` runs both CLIs over
  each file and fails on any disagreement. `scripts/differential-fuzz.mjs` claimed byte-level
  coverage but wrote JavaScript strings, which cannot contain an invalid byte; the new sweep is
  where that class now lives.

## [1.2.5] - 2026-09-10 (verifier divergence on `policy_applied` ordering)

### Fixed

- **Verifier divergence on `policy_applied` ordering (non-BMP identifiers).** The TypeScript
  verifier compared with JavaScript's default `.sort()`, which orders by UTF-16 code unit, while
  the Python verifier used `sorted()`, which orders by Unicode code point. The two agree across the
  BMP and disagree the moment a non-BMP character is present: `["\uE000", "\U0001F600"]` is sorted
  by code point and unsorted by code unit, because the emoji begins with the surrogate `0xD83D`.
  The result was two reference implementations returning different verdicts on the same signed
  bytes, which is the one property this format exists to guarantee. Python now sorts by UTF-16 code
  unit, matching the order both specifications already require for object keys under RFC 8785.
  `examples/reference-action-issuer.py` used the same code-point sort and could emit an order the
  TypeScript verifier rejected; it is fixed too.
  Reported through the forgery bounty, 9 September 2026, under the verifier-divergence class. The
  reporter is credited by name once they agree to it.

### Added

- `test-vectors/action/valid/006-policy-non-bmp-sorted.json` and
  `invalid/016-policy-code-point-order.json`, pinning both directions of the case above. Every
  earlier multi-policy vector used ASCII identifiers, where the two orderings agree, which is why
  the suite never reached it.
- `spec/ACTION-v1.md` and `spec/ATTESTATION-v1.md` now state that `policy_applied` order is by
  UTF-16 code unit. ACTION-v1 previously said only "lexicographically" and left the comparator to
  the implementer.

### Changed

- The action vector tests asserted an exact vector count, so adding a conformance vector broke the
  build. They now assert a floor, which still catches a loader that finds nothing without
  penalising a suite whose job is to grow.

## [1.2.4] - never published separately, shipped inside 1.2.5 (CLI crashed on the live signed tree head)

Found 4 September 2026 while verifying a gateway change with the published
CLI. Library verdicts were correct throughout; the defect was in the
command-line wrapper both packages ship.

- `aqta-verify-proof` unwrapped any `proof`, `inclusion_proof` or
  `consistency_proof` field as an envelope. The public signed tree head
  carries a string `proof` hint naming the proof endpoint, so the TypeScript
  CLI threw a TypeError and the Python CLI refused a valid head as "not a JSON
  object". Same bytes, two different wrong behaviours. Both now unwrap only
  when the candidate is an object and otherwise verify the document itself.
- The interop sweep now runs every vector through both CLIs as well as both
  libraries. A run that produces no JSON verdict is a failure in its own right.
  Against the previous build the sweep reports `CRASH valid/sth-public-live.json`,
  which is the test the defect needed and did not have.
- No vector changed: `sth-public-live.json` already carried the string hint.
  The gap was that nothing exercised the CLI path.

## [1.2.3] - 2026-08-28 (two externally reported verifier divergences)

### Fixed

- **TypeScript proof verification used 32-bit cursor arithmetic.** The RFC
  6962 walk in `verifyInclusionProof` and `verifyConsistencyProof` halved its
  cursors with `>>=`, and JavaScript coerces bitwise operands to 32 bits, so a
  claimed tree size of 2^32 + 1 truncated the cursor to zero after one step
  and a proof 32 nodes short passed the exact-consumption check. Python's
  arbitrary-precision arithmetic rejected the same bytes, a verdict the
  independent oracle agreed with. Cursors now halve with integer-preserving
  division and the power-of-two check no longer uses 32-bit `&`. Two vectors
  pin the trap at 2^32 + 1 for both proof kinds; the sweep runs them on every
  push. Reported through the forgery bounty.
- **Member-name ordering diverged between the two implementations outside
  ASCII.** Python sorted object keys by Unicode code point while TypeScript's
  default sort compares UTF-16 code units; the orders reverse for names above
  the BMP against names in U+E000..U+FFFF, so each implementation signed and
  verified a different canonical byte string for the same parsed object.
  RFC 8785 3.2.3 specifies UTF-16 code-unit order, so the Python verifier now
  sorts by UTF-16 code units and the spec text says so explicitly. Real Seal
  receipts carry fixed ASCII field names and are unaffected; the divergence
  was reachable through nested values and foreign envelopes. Reported through
  the forgery bounty.
- **Size domain diverged past 2^53 (found in-house while auditing the class,
  not reported).** The TypeScript proof verifier capped sizes at
  `Number.isSafeInteger`, but the Python verifier had no ceiling, so a valid
  inclusion proof for a tree larger than 2^53 verified in Python and was
  rejected by TypeScript. Above 2^53 a JSON size cannot round-trip through the
  JavaScript parser without losing precision, so both now share that domain:
  Python rejects sizes over 2^53 - 1. A boundary vector pins it.
- The Python package reported `__version__` 1.1.2 from the 1.2.2 wheel; the
  version string now tracks the release.

### Added

- **`aqta-verify-proof` is now a console command in the Python package too.** It
  shipped as an npm bin in 1.2.1 but PyPI users had only the library API, so a
  researcher reproducing a transparency claim had to hand-write a wrapper, which
  is exactly what happened in the first bounty report. Verdicts, reason strings,
  exit codes and `--json` output are byte-identical to the TypeScript command
  across every transparency vector. A bounty class that is harder to exercise in
  one of the two published implementations is not equally claimable in both.

### Testing

- **The differential fuzz never exercised the proof verifiers, and the
  transparency vectors ran in no CI job.** Both reported divergences lived in
  code no automated gate reached. Added `scripts/proof-fuzz.py` (valid
  inclusion and consistency proofs minted across the 2^31, 2^32 and 2^53
  boundaries, mutated, and required to agree across both implementations), and
  wired both the transparency interop sweep and the proof fuzz into CI on every
  push and into the release gates. Verified the key-ordering fix holds across
  the BMP, private-use, and astral planes up to U+10FFFF.


## [1.2.1] - 2026-08-27 (packaging fix)

### Fixed

- **1.2.0 on npm could not load at all.** `package.json` whitelisted `dist`
  files one by one, so the new `dist/transparency.js` was omitted from the
  tarball and every entry point that imports it, which after 1.2.0 includes
  `index.js`, threw `MODULE_NOT_FOUND`. Receipt verification was broken too,
  not only the new proof CLI. Caught by running the published package rather
  than the local build; the local build passed every test. `files` now ships
  `dist/` as a directory so adding a module can never again publish a package
  that cannot load itself. 1.2.0 is deprecated on npm.

## [1.2.0] - 2026-08-27 (transparency proof verification)

### Added

- **Inclusion and consistency proof verification (RFC 6962)** in both
  reference implementations, plus a signed-tree-head signature check. A
  receipt signature answers what an issuer asserted; these answer whether the
  entry is in the issuer's log and whether that log has only ever grown.
  Written separately in each language rather than ported, for the same reason
  the receipt verifiers are: two implementations that agree are evidence, one
  translated twice is not.
- **`aqta-verify-proof`**, a second CLI. Kept separate from
  `aqta-verify-receipt` because conflating the two invites a reader to think a
  valid signature answered the log question. It does not.
- **17 transparency conformance vectors** (7 valid, 10 adversarial) over an
  eleven-leaf tree, deliberately not a power of two so the awkward paths are
  exercised. Adversarial cases include a rewritten history, a shrunk log, an
  equivocated head at unchanged size, truncated and over-long paths, reordered
  siblings and an out-of-tree index.
- **`scripts/transparency-interop-sweep.mjs`**, wired into the gate: every
  vector through both implementations with verdicts compared. The vectors were
  additionally checked against the gateway's own Merkle implementation, which
  was written before and separately from both verifiers; all three agree on
  all 17.

### Notes

- The proof generator's consistency path initially emitted RFC 6962 §2.1.2's
  subproof and left-subtree root in the wrong order. Both verifiers rejected
  the resulting vector and agreed it was invalid, which is how it was caught.
  Only an old size that is neither a power of two nor a trivial case reaches
  that branch, which is why the vector set covers 1, 4 and 7.
- Adds no third-party dependency: hashing uses the Node runtime and the Python
  standard library. A verifier is worth less the more code a reviewer has to
  trust.
- These proofs establish that what you were shown is in the log. They do not
  establish that what you were not shown is irrelevant. Omission stays open
  and is documented as open.

## [1.1.2] - 2026-08-27 (strict signature spelling)

### Fixed

- **Signature spelling was not fixed, so one receipt had several accepted
  byte strings (TypeScript verifier).** `base64urlDecode` padded its input
  and rewrote `-_` as `+/` before decoding, so a genuine receipt whose
  `signature` carried appended `=` padding, or the standard base64 alphabet,
  still returned `valid: true`. The Python verifier rejected both as
  `not base64url`, per spec §4. Two consequences, and the second is the
  reason this is not cosmetic:
  1. **Verifier divergence.** The two published implementations returned
     different verdicts on identical bytes, which is the one thing the format
     cannot afford: a record whose verifiers disagree cannot settle a dispute.
  2. **Receipt malleability.** `signature` is the only field the signature
     does not cover, so lenient decoding made the accepted spelling a free
     variable: at minimum three byte-distinct forms of every receipt (no
     padding, `=`, `==`), multiplied by 2^k for the k `-_` characters in the
     signature. A transparency log keyed on receipt bytes sees one decision
     as several leaves. Same failure shape as the non-canonical scalar bug
     fixed earlier, reached through the encoding rather than the curve.

  Both strict paths (ATTESTATION-v1 and ACTION-v1) now require
  `^[A-Za-z0-9_-]+$` before decoding and emit Python's exact reason string;
  the foreign-envelope path stays lenient and bounded, mirroring Python's
  `_b64_any_decode`. New vectors
  [`invalid/016-signature-padded.json`](./test-vectors/invalid/016-signature-padded.json)
  and
  [`invalid/017-signature-standard-base64-alphabet.json`](./test-vectors/invalid/017-signature-standard-base64-alphabet.json)
  pin the class; both are accepted by the pre-fix verifier and rejected by
  this one.

  Found by [`scripts/differential-fuzz.mjs`](./scripts/differential-fuzz.mjs), a
  differential fuzz of the two verifiers, on 27 August 2026. No receipt issued
  by the Seal gateway was affected: the issuer has always emitted unpadded
  base64url. What was affected is what a reviewer running
  `npx aqta-verify-receipt` would have accepted from a third party.

### Added

- `scripts/differential-fuzz.mjs`: differential fuzz of the two reference verifiers
  over mutated genuine receipts (structural, duplicate member names, numeric
  band, unicode, signature spelling, document bytes). Exits non-zero on any
  disagreement. Run it before publishing either package.

### Notes

- Conformance vectors: **52** (27 ATTESTATION-v1, 25 ACTION-v1), both
  implementations agreeing on all of them.

## [1.1.0] - 2026-08-22 (the ACTION-v1 profile: agent-action records)

### Added

- **ACTION-v1 profile** in both reference verifiers: verification of
  agent-action authorisation records per the new
  [`spec/ACTION-v1.md`](./spec/ACTION-v1.md) draft. A sibling record type,
  not a new ATTESTATION version: string version tag `"action-1"`, thirteen
  fields, outcomes `ALLOWED`/`BLOCKED` only, no numeric fields, and a
  normative assertion-provenance table (spec §8).
- Explicit profile selection everywhere, never auto-detection: library
  option `profile: 'ACTION-v1'` (TS) / `profile='ACTION-v1'` (Py),
  convenience exports `verifyActionRecord` / `verify_action_record`, CLI
  flag `--profile action-1`. Passing `envelope='ACTION-v1'` is rejected so
  an action record can never route through the signature-only
  foreign-envelope path.
- 25 new conformance vectors under `test-vectors/action/` (10 valid, 15
  invalid), including a correctly signed ATTESTATION-v1 receipt that an
  ACTION verifier MUST reject (anti-profile-sniffing) and a
  `\uXXXX`-escaped-signing vector pinning the cross-language escaping trap.
- `scripts/action-interop-sweep.mjs`: every action AND attestation vector
  through both implementations with verdict and reason compared per file,
  plus un-vectored divergence probes (type wording, option conflicts,
  unknown profile). Wired into CI. Four pre-existing 1.0.10 wording-only
  divergences are allowlisted explicitly; verdicts agree in all of them.
- `examples/reference-action-issuer.py`, importing canonicalisation from
  the ATTESTATION reference issuer so the two profiles cannot drift at the
  byte level.

### Notes

- Published as `aqta-verify-receipt` **1.1.0** on both **npm** and **PyPI**
  on 2026-08-22, which froze the ACTION-v1 wire format (spec §13). Before
  publication the format was verified end to end against the production
  issuer: live ALLOWED and BLOCKED records from api.aqta.ai verify offline
  with both implementations, and a tampered record fails.

## [1.0.8] - 2026-08-02 (compact CLI default; --pretty / --json)

### Changed

- **CLI default is one compact stdout line.** Words carry the verdict
  (`valid` / `invalid`); colour is optional and disabled under `NO_COLOR` or
  non-TTY. The large block-character seal is gone from the default path.
- Interactive and piped runs share the same compact contract. Exit `0` valid,
  `1` invalid, `2` usage/IO.
- **`--pretty`** adds a short flourish (`seal intact · verified offline`),
  never changes the exit code, and is not the README's main proof.
- **`--json`** emits one machine object on stdout for automation.
- Package READMEs lead with the compact line; package-page mark shrunk.

### Notes

- Published as `aqta-verify-receipt` **1.0.8** on both **npm** and **PyPI**.

## [1.0.7] - 2026-07-25 (CLI stamp rewrite, package-page branding)

### Changed

- **CLI stamp rewritten.** The block-character seal that sheared on a failed
  verify is replaced with a small `•ᴥ•` mark, a short field table (outcome,
  model, rules, key trust, request hash, attestation id) and a single
  coloured `sealed` / `broken` verdict line, still written to stderr and
  only when stderr is a TTY. The machine-readable `ok ...` / `fail ...` line
  now prints only when stdout is not a TTY, instead of alongside the stamp
  on every run.
- Package pages (npm and PyPI READMEs) and the repository root now show the
  Seal mark as an image (`aqta.ai/brand/seal-mark-512.png`) in place of the
  block ASCII banner.
- Two remaining references to the previous product name removed from
  `CHANGELOG.md` and `spec/ATTESTATION-v1.md`, and the GitHub repository
  "About" field re-branded to Seal.

### Notes

- Published as `aqta-verify-receipt` **1.0.7** on both **npm** and **PyPI**.

## [1.0.6] - 2026-07-24 (multi-envelope verification, verifier parity)

### Added

- `detectEnvelope()` / `detect_envelope()` in both reference verifiers: a
  receipt is now recognised as either an ATTESTATION-v1 envelope or another
  issuer's anchor-v1 envelope, sharing one signature check. Structural
  validation stays format-specific: only ATTESTATION-v1 receipts get the
  twelve-field check.
- Test coverage for the new multi-envelope path: ten TypeScript and thirteen
  Python cases, mirrored case for case (detection by field name, refusal to
  guess on wrong-typed fields, genuine verify, tampered field, wrong key,
  missing pin, integrity-only, non-ASCII).

### Fixed

- Python verifier brought level with TypeScript: matching CLI stamp (tail
  removed from the seal silhouette, `aqta.ai` added to the caption, a stray
  underline removed) and the same envelope-detection capability, closing a
  gap between the two reference implementations. Stamp output and verdicts
  verified byte-identical across both.

### Changed

- Published on **npm and PyPI** as `aqta-verify-receipt` **1.0.6**.

## [1.0.5] - 2026-07-22 (non-ASCII interop fix, verifier CLI mark)

### Fixed

- **Cross-language verification of receipts containing non-ASCII text.** The
  Python verifier canonicalised with `json.dumps` defaults, which escape
  non-ASCII to `\uXXXX`. `JSON.stringify` does not. A receipt with, for
  example, a policy named `Größe-Limit` therefore produced different canonical
  bytes in each language: it verified in Python and failed in JavaScript. The
  Python verifier now passes `ensure_ascii=False`, matching the JavaScript
  behaviour and spec §6.1.
- Every field is affected in principle, `policy_applied` and `model` most
  plausibly in practice. Receipts whose fields are entirely ASCII are
  unaffected: all fourteen pre-existing test vectors regenerate byte for byte
  identical, so no previously issued signature changes meaning.
- The JavaScript verifier needed no behavioural change. A comment there
  asserted that Python yields `"0"` for float `0.0`, which is untrue and
  contradicted the spec it implements. Corrected.

### Added

- Spec §6.1 makes string canonicalisation normative: literal UTF-8, never
  `\uXXXX` escapes. Previously this was implied by "UTF-8 encoding of the
  resulting string" and not stated, which is how the divergence survived.
- Test vector `valid/007-non-ascii-policy.json`, carrying German, French and
  Japanese text, pins the rule.
- Both test suites now run the published vectors directly. They are the
  cross-language contract, and until now nothing executed them, which is why
  a divergence could ship. A verifier that passes vectors 001-006 but fails
  007 has the escaping bug.

- Both CLIs print the Seal mark on a successful or failed verify. The mark is
  traced from the brand artwork, so the head, snout, eye and flippers are the
  real silhouette rather than hand-drawn approximations. A failed check shears
  the mark along its midline: the seal is visibly broken before the word is
  read.
- Package pages and the repository README carry the mark as a banner.

### Notes

- Output hygiene is unchanged and enforced: the mark is written to **stderr**,
  only when stderr is a **TTY**, and never under `-q` / `--quiet`. Piped and
  scripted runs still receive exactly `ok ...` / `fail ...` on stdout and
  nothing else, so parsers and CI are unaffected.
- Half-block glyphs are used when the locale is UTF-8, with a plain ASCII
  fallback otherwise. `NO_COLOR` is respected.
- No change to the wire format or the public API. The only logic change is the
  canonicalisation fix above, which strictly widens the set of receipts the two
  implementations agree on.

## [1.0.4] - 2026-07-21 (verifiers + docs)

### Changed

- **Breaking (verifier 1.0.4):** `verify_receipt` / `verifyReceipt` require a
  pinned trusted public key by default. A self-signed receipt no longer
  returns `valid: true` unless
  `allow_untrusted_embedded_key` / `allowUntrustedEmbeddedKey` is set
  (returns `key_source` / `keySource: "untrusted"`). CLI requires `--key`
  or `--integrity-only`.
- Published on **npm and PyPI** as `aqta-verify-receipt` **1.0.4**.
- Spec: title and issuer references use **Seal**. §7 requires
  out-of-band key pinning for counsel-grade verification; integrity-only is
  optional and must be labelled untrusted. No wire-format change.
- Root README simplified (diagram removed). Attribution and
  [CITATION.cff](./CITATION.cff) added so downstream users credit
  Aqta Technologies Ltd under CC-BY-4.0 / Apache-2.0.
- Spec wording: "enforcement gateway" instead of "governance gateway".
- Dual-licence layout: Apache-2.0 root `LICENSE`; CC-BY-4.0 for `spec/` in
  `LICENSE-SPEC`.
- Package READMEs lead with enforcement (allow or block before the model
  runs); both pubkey URLs documented.
- CI runs the 14 test vectors on Python and TypeScript.
- Community health: `CODE_OF_CONDUCT.md`, issue/PR templates, examples README.
- Wiki disabled; GitHub Release for tag `v1.0.0` (package Latest remains
  `verify-receipt-v1.0.2` until this release).

### Fixed

- Root README no longer claims TypeScript npm publication is pending.
  `aqta-verify-receipt` is published on both PyPI and npm.
- README reframed around enforcement (gateway allow/block before the model
  runs), with an ordinary-logs comparison, live browser verifier
  link, and an honest "relationship to open standards" section (SCITT /
  COSE / W3C VC / in-toto adjacent, not conforming).

---

## Verifier-library releases

The Python and TypeScript reference verifiers have their own patch
release line. Spec `v1.0.0` is unaffected by these patches; only the
verifier libraries are versioned.

### `aqta-verify-receipt` 1.0.4 (npm and PyPI 2026-07-21)

**Why:** Default verify path trusted the public key embedded in the receipt,
so a self-signed forgery returned `valid: true`. Counsel-grade use already
pinned; the library default now matches that expectation.

#### Changed

- Require `trustedPublicKey` / `trusted_public_key` unless the caller opts
  into integrity-only (`allowUntrustedEmbeddedKey` /
  `allow_untrusted_embedded_key`).
- CLI: `--key` required, or `--integrity-only` for embedded-key checks.
- Successful integrity-only results are labelled `keySource` /
  `key_source: "untrusted"`.

### `aqta-verify-receipt` 1.0.2 (PyPI 2026-04-25)

**Why:** External review flagged two real documentation gaps in 1.0.1:
the `fetch_published_public_key()` helper could be misused in a way
that re-introduces vendor-server trust, and the `strict_fields`
forward-compatibility behaviour was not explicitly documented. Both
were doc fixes only; no behaviour change in either verifier.

#### Added

- Loud "PIN THE RESULT" warning on `fetch_published_public_key()` in
  both the Python docstring and the TypeScript JSDoc, plus a `⚠️`
  callout block in both READMEs.
- Forward-compatibility section in both READMEs documenting how
  `strict_fields=True` interacts with future minor versions of the
  spec, with explicit guidance on when to set it to `False`.
- Test-vectors section in both package READMEs linking the
  conformance suite at `test-vectors/` so PyPI and npm visitors can
  find the known-good and known-bad receipts directly.
- Badge row on the Python and TypeScript package READMEs (PyPI
  version, Python versions, CI status, licence; npm version, CI,
  licence).

### `aqta-verify-receipt` 1.0.1 (PyPI and npm 2026-04-24)

**Why:** Initial 1.0.0 release linked to a private repository, which
returns 404 for external users.
Republished with all package-metadata URLs pointing to the public
[`Aqta-ai/attestation-spec`](https://github.com/Aqta-ai/attestation-spec)
repository.

#### Changed

- All `Project-URL` entries in `pyproject.toml` and `repository`
  in `package.json` now point at the public spec repository.
- README links updated to the public repository.

### `aqta-verify-receipt` 1.0.0 (PyPI 2026-04-23, superseded)

Initial publish. Superseded within hours by 1.0.1 due to the broken
links above. Users SHOULD upgrade to at least 1.0.1, ideally 1.0.2 or
later.

---

## [1.0.0] - 2026-04-24 (spec)

Initial public release of the Seal attestation specification and
reference verifier libraries.

### Added

- **Specification** [`spec/ATTESTATION-v1.md`](./spec/ATTESTATION-v1.md):
  canonical JSON plus Ed25519 receipt format, licensed under CC-BY-4.0.
- **Python reference verifier** [`packages/verify-receipt-py`](./packages/verify-receipt-py):
  Apache 2.0, published to PyPI as `aqta-verify-receipt`.
- **TypeScript reference verifier** [`packages/verify-receipt`](./packages/verify-receipt):
  Apache 2.0, published to npm as `aqta-verify-receipt`.
- **Reference issuer** [`examples/reference-issuer.py`](./examples/reference-issuer.py):
  minimal stand-alone issuer covering format and signing only, used
  for test-vector generation and the cross-implementation interop test.
- **Sample receipt** [`examples/sample-receipt.json`](./examples/sample-receipt.json):
  deterministic example.
- **Cross-implementation interop test** [`scripts/make-interop-fixture.mjs`](./scripts/make-interop-fixture.mjs):
  Python issuer signs a receipt, TypeScript verifier accepts it.
  Four assertions covering valid, tampered, pinned, and mismatched-key
  cases.
- **Conformance test vectors** [`test-vectors/`](./test-vectors/):
  six valid and eight invalid receipts, each documenting a specific
  behaviour a conformant verifier must match.
- **GitHub Actions CI**: runs the Python verifier tests against
  Python 3.9 through 3.12, the TypeScript verifier tests, and the
  cross-implementation interop test on every push and pull request.
- **Project docs**: [CONTRIBUTING.md](./CONTRIBUTING.md),
  [SECURITY.md](./SECURITY.md), [CONFORMANCE.md](./CONFORMANCE.md).

### Notes for implementers

- Integer-valued numbers in the canonical payload MUST be serialised
  without a trailing `.0`; this is the only subtle canonicalisation rule
  and the one most likely to break cross-language interop for a new
  verifier. See spec §6 and the integer-coercion helper in the
  reference issuer.
- The published public key for the canonical Seal managed service
  issuer is available at https://api.aqta.ai/v1/attestation/public-key
  (mirrored as raw base64 at https://app.aqta.ai/security/pubkey.txt). Third
  parties running their own issuer publish their own key at a stable
  URL of their choice.

[Unreleased]: https://github.com/Aqta-ai/attestation-spec/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/Aqta-ai/attestation-spec/releases/tag/v1.0.0
