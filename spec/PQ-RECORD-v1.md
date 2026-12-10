# Post-Quantum Record Companion, Version 1, and the `pq-record` Profile

**Status:** DRAFT. Not frozen; field names, reasons and verdicts may still change before 2.0.
**Version:** 1.0-draft
**Last updated:** 2026-12-04
**Reference verifiers:** `aqta-verify-receipt` 1.5.0 (npm and PyPI)
**Sibling specifications:** [ATTESTATION-v1](./ATTESTATION-v1.md), [ACTION-v1](./ACTION-v1.md)
**Conformance vectors:** [test-vectors/pq-record/](../test-vectors/pq-record/)

---

## 1. Purpose

A PQ-RECORD-v1 companion adds a post-quantum signature, ML-DSA (FIPS 204), to one ATTESTATION-v1 receipt or one
ACTION-v1 record, so a single record can be checked under a signature scheme designed to resist a quantum adversary,
offline, by anyone who has pinned the issuer's post-quantum key.

ATTESTATION-v1 and ACTION-v1 forbid unknown top-level fields, and every deployed verifier rejects them. The
post-quantum signature therefore never enters the record. It travels in a detached companion that binds the record's
exact canonical bytes, Ed25519 signature included. The record is unchanged, byte for byte, and every existing
verifier keeps verifying it exactly as before.

The companion **adds to** Ed25519 verification and never replaces it. Under this profile a record passes only when
both signatures verify (section 6).

## 2. The companion record

A companion is a JSON object with exactly these six members, all strings. A missing member, an extra member or a
member that is not a string makes the companion invalid.

| Member | Value |
|---|---|
| `v` | exactly `"pq-record-1"` |
| `receipt_profile` | `"ATTESTATION-v1"` or `"ACTION-v1"`: the profile the record is verified under |
| `receipt_sha256` | 64 lowercase hex characters: SHA-256 over the record's canonical JSON, **`signature` member included** |
| `pq_algorithm` | `"ML-DSA-65"` or `"ML-DSA-87"` (section 4), spelled exactly so |
| `pq_key_id` | the key id of the signing key (section 5) |
| `pq_signature` | the ML-DSA signature, canonical base64url (section 3.2) |

Example (signature shortened):

```json
{"v":"pq-record-1","receipt_profile":"ACTION-v1",
 "receipt_sha256":"9f2c...64 hex...","pq_algorithm":"ML-DSA-65",
 "pq_key_id":"aqta-pqr-724aa6a92bb28f9e","pq_signature":"q2Xb...4412 characters..."}
```

### 2.1 The digest

`receipt_sha256` is SHA-256 over the UTF-8 bytes of the canonical JSON of the **whole** record object, as
ATTESTATION-v1 section 6 defines canonical JSON (RFC 8785 number formatting, member names in UTF-16 code unit order,
recursively, raw UTF-8, no insignificant whitespace). The `signature` member is part of the object and therefore of
the digest. A record that cannot be canonicalised (an unpaired surrogate, say) has no digest and no valid companion.

Because the digest covers `signature`, a companion binds one exact Ed25519 signature. A companion computed over the
record's fields without its signature, or over the same fields with a different Ed25519 signature, does not match.

This is the digest the issuer computes with its own canonicaliser (the one that produced the Ed25519 signed bytes);
the conformance generator asserts, for every ATTESTATION-v1 and ACTION-v1 conformance record, that the issuer's digest
and this package's digest are the same 32 bytes.

## 3. The signed bytes

### 3.1 Message

    M = "aqta-record-pq-v1|" || ASCII(pq_algorithm) || "|" || ASCII(receipt_profile) || "|"
        || SHA-256(canonical record)            (the 32 raw digest bytes, not hex)

For ML-DSA-65 over an ACTION-v1 record, M is the 38 ASCII bytes `aqta-record-pq-v1|ML-DSA-65|ACTION-v1|` followed by
32 digest bytes, 70 bytes in all. The same holds for ML-DSA-87 (`aqta-record-pq-v1|ML-DSA-87|ACTION-v1|`, 38 + 32 = 70
bytes); over an ATTESTATION-v1 record the prefix is 43 bytes and M is 75 bytes. The conformance tests in both
reference implementations pin these lengths.

The signature is **pure ML-DSA** (FIPS 204 section 5.2, ML-DSA.Sign) with an **empty context string**, so the internal
message is `0x00 || 0x00 || M`. Pre-hash ML-DSA (HashML-DSA) is not used. The signer may use the hedged or the
deterministic variant; verification is the same.

Domain separation: the prefix `aqta-record-pq-v1|` is distinct from every public log head prefix
(`aqta-sth-public-v1|`, `aqta-sth-pq-v1|`) and from the Ed25519 record signatures, which sign canonical JSON that
begins with `{`. The algorithm name and the receipt profile are inside the signed bytes, so relabelling either breaks
the signature, and a companion made for one record type cannot be offered for the other.

### 3.2 Canonical base64url

`pq_signature`, and the pinned post-quantum public key, use the same strict rule as every signature and key decode
since verifier 1.4.3:

1. Only the characters `A-Z a-z 0-9 - _`. No padding, whitespace or line breaks; the standard alphabet's `+` and `/`
   are refused (`not base64url`).
2. A length of 1 modulo 4 encodes no whole byte and is refused (`not base64url`).
3. When the byte count is not a multiple of three, the final character carries unused low bits (4 bits at length 2
   mod 4, 2 bits at length 3 mod 4). They MUST be zero (`non-canonical base64url`).

So every signature and key has exactly one accepted spelling. A 3309-byte ML-DSA-65 signature is 4412 characters and
a 4627-byte ML-DSA-87 signature 6170 characters (length 2 mod 4, so its last character carries four unused bits);
a 1952-byte ML-DSA-65 key is 2603 characters and a 2592-byte ML-DSA-87 key 3456.

## 4. Algorithms

| `pq_algorithm` | Standard | Key id prefix | Public key | Signature | NIST category |
|---|---|---|---|---|---|
| `ML-DSA-65` | FIPS 204 | `aqta-pqr-` | 1952 bytes | 3309 bytes | 3 |
| `ML-DSA-87` | FIPS 204 | `aqta-pqr87-` | 2592 bytes | 4627 bytes | 5 |

`SLH-DSA-SHA2-128s` (FIPS 205, key id prefix `aqta-pqrh-`) is reserved for a later revision. Verifiers at 1.5.0 do
not implement it and refuse a companion naming it (`unsupported pq_algorithm`); they never fall back to the Ed25519
result.

**The algorithm is declared, never guessed.** The relying party pins a post-quantum key **for one algorithm** (CLI
`--pq-algorithm`, required whenever a post-quantum key or companion is given; there is **no default**, because an
issuer's current algorithm changes over time and a stale default would silently mismatch); the companion declares its algorithm in `pq_algorithm`, which is also inside
the signed bytes. The two MUST be equal. The pinned key's length and the signature's length are then checked
against the declared algorithm's table entry. A length is never used to choose an algorithm: an ML-DSA-65 signature
declared as ML-DSA-87 fails on its length, an ML-DSA-87 key pinned as ML-DSA-65 fails on its length, and an ML-DSA-44
key or signature presented as either fails the same way. A future scheme is added as a new `pq_algorithm` value with
its own key id prefix and exact lengths; the record formats and this companion's members do not change.

## 5. Key ids

    pq_key_id = prefix(pq_algorithm) || lowercase hex of SHA-256(raw public key bytes), first 16 characters

For ML-DSA-65 the prefix is `aqta-pqr-`; for ML-DSA-87 it is `aqta-pqr87-`. Seal publishes its current key at
`https://api.aqta.ai/v1/attestation/pq-record-public-key` and every key with its validity window at
`https://api.aqta.ai/v1/attestation/pq-record-keys`: on 4 December 2026 the current key was ML-DSA-87
`aqta-pqr87-1a0647797db0ee4a`, and ML-DSA-65 `aqta-pqr-724aa6a92bb28f9e` was retired at 2026-12-03T23:06:10Z
(companions it signed before then stay verifiable under it). `test-vectors/pq-record/published-keys.json` is a copy
for the key id tests; pin from the endpoint. The raw public key is
the FIPS 204 `pk` encoding (`rho || t1`), 1952 or 2592 bytes. The verifier computes the id from the **pinned** key
and compares it with `pq_key_id` exactly, case included. The key id names a key; it is not a trust anchor, and a
companion that names the pinned key id but was signed by another key fails on its signature.

The prefixes are distinct from the Ed25519 issuer key id (`aqta-att-`) and from the public log head key, so a key
pinned for one role is never silently accepted for another.

## 6. Verification: AND, never OR

Inputs: the record; the companion or none; the pinned Ed25519 key; the pinned post-quantum key and the algorithm it
is pinned for (no default: with a companion present and no pinned algorithm the result is INVALID,
`no pinned post-quantum algorithm`); the receipt profile (default `ATTESTATION-v1`); and whether classical records
are allowed (default no). The receipt profile and the algorithm are named by the caller; nothing is inferred from
the shape of either record.

1. If the named receipt profile or the pinned algorithm is not one this profile defines, or the record is not a JSON
   object: INVALID, both statuses `not_checked`.
2. Ed25519: verify the record under its profile (ATTESTATION-v1, or ACTION-v1, strict fields) with the pinned key,
   exactly as without this profile. A missing or empty pinned key is a failure (`no pinned Ed25519 key`).
3. Post-quantum, in this order, first failure wins. No companion means **absent**. Otherwise: the companion MUST be an
   object with exactly the six members, all strings; `v` MUST be `pq-record-1`; `pq_algorithm` MUST be defined here
   and MUST equal the pinned algorithm; `receipt_profile` MUST equal the named one; the pinned key MUST be present,
   canonical base64url and of the algorithm's exact length; `pq_signature` MUST be canonical base64url of the
   algorithm's exact length; `pq_key_id` MUST equal the pinned key's id; `receipt_sha256` MUST be 64 lowercase hex
   and equal the record's digest; the signature MUST verify over M under the pinned key.
4. Verdict:
   - `QUANTUM_READY` only if 2 and 3 both succeed;
   - `CLASSICAL_ONLY` if 2 succeeds, the companion is absent, and the caller explicitly allowed classical records;
   - `INVALID` otherwise. A missing companion is INVALID by default, never a pass. A valid post-quantum signature
     never rescues a failed Ed25519 one, and the reverse.

The result reports the Ed25519 status (`valid`, `invalid`, `not_checked`) and the post-quantum status (`valid`,
`invalid`, `absent`, `not_checked`) separately, with one reason, prefixed `Ed25519: ` or `post-quantum: `. When both
fail, the Ed25519 reason is reported. Reason strings are listed in the conformance vectors and both reference
implementations return them byte for byte.

Refusals are records like any other: a BLOCKED or SUPPRESSED decision gets the same companion as an ALLOWED one.

### 6.1 Command line

    aqta-verify-receipt record.json --profile pq-record --key <ed25519 key> --pq-key <ML-DSA key>
        --pq-sidecar companion.json --pq-algorithm ML-DSA-87|ML-DSA-65
        [--receipt-profile ATTESTATION-v1|ACTION-v1] [--require-pq | --allow-classical] [--json | -q]

`--require-pq` states the default explicitly (a missing companion is INVALID); `--allow-classical` makes a missing
companion `CLASSICAL_ONLY`; the two cannot be combined. `--pq-key` or `--pq-sidecar` without `--pq-algorithm` is a usage error (exit 2). Exit codes: 0 QUANTUM_READY, 1 INVALID, 3 CLASSICAL_ONLY,
2 usage or I/O (including a companion file that is not UTF-8 JSON or repeats a member name). `--pretty` is not
offered for this profile in 1.5.0.

Every flag above other than `--profile` and `--key` is refused (exit 2) without `--profile pq-record`, so a command
line that worked under 1.4.x behaves identically under 1.5.0.

The human line never prints record-controlled text raw: C0 and C1 controls, DEL, unpaired surrogates, the
bidirectional formatting characters and the line and paragraph separators become `?` (and anything outside printable
ASCII with `--ascii`). `--json` escapes the same characters, so both CLIs emit byte-identical lines.

## 7. What a pass means, and what it does not

`QUANTUM_READY` means: the record verified under its profile against the Ed25519 key you pinned, **and** a companion
declaring the algorithm you pinned, under the key you pinned, signs exactly this record (these canonical bytes,
this Ed25519 signature) and this record type, with domain separation. Both checks are offline.

It does not mean:

- that the Ed25519 check can be skipped. The companion is a second, independent signature over the same record;
  dual verification means both must pass.
- that the record's content is true, that a payment settled, that a person intended the action, or that a reviewer
  accepted it. A signature proves who signed which bytes.
- anything about **when** the companion was made. A companion created after Ed25519 is broken proves nothing about
  when the record was made; only a companion that demonstrably existed earlier (for example, a record already
  included in a signed and witnessed log head) does. This profile checks signatures and bindings, not time.
- that the key you pinned is the issuer's. Pin it once, from more than one channel; keys are distributed over TLS
  today, which is not post-quantum.
- post-quantum protection for records issued before the issuer turned companions on. Those have none, and under this
  profile they are INVALID, or `CLASSICAL_ONLY` with `--allow-classical`.

| Part | Primitive | Designed to resist a quantum adversary? |
|---|---|---|
| Record signature | Ed25519 | No |
| Companion signature | ML-DSA-65 (category 3) or ML-DSA-87 (category 5) | Yes, under module-lattice assumptions |
| Record digest in the companion | SHA-256 | Yes, at the generic quantum bounds for a 256-bit hash |
| Distribution of the pinned keys | TLS today | No |

## 8. Reference implementations and vectors

TypeScript: `packages/verify-receipt/src/pq-record.ts`, using `@noble/post-quantum` 0.7.1 (pinned exactly; ESM-only,
so the profile needs Node 20.19 or later and fails closed on older Node). Python:
`packages/verify-receipt-py/src/aqta_verify_receipt/pq_record.py`, using pyca/cryptography (48.0.0 or later; 47.0.0
added ML-DSA but some of its wheels cannot load ML-DSA keys). Neither implements lattice arithmetic. Both libraries are checked against the NIST ACVP
ML-DSA sigVer vectors for the external, pure interface (`test-vectors/pq-record/acvp/`, 30 cases), and the TypeScript
suite also checks every companion with OpenSSL through `node:crypto` where the runtime provides ML-DSA.

`scripts/make-pq-record-vectors.py` writes the vectors from the existing ATTESTATION-v1 and ACTION-v1 conformance
records, unchanged, with test keys derived from public seed labels (`keys.json`). Given the issuer's own module it
makes the ML-DSA-65 companions with the issuer's code and asserts byte equality of digest and message.
`scripts/pq-record-interop-sweep.mjs` requires both implementations to return the same verdict, statuses and reason
on every vector and on derived probes, no probe that changes a bound member, a pin or an option may stay
QUANTUM_READY, and both CLIs must give the same exit code and byte-identical output.

## 9. Related work

Per-record post-quantum signatures on agent and AI evidence are published elsewhere, among them Rubric Protocol
(ML-DSA-65 per action), Asqav (ML-DSA-65 in COSE_Sign1 for SCITT), draft-rotzin-spice-afir-profile-00 and
arXiv 2512.00110. Composite ML-DSA with Ed25519 is specified in the IETF LAMPS composite signature drafts; this
profile pairs the same families as two separate signatures and does not implement or claim conformance to those
drafts. Nothing here is claimed as new; the choices are stated so they can be checked.
