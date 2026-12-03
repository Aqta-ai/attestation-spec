# Seal Attestation Receipt Format, Version 1

**Status:** Stable wire format v1.0. Editorial revisions do not change on-the-wire bytes.
**Version:** 1.0
**Last updated:** 2026-04-26
**Last reviewed:** 2026-07-21
**Reference issuer:** [examples/reference-issuer.py](../examples/reference-issuer.py)
**Reference verifiers:** [`aqta-verify-receipt`](https://pypi.org/project/aqta-verify-receipt/) on PyPI and npm (pinning required by default; check the registries for the current version rather than quoting one from this document).

---

## 1. Purpose

This document specifies the on-the-wire format of **enforcement attestation
receipts** produced by an AI enforcement gateway when it decides whether and
how a large-language-model call is permitted. A receipt binds the gateway's
enforcement decision to a specific request under a published public key. Any
third party holding the public key can verify a receipt **without trusting the
issuing gateway's servers**.

The format is intended as a lowest-common-denominator interchange format for
audit-evidence pipelines, for example under DORA, bank model-risk guidance such
as SR 11-7, or the EU AI Act, where the enforcement decision has to be checkable
by a third party rather than taken on trust from a post-hoc log. None of those
frameworks prescribes this format.

## 2. Scope

This specification covers:

1. The canonical JSON structure of a receipt.
2. The canonical byte serialisation used for signing.
3. The Ed25519 signature construction.
4. The base64url encoding of the signature and public key.
5. Receipt-level verification by a third-party verifier.

It does not cover:

- Chaining of receipts into a tamper-evident log. That is a separate
  extension under development; see §9.
- Zero-knowledge proofs over receipts. A companion specification for the
  Schnorr and Groth16 extensions is planned.
- Transport (HTTP, Kafka, S3 export). Receipts are transport-agnostic.

## 3. Terminology

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" in this
document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

- **Issuer.** The enforcement gateway that produces a receipt.
- **Subject.** The organisation (`org_id`) on whose behalf enforcement ran.
- **Verifier.** Any party that checks a receipt's signature against the
  issuer's published public key.

## 4. Receipt Structure

A receipt is a single JSON object with exactly the following top-level fields:

| Field                | Type    | Required | Description |
|----------------------|---------|----------|-------------|
| `v`                  | integer | yes      | Receipt format version. MUST be `1` for this specification. |
| `attestation_id`     | string  | yes      | UUID v4, unique per receipt. |
| `trace_id`           | string  | yes      | Issuer-assigned identifier for the underlying LLM call. |
| `org_id`             | string  | yes      | Identifier of the subject organisation. |
| `request_hash`       | string  | yes      | SHA-256 hex digest of the canonicalised request body. 64 lowercase hex chars. |
| `model`              | string  | yes      | Provider-qualified model identifier, e.g. `gpt-4o`, `claude-3-5-sonnet`. |
| `outcome`            | string  | yes      | One of the values listed in §5. |
| `policy_applied`     | array   | yes      | Sorted JSON array of policy identifier strings, e.g. `["budget_guard","loop_guard"]`. Identifiers MAY contain any Unicode characters. The array MUST be sorted by UTF-16 code unit, as for object keys in section 5; this is the normative order, and it differs from code-point order once characters outside the Basic Multilingual Plane appear. |
| `cost_prevented_eur` | number  | yes      | Issuer accounting estimate of spend avoided by a BLOCKED or SUPPRESSED outcome, in EUR. Non-negative, 6 digits of precision. MUST be `0` when not computed. Covered by the signature for wire stability; not an audit finding and not evidence of savings for a third party. |
| `timestamp`          | string  | yes      | ISO 8601 datetime with explicit timezone offset (`Z` for UTC). |
| `public_key`         | string  | yes      | Base64url-encoded raw 32-byte Ed25519 public key of the issuer (no padding). |
| `signature`          | string  | yes      | Base64url-encoded 64-byte Ed25519 signature (no padding). Omitted from the canonical payload (§6). |

Receipts MUST NOT contain any additional top-level fields in v1. Verifiers
MUST reject receipts containing unknown top-level fields.

## 5. Outcome Values

`outcome` MUST be one of:

| Value        | Meaning |
|--------------|---------|
| `ALLOWED`    | Enforcement passed all policies; request proceeded to the provider. |
| `BLOCKED`    | Enforcement blocked the request before invoking the provider. |
| `SUPPRESSED` | Enforcement detected a runaway condition (e.g. loop) and suppressed the call. |
| `PASSED`     | Synonym of `ALLOWED` retained for backward compatibility; new issuers SHOULD emit `ALLOWED`. |

## 6. Canonical Payload and Signing

The canonical payload is produced by:

1. Removing the `signature` field (if present).
2. Serialising the remaining fields to JSON with:
   - All object keys sorted lexicographically by UTF-16 code unit (RFC 8785
     section 3.2.3), the order JavaScript's default string sort produces.
     Sorting by Unicode code point disagrees for member names above the
     Basic Multilingual Plane and MUST NOT be used.
   - No whitespace between tokens (`","` and `":"` separators).
   - UTF-8 encoding of the resulting string to bytes.
   - Non-ASCII characters emitted literally as UTF-8, never as `\uXXXX`
     escapes (see §6.1).
3. **Number canonicalisation:** integer-valued numbers MUST serialise without
   a decimal point or trailing zeros. Issuers that internally represent a
   numeric field as a float MUST coerce integer-valued floats to an integer
   representation before serialising. This ensures the canonical bytes are
   identical across Python (where `json.dumps(0.0)` yields `"0.0"` by
   default) and JavaScript (where `JSON.stringify(0)` yields `"0"`). The
   reference issuer in `examples/reference-issuer.py` performs this coercion.
4. **Non-integer number canonicalisation:** non-integer numbers MUST be
   serialised using the ECMA-262 `Number::toString` algorithm, as required by
   RFC 8785 section 3.2.2.3. Python's default `repr` for floats disagrees with
   it across `0 < |x| < 1e-4`, which §4 permits for `cost_prevented_eur`: the
   value `0.00001` serialises as `1e-05` under Python and as `0.00001` under
   ECMA-262, producing different canonical bytes and therefore a signature one
   implementation accepts and the other rejects.

   This is not hypothetical. It shipped: the reference issuer minted receipts
   that one published verifier rejected, and the defect was invisible until an
   adversarial cross-implementation sweep. Both reference verifiers implement
   the ECMA-262 rule. **An implementation that follows §4 and §6 without this
   clause will reproduce that defect**, which is why it is stated normatively
   here rather than left to the reference code.

### 6.1 String canonicalisation

Strings MUST be serialised as literal UTF-8. Escaping non-ASCII characters as
`\uXXXX` produces different canonical bytes and MUST NOT be done, only the
escapes required by RFC 8259 (quote, backslash, control characters) are
permitted.

This rule exists because the two mainstream JSON serialisers disagree by
default. Python's `json.dumps` escapes non-ASCII unless `ensure_ascii=False`
is passed; JavaScript's `JSON.stringify` never escapes it. An issuer that
takes the Python default signs `"Größe"` where a JavaScript verifier
reconstructs `"Größe"`, and the signature fails across implementations while
appearing valid within Python. Issuers and verifiers MUST both emit literal
UTF-8.

Expressed in Python (reference implementation):

```python
# Coerce integer-valued floats to int before canonicalisation
cost = round(cost_prevented_eur, 6)
if cost == int(cost):
    cost = int(cost)

# ensure_ascii=False is required by 6.1, the default breaks cross-language verification
canonical = json.dumps(
    payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
).encode("utf-8")
```

Expressed in JavaScript (reference):

```js
// JavaScript's JSON.stringify already canonicalises integer numbers to "0",
// and values like 0.5 to "0.5". The verifier re-sorts keys to match.
const canonical = new TextEncoder().encode(
  JSON.stringify(payload, Object.keys(payload).sort())
);
```

The signature is the Ed25519 signature (RFC 8032) of the canonical bytes
using the issuer's private key. The resulting 64-byte signature is
base64url-encoded without padding and placed in the `signature` field.

**Strict base64url**, wherever this specification or a profile built on it
uses the term, means the RFC 4648 section 5 alphabet (`^[A-Za-z0-9_-]+$`), no
padding, no other character (no line feed), and the **canonical** encoding of
the bytes: the unused low bits of the final character MUST be zero (RFC 4648
section 3.5), and a length of 1 modulo 4 is never valid. An 86-character
signature has four such bits and a 43-character public key two; a decoder
that ignores them accepts up to 16 spellings of one signature. A verifier MUST
reject a non-canonical spelling as it rejects padding or the standard
alphabet, so every signature and key has exactly one accepted spelling. An
issuer that encodes with a standard base64url encoder and strips the padding
always produces the canonical spelling. (Added in reference verifier 1.4.3;
no honest issuer's output changes, so the record version does not.)

Interoperability of this rule is verified by
[`scripts/make-interop-fixture.mjs`](../scripts/make-interop-fixture.mjs)
which produces a receipt from the Python issuer and verifies it through the
TypeScript verifier. Any specification change that breaks that script MUST
bump the receipt `v` version.

## 7. Verification

Pinned verification answers "did this issuer sign this receipt?", not
merely "is this receipt internally consistent?". A receipt embeds its own
`public_key`; verifying against that embedded key alone only proves someone
who held some key signed it. Anyone can self-sign a forged receipt.

A verifier performing receipt verification MUST:

1. Obtain the issuer's trusted public key **out of band** and pin it (config,
   KMS, secret store, or a published key list the verifier controls). The
   reference Seal issuer publishes its public key at
   `https://api.aqta.ai/v1/attestation/public-key` (a JSON object with
   `public_key` and `key_id`; the raw key is mirrored at
   `https://app.aqta.ai/security/pubkey.txt`). Fetching the key is for
   first-time setup or documented rotation only; a verify loop MUST NOT
   re-fetch the key on every check.
2. Confirm that the `public_key` field in the receipt matches the pinned
   trusted public key byte for byte. Reject on mismatch.
3. Decode the `signature` field from strict base64url (§6) to 64 bytes.
4. Compute the canonical payload bytes (§6).
5. Verify the Ed25519 signature against the canonical payload using the
   pinned public key. A constant-time verification routine MUST be used.
6. Reject the receipt if any of the above steps fail.

A verifier MAY offer an **integrity-only** mode that checks the signature
against the embedded `public_key` without a pin (useful for debugging). That
mode MUST NOT be the default, and a successful integrity-only check MUST be
labelled as untrusted (for example `keySource: "untrusted"`). The reference
verifiers (`aqta-verify-receipt`) require a pinned key unless the
caller explicitly opts into integrity-only.

Verifiers SHOULD also perform the following semantic checks, though they are
outside the cryptographic verification contract:

- `v` equals `1`.
- `outcome` is one of the values listed in §5.
- `request_hash` is 64 lowercase hex characters.
- `policy_applied` is sorted.
- `timestamp` is a well-formed ISO 8601 datetime within a reasonable clock
  skew of the current time if the receipt is being verified live.

Each format rule above matches the whole value, and its digits are the ASCII
digits `0` to `9`. A value with anything before or after the pattern, a
trailing line feed included, or with a decimal digit from another script, such
as fullwidth `２` or Arabic-Indic `٢`, does not conform. Regular expression
engines differ on both points by default: in Python `$` also matches just
before a final line feed and `\d` matches any Unicode decimal digit, while in
JavaScript neither does, so an implementation that relies on its engine's
defaults can accept a value that another implementation rejects.

## 8. Example

Canonical payload (pretty-printed for documentation; actual signing uses the
compact canonical form of §6):

```json
{
  "v": 1,
  "attestation_id": "a3f2b1c4-9d87-4e6f-b012-34567890abcd",
  "trace_id": "trace-2026-04-23-abc123",
  "org_id": "org-acme-bank",
  "request_hash": "8f3a7e2b9c4d5f6a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a",
  "model": "gpt-4o",
  "outcome": "ALLOWED",
  "policy_applied": ["budget_guard", "loop_guard"],
  "cost_prevented_eur": 0,
  "timestamp": "2026-04-23T10:15:30.123456+00:00",
  "public_key": "UPfopwYcG6sZ03Z9htWmLQE0lHRGWnBNV2c_QiukxJ0"
}
```

Signed receipt (same payload with signature appended):

```json
{
  "v": 1,
  "attestation_id": "a3f2b1c4-9d87-4e6f-b012-34567890abcd",
  "trace_id": "trace-2026-04-23-abc123",
  "org_id": "org-acme-bank",
  "request_hash": "8f3a7e2b9c4d5f6a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a",
  "model": "gpt-4o",
  "outcome": "ALLOWED",
  "policy_applied": ["budget_guard", "loop_guard"],
  "cost_prevented_eur": 0,
  "timestamp": "2026-04-23T10:15:30.123456+00:00",
  "public_key": "UPfopwYcG6sZ03Z9htWmLQE0lHRGWnBNV2c_QiukxJ0",
  "signature": "<64-byte Ed25519 sig, base64url, no padding>"
}
```

## 9. Non-Goals and Future Extensions

- **Receipt chaining.** v1 receipts are independent, signed individually.
  A v2 extension will add `prev_attestation_id` and a chained hash so any
  modification of a historical receipt is detectable. Implementers SHOULD
  design their storage layer with this in mind.
- **Zero-knowledge extensions.** A separate specification is planned to cover
  attaching a Schnorr (BN254 G1) proof of knowledge of the enforcement
  decision or a Groth16 proof that the decision was taken over a hidden input.
- **Selective disclosure.** A future extension may allow redacting fields
  while preserving signature validity, via a hash-committed substructure.

## 10. Security Considerations

- **Private-key storage.** The issuer's private key MUST be held in a secure
  environment, such as a managed secret store, an HSM or an enclave. The
  reference issuer in this repository is for vectors and interop only and holds
  no production key. Compromise of the private key invalidates every
  subsequent receipt.
- **Clock skew.** `timestamp` is self-attested by the issuer. Verifiers
  concerned with freshness MUST cross-reference against a trusted time
  source.
- **Replay.** Receipts are intentionally self-contained and replay-safe for
  their specific `(attestation_id, trace_id)`. Consumers SHOULD deduplicate
  on `attestation_id` when ingesting receipt streams.
- **Public-key rotation.** Issuers MAY rotate their public key. Rotation
  publishes a new key file and MUST preserve prior keys for verification of
  historical receipts. A key history file format is under development.

## 11. Reference Implementations

| Language | Package | Source |
|----------|---------|--------|
| Python (verify) | `aqta-verify-receipt` (PyPI) | [packages/verify-receipt-py](../packages/verify-receipt-py) |
| TypeScript / Node (verify) | `aqta-verify-receipt` (npm; see registry for latest) | [packages/verify-receipt](../packages/verify-receipt) |
| Python (minimal reference issuer) | stand-alone example | [examples/reference-issuer.py](../examples/reference-issuer.py) |

A production issuer additionally protects the private signing key (see §10),
enforces policy before signing, and persists receipts to a tamper-evident
log. The [Seal](https://app.aqta.ai) managed service
is the canonical production issuer; the stand-alone reference issuer in
this repository covers only the format requirements of §4 to §6.

All reference implementations are licensed under Apache 2.0.

## 12. Post-Quantum Migration

ATTESTATION-v1 is **not** post-quantum secure. This section documents the
migration plan rather than the current state, so implementers and auditors
can size the residual risk.

### 12.1 What survives a CRQC

A cryptographically-relevant quantum computer (CRQC) capable of running
Shor's algorithm at scale breaks every elliptic-curve-based primitive in
this specification:

- **Ed25519** signatures (§6) become forgeable. An attacker who has captured
  any historical issuer public key can produce signatures that verify
  against it.
- **Schnorr proofs on BN254 G1** and **Groth16 proofs on BN254 alt_bn128**
  (referenced in §9 as out-of-band extensions) lose soundness for the same
  reason.

The following primitives remain second-preimage- and collision-resistant
against quantum attacks at a reduced but still tractable security level
(Grover's algorithm halves the effective bit length):

- **SHA-256** canonical-payload digest (§6) retains ~128-bit second-preimage
  security. The receipt-chain hash defined in v2 (§9) inherits this
  property.
- **AES-256** (used by issuers for at-rest receipt storage; not part of the
  wire format) retains ~128-bit security.

A receipt **chain** based on SHA-256 therefore preserves historical
integrity even after CRQCs arrive: tampering with any past receipt still
breaks every later chain hash, regardless of signature forgery capability.

### 12.2 v2 migration target

ATTESTATION-v2 will introduce a **hybrid signing** scheme that produces
two signatures over the canonical payload of §6:

1. **Classical signature**: Ed25519 (RFC 8032), preserved unchanged so
   v1-era verifiers continue to accept v2 receipts as long as they ignore
   the additional field per the strict-mode escape hatch in §7.
2. **Post-quantum signature**: ML-DSA-65 (NIST FIPS 204, formerly
   CRYSTALS-Dilithium). Signature length ~3.3 KB, public key ~2 KB.

A v2 receipt is considered valid iff **both** signatures verify. This
hybrid approach matches NIST SP 800-208 transition guidance and the
recommendations of the IETF PQUIP working group.

The choice of ML-DSA over alternatives:

- **ML-DSA-65** (NIST FIPS 204): Lattice-based, NIST primary signature
  standard since 2024-08, ~3.3 KB signature. Selected.
- **SLH-DSA** (NIST FIPS 205, formerly SPHINCS+): Hash-based, conservative
  but produces ~30 KB signatures. Reserved as a defence-in-depth hedge if
  ML-DSA is later weakened.
- **Falcon-512**: Smaller signatures (~700 B), but known floating-point
  side-channel issues complicate constant-time implementation. Rejected for
  v2.

### 12.2.1 Detached companions before v2 (draft, December 2026)

[PQ-RECORD-v1](./PQ-RECORD-v1.md) (DRAFT) adds an ML-DSA-65 or ML-DSA-87
signature to a v1 receipt without changing it: a detached companion signs
SHA-256 of the receipt's canonical JSON, Ed25519 signature included. Under
the opt-in `pq-record` profile (verifier 1.5.0) a receipt passes only when
both signatures verify. Without that profile nothing in this specification
changes.

### 12.3 Timeline criteria

Migration to ATTESTATION-v2 is gated on, in order:

1. **NIST FIPS 204 reaches "approved for federal use" status** in NIST
   SP 800-208 transition guidance. *(Already met as of 2024-08.)*
2. **A reference ML-DSA implementation exists in both Python and JavaScript**
   under permissive licences and has been independently audited. *(In
   progress; `pq-crystals/dilithium` and `nokia/oqs-provider` are tracked.)*
3. **At least one customer regulatory framework cites post-quantum
   readiness as a procurement requirement.** *(Not yet observed; ANSSI and
   BSI guidance for 2026-2030 is the trigger expected to flip this.)*

When all three are met, Seal commits to publishing ATTESTATION-v2 with
hybrid signing within 90 days, and to running the issuer in dual-sign mode
for the entire active retention window of any customer regulated under
DORA, MiFID II, or EU AI Act long-retention obligations.

### 12.4 Threat model today

For any deployment using ATTESTATION-v1, the residual risk is:

- **No risk to receipt confidentiality from a quantum adversary.** v1 receipts
  contain no plaintext prompt or response data. There is nothing for a quantum
  attacker to decrypt later.
- **A separate, present-day limit worth stating here.** `request_hash` is an
  unsalted SHA-256 over content that is frequently low entropy: a short prompt,
  or a small argument object. It **binds** that content; it does not **conceal**
  it. A party who can guess the input can confirm the guess today, with no
  quantum computer involved. An issuer that needs confidentiality against
  guessing, rather than integrity, must salt or commit differently. This is a
  property of hashing, not a defect in the format, but it should not be left for
  a reader to infer from "contains no plaintext".
- **Forgery risk in 2030+.** A CRQC available in the 2030s could forge
  receipts that appear to come from an issuer key that was active before
  migration. Audit-log retention requirements of 5 to 10 years (DORA, MiFID II)
  intersect this window. Issuers with such retention obligations SHOULD
  begin hybrid-signing well before NIST estimates suggest a CRQC is
  imminent, typically interpreted as 5 years' lead time.
- **Chain integrity preserved.** Per §12.1, the SHA-256 receipt chain
  remains a quantum-resilient tamper-evidence anchor. Auditors verifying
  pre-migration receipts after a CRQC arrives can still rely on chain
  integrity to bound the set of possibly-forged receipts to those signed
  with a known-compromised key.

## 13. Change Log

- **Clarification (2026-12-05).** `v` is a JSON number, and JSON has one number
  type: `1.0` and `1e0` are the number 1 and canonicalise to `1` under §6(3), so
  they carry the same signed bytes as `1` and a verifier accepts them. Booleans,
  strings and every other value remain unsupported. The Python reference
  verifier refused `1.0` until `aqta-verify-receipt` 1.4.4 while the TypeScript
  one accepted it. No wire-format change.
- **Editorial (2026-10-02).** §1 no longer reads as though the frameworks it
  names require cryptographic proof. §7 says "pinned verification". §10 and
  §11 describe key storage without naming a specific cloud service or
  implying that every production issuer uses an enclave. No wire-format change.
- **Clarification (2026-09-29).** §7 states that the format checks match the
  whole value with ASCII digits. The Python reference verifier accepted a
  trailing line feed and non-ASCII digits until `aqta-verify-receipt` 1.2.7.
  No wire-format change.
- **Errata (2026-08-24).** Three corrections, none of which change the wire
  format or invalidate any issued receipt:
  - §6 now states the **non-integer number rule normatively** (ECMA-262
    `Number::toString`, RFC 8785 §3.2.2.3). Both reference verifiers already
    implemented it; the specification did not say so, so an independent
    implementation following §4 and §6 would have reproduced the
    cross-implementation divergence that shipped in verifier 1.0.8.
  - §8's examples no longer show a real public key. They previously showed the
    issuer key retired on 9 August 2026, and a specification example is exactly
    where an implementer copies a pin from. The example key is now derived from
    the published seed `sha256("attestation-spec/example-key-not-for-pinning")`,
    so it has a valid Ed25519 shape, can be regenerated by anyone, and is
    self-evidently not a production key. Fetch the authoritative key from the
    published key endpoint; never from a document.
  - Removed version pins on the reference verifiers (`v1.0.4+`). Registry
    versions move and a frozen document should not chase them.

- **Editorial (2026-07-21):** Product name **Seal** on public surfaces. §7 now requires out-of-band key pinning for counsel-grade
  verification; integrity-only (embedded key) is optional, non-default, and
  must be labelled untrusted. Aligns the spec with reference verifiers
  v1.0.4+. Clarified `cost_prevented_eur` as issuer accounting (use `0` when
  not computed; not a third-party savings claim). No wire-format change.
- **Editorial (2026-07-20):** Replaced "governance gateway"
  wording with "enforcement gateway". Clarified stable wire-format status.
  No wire-format change.
- **v1.0.1 (2026-04-26):** Added §12 (Post-Quantum Migration) documenting
  the v2 hybrid-signing target (ML-DSA-65 + Ed25519). No wire-format
  changes; existing v1.0 receipts and verifiers remain conformant.
- **v1.0 (2026-04-23):** Initial public specification.

---

This specification is published under [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/).
The reference code is licensed under [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0).
