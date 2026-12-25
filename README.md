<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/images/attestation-spec-dark.png">
  <img src="./docs/images/attestation-spec-light.png" width="100%" alt="Attestation spec. Signed records of AI agent decisions that anyone can check offline. A signed record with a tick.">
</picture>

# Seal signed decision records

When an AI agent requests a payment, what did the gateway allow or refuse?
Seal records that decision and signs it. Anyone with the record and a trusted
copy of the issuer's public key can check the signature offline.

Start with a sample receipt. Verify it, change its outcome, then run the
verifier again to see the signature check fail.

[5-minute walkthrough](./VERIFY-WALKTHROUGH.md) ·
[What a receipt proves, and what it does not](./WHAT-RECEIPTS-PROVE.md) ·
[Check a receipt in the browser](https://aqta.ai/verify)

[![CI](https://img.shields.io/github/actions/workflow/status/Aqta-ai/attestation-spec/test.yml?branch=main&label=CI)](https://github.com/Aqta-ai/attestation-spec/actions/workflows/test.yml)
[![PyPI](https://img.shields.io/pypi/v/aqta-verify-receipt.svg)](https://pypi.org/project/aqta-verify-receipt/)
[![npm](https://img.shields.io/npm/v/aqta-verify-receipt.svg)](https://www.npmjs.com/package/aqta-verify-receipt)
[![Spec CC-BY-4.0](https://img.shields.io/badge/spec-CC--BY--4.0-lightgrey.svg)](./LICENSE-SPEC)
[![Code Apache-2.0](https://img.shields.io/badge/code-Apache--2.0-blue.svg)](./LICENSE)

## Verify a sample receipt

```bash
curl -sO https://app.aqta.ai/samples/sample-receipt.json
npx aqta-verify-receipt sample-receipt.json \
  --key 9Y3Eiq6V8QjRDUM5nPqSwKIOPQaoEU4SbagfYFdvWa4 --pretty
```

```console
✓ valid  ALLOWED  520a…853a94  pinned issuer key
```

The Python verifier takes the same arguments: `pip install aqta-verify-receipt`,
then `aqta-verify-receipt sample-receipt.json --key ...`. The key is required:
the verifier checks a receipt against a key you pin, never one it guesses. The
key above is the current production key, also served at
[`/v1/attestation/public-key`](https://api.aqta.ai/v1/attestation/public-key).

<img src="./docs/images/verify-receipt-pretty-valid.png" alt="Terminal output of aqta-verify-receipt --pretty on the sample receipt: valid, decision ALLOWED, issuer key pinned, with what the check proves and what it does not" width="600" />

### Change the outcome, check again

Change `"outcome"` from `"ALLOWED"` to `"BLOCKED"` and run the same check on
the edited copy. The signature no longer matches and the verifier says so:

```bash
sed 's/"ALLOWED"/"BLOCKED"/' sample-receipt.json > changed.json
npx aqta-verify-receipt changed.json \
  --key 9Y3Eiq6V8QjRDUM5nPqSwKIOPQaoEU4SbagfYFdvWa4 --pretty
```

```console
✕ invalid  signature check failed  520a…853a94
```

<img src="./docs/images/verify-receipt-pretty-invalid.png" alt="Terminal output of aqta-verify-receipt --pretty on the altered receipt: invalid, signature check failed" width="600" />

## Two stable formats

Two record formats in one family, signed by the same key and checked by the
same verifiers. Each records a decision made by the gateway:

| Format | Answers | Fields |
|---|---|---|
| [**ATTESTATION-v1**](./spec/ATTESTATION-v1.md) | What did the gateway decide about this model call? | 12 |
| [**ACTION-v1**](./spec/ACTION-v1.md) | What did the gateway decide about this proposed agent action? | 13 |

`ACTION-v1` covers agent tool actions: a declared tool call authorised or
refused under policy before it runs, bound to the session's registered
intent, with the arguments hashed canonically. A refusal is a record in its
own right. It is a **sibling format, not a new version**: the v1 receipt
envelope is untouched and every existing receipt verifies exactly as before.
Profile selection is always explicit, never guessed from field shape. A public
sample action record, a refused payment, checks the same way:

```bash
curl -sO https://app.aqta.ai/samples/sample-action.json
npx aqta-verify-receipt sample-action.json --profile action-1 \
  --key 9Y3Eiq6V8QjRDUM5nPqSwKIOPQaoEU4SbagfYFdvWa4
# ✓ valid  BLOCKED  05e9…e4942c  pinned issuer key, profile ACTION-v1
```

This repo is the **formats**, two **reference verifiers** (Python and
TypeScript), stand-alone **reference issuers**, and the **test vectors** both
verifiers must agree on. It is not the managed Seal gateway
([app.aqta.ai](https://app.aqta.ai)).

A valid signature proves what the gateway *said*, not what the provider's
compute *did*. Details: [WHAT-RECEIPTS-PROVE.md](./WHAT-RECEIPTS-PROVE.md),
[THREAT-MODEL.md](./THREAT-MODEL.md).

The formats are written up for the IETF as an individual Internet-Draft,
[draft-chueayen-attestation-receipts](https://datatracker.ietf.org/doc/draft-chueayen-attestation-receipts/).
It is a draft, not a standard.

## Draft profiles

These build on the stable formats. Both specifications are **drafts and not
frozen**: their wire formats may change. Each needs an explicit opt-in.

**GRANT-v1, USE-v1 and the `chain` profile.** A GRANT-v1 record is a
designated approver's signed approval for a bounded number of uses of an
action; a USE-v1 record is the boundary's signed statement that one action
consumed use *i* of *N*. The `chain` profile checks a bundle of grants, uses
and the ACTION-v1 records they authorised together, and returns `PASS`,
`FAIL` or `INCOMPLETE`. Missing evidence is `INCOMPLETE`, never `PASS`.

```bash
npx aqta-verify-receipt bundle.json --profile chain --key <issuer key> --approver-keys <k1,k2>
# exit 0 PASS, 1 FAIL, 3 INCOMPLETE, 2 usage or IO
```

Specifications: [spec/GRANT-v1.md](./spec/GRANT-v1.md),
[spec/USE-v1.md](./spec/USE-v1.md). Vectors:
[test-vectors/chain/](./test-vectors/chain/).

**PQ-RECORD-v1 and the `pq-record` profile.** A detached companion carries an
ML-DSA-65 or ML-DSA-87 signature (FIPS 204) over SHA-256 of a receipt's or
action record's canonical JSON, Ed25519 signature included, so the record is
unchanged. Under the profile both signatures must verify; a missing companion
is `INVALID` unless `--allow-classical` is passed. The companion adds to
Ed25519 verification and never replaces it.

```bash
npx aqta-verify-receipt record.json --profile pq-record --key <Ed25519 key> \
  --pq-key <ML-DSA key> --pq-algorithm ML-DSA-87 --pq-sidecar companion.json \
  --receipt-profile ACTION-v1
# exit 0 QUANTUM_READY, 1 INVALID, 3 CLASSICAL_ONLY, 2 usage or IO
```

Specification: [spec/PQ-RECORD-v1.md](./spec/PQ-RECORD-v1.md). Vectors:
[test-vectors/pq-record/](./test-vectors/pq-record/).

## Verify (pin the key)

```bash
pip install aqta-verify-receipt
# or: npm install aqta-verify-receipt
```

```python
from aqta_verify_receipt import verify_receipt, fetch_published_public_key

trusted = fetch_published_public_key()  # once, then pin
result = verify_receipt(receipt, trusted_public_key=trusted)
print(result.valid)
```

From **v1.0.4**, a pinned `trusted_public_key` is required by default.
Verifying against the key embedded in the receipt alone only proves
integrity, not issuer identity. CLI: `--key <pinned>` or `--integrity-only`.

Current production key (also at
[`/v1/attestation/public-key`](https://api.aqta.ai/v1/attestation/public-key)):

```
9Y3Eiq6V8QjRDUM5nPqSwKIOPQaoEU4SbagfYFdvWa4
```

Keys rotate; receipts do not. A receipt verifies against the key that was
current when it was signed. The permanent key record, including retired keys
and their validity windows, is at
[`app.aqta.ai/security/issuer-keys.txt`](https://app.aqta.ai/security/issuer-keys.txt).

## What you'll see

Default output is one compact line. Words carry the verdict; colour is optional.

```console
$ aqta-verify-receipt test-vectors/valid/001-allowed.json --integrity-only
✓ valid  ALLOWED  0000…0001  untrusted embedded key (integrity only)
```

Tampered signature:

```console
$ aqta-verify-receipt test-vectors/invalid/001-tampered-signature.json --integrity-only
✕ invalid  signature mismatch  0000…ffff
```

Exit `0` valid, `1` invalid, `2` usage/IO. `--json` for automation. `--pretty`
prints the compact line and then the card shown above; it never changes the
verdict or the exit code.

`--integrity-only` checks the receipt against the key embedded in it, which
proves internal consistency but not who issued it. Pass `--key` with the
published key above to bind it to the issuer.

## Contents

| Path | What |
|---|---|
| [spec/ATTESTATION-v1.md](./spec/ATTESTATION-v1.md) | Wire format (CC-BY-4.0) |
| [spec/ACTION-v1.md](./spec/ACTION-v1.md) | Agent action records (frozen) |
| [spec/GRANT-v1.md](./spec/GRANT-v1.md), [spec/USE-v1.md](./spec/USE-v1.md) | Approvals, uses and the `chain` profile (DRAFT, not frozen) |
| [spec/PQ-RECORD-v1.md](./spec/PQ-RECORD-v1.md) | ML-DSA companions and the `pq-record` profile (DRAFT, not frozen) |
| [packages/verify-receipt-py](./packages/verify-receipt-py) | Python verifier ([PyPI](https://pypi.org/project/aqta-verify-receipt/)) |
| [packages/verify-receipt](./packages/verify-receipt) | TypeScript verifier ([npm](https://www.npmjs.com/package/aqta-verify-receipt)) |
| [examples/](./examples) | Reference issuer and sample receipt |
| [test-vectors/](./test-vectors) | Known-good and known-bad receipts |
| [CONFORMANCE.md](./CONFORMANCE.md) | Issuer and verifier expectations |
| [RELATIONSHIP-TO-SCITT.md](./RELATIONSHIP-TO-SCITT.md) | Where this sits against RFC 9943, and where it is weaker |

Run the whole suite from a clean checkout. Each block is independent, so you can
paste them one at a time or all together.

```bash
# Python verifier
pip install -e packages/verify-receipt-py
pip install pytest cryptography
pytest packages/verify-receipt-py/tests/ -q

# TypeScript verifier. The build step is required, dist/ is not committed.
(cd packages/verify-receipt && npm ci && npm run build && npm test)

# Cross-implementation check: every test vector, both verifiers, same verdict.
node scripts/make-interop-fixture.mjs
node scripts/transparency-interop-sweep.mjs
node scripts/chain-interop-sweep.mjs
node scripts/pq-record-interop-sweep.mjs
```

## Cross-language pitfalls

The two reference verifiers, TypeScript and Python, must return the same verdict on the same
bytes. These defaults differ between the languages and each one caused a divergence that is now
pinned by a vector:

| Pitfall | What differs | Fixed in |
|---|---|---|
| String ordering | JavaScript sorts by UTF-16 code unit; Python's `sorted()` sorts by code point. They split once a character outside the BMP appears. Sort by `s.encode("utf-16-be", "surrogatepass")` in Python. | [1.2.5](./CHANGELOG.md) |
| Number formatting | Canonical numbers follow ECMA-262 `Number::toString` (RFC 8785), not Python's `repr`. They disagree for `0 < abs(x) < 1e-4`. | [CHANGELOG](./CHANGELOG.md) |
| Invalid UTF-8 | Node's `readFileSync(file, "utf8")` replaces bad bytes with U+FFFD. Decode with a fatal decoder in both. | [1.2.6](./CHANGELOG.md) |
| End anchors | Python's `$` also matches before a final line feed. Use `fullmatch()`. | [1.2.7](./CHANGELOG.md) |
| Digits | Python's `\d` matches any Unicode digit unless `re.ASCII` is set. | [1.2.7](./CHANGELOG.md) |
| Lone surrogates | They have no UTF-8 form: `TextEncoder` writes U+FFFD and Python raises. Refuse them explicitly. | [1.2.7](./CHANGELOG.md) |

Every class has vectors under [`test-vectors/`](./test-vectors/), and the sweeps in
[`scripts/`](./scripts/) (`action-interop-sweep.mjs`, `bytes-interop-sweep.mjs`,
`transparency-interop-sweep.mjs`, `chain-interop-sweep.mjs`, `pq-record-interop-sweep.mjs`, `differential-fuzz.mjs`) run both implementations over them in
CI and fail on any disagreement. If you write a third verifier, run it against the same vectors.

## Attribution

Please credit the authors when you implement, fork, cite, or redistribute.

**Specification** (`spec/`): [CC-BY-4.0](./LICENSE-SPEC). You must give
appropriate credit to **Aqta Technologies Ltd**, link the licence, and note
if you changed the text. Suggested credit line:

> ATTESTATION-v1 by Aqta Technologies Ltd,
> https://github.com/Aqta-ai/attestation-spec
> (CC-BY-4.0)

**Code** (`packages/`, `examples/`, `scripts/`, `test-vectors/`):
[Apache-2.0](./LICENSE). Keep copyright and licence notices when you
redistribute.

Machine-readable citation: [CITATION.cff](./CITATION.cff)
(GitHub → Cite this repository).

ATTESTATION-v1 is adjacent to SCITT/COSE, W3C Verifiable Credentials, and
in-toto/SLSA. It is not a conforming profile of those standards.

## Links

- Browser verifier: https://aqta.ai/verify
- Published key: https://api.aqta.ai/v1/attestation/public-key
- Security: [SECURITY.md](./SECURITY.md)
- Changelog: [CHANGELOG.md](./CHANGELOG.md)
- Contributing: [CONTRIBUTING.md](./CONTRIBUTING.md)
