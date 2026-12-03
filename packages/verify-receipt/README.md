<p align="center">
  <img src="https://aqta.ai/brand/seal-mark-512.png" alt="Seal" width="96" height="96" />
</p>

# aqta-verify-receipt

[![npm](https://img.shields.io/npm/v/aqta-verify-receipt.svg)](https://www.npmjs.com/package/aqta-verify-receipt)
[![PyPI](https://img.shields.io/pypi/v/aqta-verify-receipt.svg)](https://pypi.org/project/aqta-verify-receipt/)
[![Licence](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)

**Check what an AI was allowed to do, without trusting the company that ran it.**

Seal signs each AI decision that passes through it, at the moment it happens: model calls and agent actions, refusals included. This package checks those signed records on your own machine. No account, no call to Aqta. Change one field and the check fails.

## Try it in 10 seconds

```bash
curl -sO https://app.aqta.ai/samples/sample-receipt.json
npx aqta-verify-receipt sample-receipt.json --key 9Y3Eiq6V8QjRDUM5nPqSwKIOPQaoEU4SbagfYFdvWa4
# ✓ valid  ALLOWED  520a…853a94  pinned issuer key
```

Now change `"outcome"` in the file and run it again:

```text
✕ invalid  signature check failed  520a…853a94
```

## Try it in one line

```bash
npx aqta-verify-receipt receipt.json --key <issuer key> --pretty
pipx run aqta-verify-receipt receipt.json --key <issuer key> --pretty
```

`--pretty` prints the compact line, then a card that says what the check proves and what it does not. It never changes the verdict or the exit code. On the sample receipt above:

<img src="https://raw.githubusercontent.com/Aqta-ai/attestation-spec/main/docs/images/verify-receipt-pretty-valid.png" alt="Terminal output of aqta-verify-receipt --pretty on the sample receipt: valid, decision ALLOWED, issuer key pinned" width="600" />

And on a copy with `"outcome"` changed:

<img src="https://raw.githubusercontent.com/Aqta-ai/attestation-spec/main/docs/images/verify-receipt-pretty-invalid.png" alt="Terminal output of aqta-verify-receipt --pretty on the altered receipt: invalid, signature check failed" width="600" />

## Why it exists

- A log is kept by whoever runs the system. A signed record can be checked by anyone else, offline, against a published key.
- Two verifiers, written separately: this one and the Python (PyPI) one. They must return the same verdict on every published test vector.
- In use: [Authority Arena](https://arena.aqta.ai), an open evaluation of 21 AI models, checks all 1,529 of its signed records with this package.

## 30-second check

```bash
npx aqta-verify-receipt receipt.json \
  --key 9Y3Eiq6V8QjRDUM5nPqSwKIOPQaoEU4SbagfYFdvWa4
```

Default output is one compact line (words carry meaning; colour is optional):

```
✓ valid  ALLOWED  2d41…871e94c  pinned issuer key
```

Invalid:

```
✕ invalid  signature mismatch  2d41…871e94c
```

Optional human-readable card (the compact line and exit code are the result;
`--pretty` prints that same line first, so `head -1` still gives it, then the
card, which says what the signature proves and what it does not):

```bash
npx aqta-verify-receipt receipt.json --key <pinned> --pretty
```

```
✓ valid  BLOCKED  0000…000002  pinned issuer key

███████╗███████╗ █████╗ ██╗
██╔════╝██╔════╝██╔══██╗██║
███████╗█████╗  ███████║██║
╚════██║██╔══╝  ██╔══██║██║
███████║███████╗██║  ██║███████╗
╚══════╝╚══════╝╚═╝  ╚═╝╚══════╝
  offline receipt check · by Aqta

.--------------------------------------------------------------------------.
| Seal receipt                                                       VALID |
|--------------------------------------------------------------------------|
| Decision         | BLOCKED                                               |
| Issued           | 2026-04-23T10:15:30.000000+00:00                      |
| Issuer key       | alWz…7oix4E (pinned)                                  |
| Record           | 0000…000002                                           |
| Format           | ATTESTATION-v1                                        |
|--------------------------------------------------------------------------|
| What this proves | seal intact: the issuer signed these exact bytes and  |
|                  | no one has altered them since. Checked offline,       |
|                  | nothing was sent to Aqta.                             |
| What it does not | which model actually ran, that an invoice is genuine, |
|                  | that a payment settled, or that the issuer is honest. |
'--------------------------------------------------------------------------'
```

The header is block letters and the card frame is plain ASCII. When the
terminal is not UTF-8, when `NO_UNICODE` is set, or with `--ascii`, the header
becomes plain ASCII letters and so does every mark. The card fits an 80-column
terminal, carries no colour when piped or under `NO_COLOR`, and never changes
the exit code or the verdict. `scripts/pretty-interop-sweep.mjs` compares it
across both reference CLIs on every vector.

Automation:

```bash
npx aqta-verify-receipt receipt.json --key <pinned> --json
npx aqta-verify-receipt receipt.json --key <pinned> -q; echo $?
```

| Exit | Meaning |
|------|---------|
| `0` | valid |
| `1` | invalid |
| `2` | usage / IO |

Production public key (also at
[`/v1/attestation/public-key`](https://api.aqta.ai/v1/attestation/public-key),
key id `aqta-att-01269bb4b6a7d950`):

```
9Y3Eiq6V8QjRDUM5nPqSwKIOPQaoEU4SbagfYFdvWa4
```

Pin that string; do not re-fetch it inside a verify loop. Keys rotate and
receipts do not: a receipt verifies against the key current when it was
signed, and the permanent key record (with retired keys and their validity
windows) is at
[`app.aqta.ai/security/issuer-keys.txt`](https://app.aqta.ai/security/issuer-keys.txt).

## Install

```bash
npm install aqta-verify-receipt
# or one-shot:
npx aqta-verify-receipt receipt.json --key <pinned>
```

Two runtime deps: `tweetnacl`, `tweetnacl-util`.

## Library

```ts
import { verifyReceipt, fetchPublishedPublicKey } from 'aqta-verify-receipt';

// Once per environment: fetch, then pin somewhere you control.
const trustedPublicKey = await fetchPublishedPublicKey();

const result = verifyReceipt(receipt, { trustedPublicKey });
if (!result.valid) throw new Error(result.reason);
```

### Pin the key

`fetchPublishedPublicKey()` is for first-time setup. Calling it on every
verify collapses trust back to "trust the issuer's server right now".

1. Fetch once.
2. Persist (config, KMS, secret store).
3. Pass `trustedPublicKey` on every call.
4. Rotate only on a documented key-rotation notice.

## CLI

```
aqta-verify-receipt <file|-> --key <base64url> [options]
aqta-verify-receipt <file|-> --integrity-only [options]
```

| Flag | Meaning |
|------|---------|
| `--key` | Pin the issuer key. Required unless `--integrity-only`. |
| `--integrity-only` | Signature vs embedded key only; returns untrusted. Anyone can self-sign. |
| `--no-strict` | Allow unknown top-level fields |
| `--json` | One JSON object on stdout |
| `--pretty` | Optional human-readable card after the compact line |
| `--ascii` | Plain ASCII output: no block letters or Unicode marks |
| `-q` | Silent; exit code only |

`NO_COLOR=1` disables colour and `NO_UNICODE=1` gives plain ASCII output. Meaning never depends on colour alone.

## API

### `verifyReceipt(receipt, options?) → { valid, reason?, keySource? }`

Never throws. **Pinning is required by default.** Without `trustedPublicKey`,
returns `valid: false` unless `allowUntrustedEmbeddedKey: true` (then
`keySource: "untrusted"` on success). Default `strictFields: true` rejects
unknown top-level fields (ATTESTATION-v1 §4).

### `fetchPublishedPublicKey(url?) → Promise<string>`

Default: `https://app.aqta.ai/security/pubkey.txt`. Same material as
`https://api.aqta.ai/v1/attestation/public-key`.

## Test vectors

Conformance suite, covering receipts, agent action records and transparency proofs:
[`test-vectors/`](https://github.com/Aqta-ai/attestation-spec/tree/main/test-vectors).

## Chain profile (draft)

GRANT-v1 and USE-v1 are **draft specifications, not frozen**; their wire
formats may change. `--profile chain` checks a bundle of GRANT-v1 approvals,
USE-v1 records and the ACTION-v1 records they authorised, and returns `PASS`,
`FAIL` or `INCOMPLETE`. Missing evidence is `INCOMPLETE`, never `PASS`, and
without `--approver-keys` an authorised action is `INCOMPLETE`.

```bash
npx aqta-verify-receipt bundle.json --profile chain --key <issuer key> --approver-keys <k1,k2>
```

Exit 0 `PASS`, 1 `FAIL`, 3 `INCOMPLETE`, 2 usage or IO. `--key` is required;
`--integrity-only` and `--no-strict` are refused. Library:
`require('aqta-verify-receipt/dist/chain.js').verifyChain(bundle, { trustedPublicKey, approverKeys })`.
Opt-in only: nothing selects this profile from a record's shape. The two
separately written verifiers, this one and the Python one, must return the
same verdict and reason on every vector in
[`test-vectors/chain/`](https://github.com/Aqta-ai/attestation-spec/tree/main/test-vectors/chain).

## Post-quantum companions: the `pq-record` profile (draft, 1.5.0)

PQ-RECORD-v1 is a **draft specification, not frozen**. A companion is a small
detached JSON record carrying an ML-DSA-65 or ML-DSA-87 signature (FIPS 204,
pure, empty context) over SHA-256 of a receipt's or action record's canonical
JSON, Ed25519 signature included. The record itself is unchanged. Under the
profile both signatures must verify: a valid ML-DSA signature never rescues a
failed Ed25519 check, and a missing companion is `INVALID` unless you pass
`--allow-classical`.

```bash
npx aqta-verify-receipt record.json --profile pq-record --key <Ed25519 key> \
  --pq-key <ML-DSA key> --pq-algorithm ML-DSA-87 --pq-sidecar companion.json \
  --receipt-profile ACTION-v1
```

Exit 0 `QUANTUM_READY`, 1 `INVALID`, 3 `CLASSICAL_ONLY` (only with
`--allow-classical`), 2 usage or IO. `--pq-algorithm` names the algorithm your
key is pinned for (`ML-DSA-87` or `ML-DSA-65`) and is required with `--pq-key`
or `--pq-sidecar`: there is no default, and the algorithm is never inferred.
The companion must declare the same one, and lengths are checked against it.
`--require-pq` states the default for a missing companion explicitly. Seal's
current key (ML-DSA-87 since 3 December 2026) is published at
`https://api.aqta.ai/v1/attestation/pq-record-public-key`, every key with its
validity window at `https://api.aqta.ai/v1/attestation/pq-record-keys`. Without
`--profile pq-record`, every one of these flags is refused and nothing changes
from 1.4.x.

ML-DSA comes from `@noble/post-quantum` 0.7.1, pinned exactly. It is ESM-only,
so this profile needs Node 20.19 or later; on older Node it fails closed and
every other profile keeps working. Library:
`require('aqta-verify-receipt/dist/pq-record.js').verifyPqRecord(record, companion, { trustedPublicKey, trustedPqPublicKey, receiptProfile, pqAlgorithm })`.
Specification: [spec/PQ-RECORD-v1.md](https://github.com/Aqta-ai/attestation-spec/blob/main/spec/PQ-RECORD-v1.md).
Vectors: [`test-vectors/pq-record/`](https://github.com/Aqta-ai/attestation-spec/tree/main/test-vectors/pq-record).

## Transparency proofs

A receipt signature answers what the issuer asserted. It cannot answer whether
that entry is in the issuer's log, or whether the log has only ever grown.
Those are different questions, so they get a different command.

A proof document is not signed, so the root it carries proves nothing on its
own: anyone can build a proof that is arithmetically consistent with a root of
their choosing. The command therefore reports an inclusion proof as valid only
when its root is the root of a signed tree head that verifies under the key you
pinned, at the same tree size, and its leaf is the log entry of the record you
hold (or a leaf hash you supply). A consistency proof needs a signed head for
each end.

```bash
# The head and the proof, fetched together, then checked offline:
curl -sS https://api.aqta.ai/v1/public/transparency/sth > sth.json
curl -sS https://api.aqta.ai/v1/public/transparency/proof/<id> |
  npx -p aqta-verify-receipt aqta-verify-proof - --sth sth.json --key <pinned> --record receipt.json

npx -p aqta-verify-receipt aqta-verify-proof inclusion.json --sth sth.json --key <pinned> --leaf-hash <hex>
npx -p aqta-verify-receipt aqta-verify-proof consistency.json --sth old.json --sth new.json --key <pinned>
npx -p aqta-verify-receipt aqta-verify-proof sth.json --key <pinned>
```

Exit `0` valid, `1` invalid, `2` usage or IO, `3` not authenticated: the
arithmetic holds but no signed head at that size was given, or the leaf is not
bound to a record. Exit 3 is never a pass. Without `--sth` the command still
checks the arithmetic and says which evidence is missing. The log grows between
two requests, so if the head and the proof name different tree sizes, fetch
both again. `--record` derives the leaf for ATTESTATION-v1 receipts (with no
anchor), ACTION-v1, USE-v1 and CHECKPOINT-v1 records; for anything else pass
`--leaf-hash`. The record's own signature is checked by `aqta-verify-receipt`.

RFC 6962 inclusion and consistency verification, plus the signed-tree-head
signature. Written separately in TypeScript and Python rather than ported, and
checked against the transparency vectors in the repository. Adds no dependency:
hashing uses the runtime.

```ts
import { authenticateInclusion } from 'aqta-verify-receipt';

const r = authenticateInclusion(proof, { trustedPublicKey: pinned, heads: [sth], record });
if (r.status !== 'valid') throw new Error(r.reason); // 'invalid' or 'unauthenticated'
```

`verifyInclusionProof` and `verifyConsistencyProof` remain exported; they check
the arithmetic against the roots in the proof document and nothing else.

An inclusion proof establishes that what you were shown is genuinely in the
log. It does not establish that what you were **not** shown is irrelevant.
That is omission, and it is open.

## Scope

A small offline verifier for signed decision records and the log proofs that accompany them. It reads a
record and a key, and reports a verdict. It does not store, send or host records, and it never contacts Aqta.

## Security

Cryptographic issues: see [SECURITY.md](../../SECURITY.md). Prefer
security@aqta.ai over public issues for key or signature bugs.

## Licence

Apache-2.0. Aqta Technologies Limited.

If you implement or cite the ATTESTATION-v1 format itself, credit under
CC-BY-4.0: see the repo [CITATION.cff](https://github.com/Aqta-ai/attestation-spec/blob/main/CITATION.cff).
