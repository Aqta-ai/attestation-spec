/**
 * Canonical base64url (1.4.3). Run: `npm run build && node --test dist/b64url.test.js`.
 *
 * The final character of an 86-character signature carries four unused bits
 * and of a 43-character key two. Before 1.4.3 both reference verifiers ignored
 * them, so one genuine signature had up to 16 accepted spellings. The Python
 * suite (tests/test_canonical_b64url.py) asserts the same verdicts and reasons
 * for the same files, and scripts/b64url-interop-sweep.mjs compares the two
 * implementations on every signed field of every vector.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { isCanonicalB64url } from './b64url.js';
import { verifyReceipt } from './index.js';
import { verifySignedTreeHead } from './transparency.js';

const V = join(__dirname, '..', '..', '..', 'test-vectors');
const ATT_KEY = 'alWzEnrA_z9McN9z_MFfQCnH9mVgOwRZ26wrI7oix4E';
const ACT_KEY = 'pOaccW6Csyo1POtxjixPH80oux9--YC1tzzaENT4vQ0';
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const DECODE = 'signature decode error: not base64url';
const load = (rel: string) => JSON.parse(readFileSync(join(V, rel), 'utf8'));

function respellings(v: string): string[] {
  const mask = v.length % 4 === 2 ? 0x0f : 0x03;
  const i = ALPHABET.indexOf(v[v.length - 1]);
  assert.equal(i & mask, 0);
  return Array.from({ length: mask }, (_, m) => v.slice(0, -1) + ALPHABET[i | (m + 1)]);
}

test('canonical values pass and every respelling, odd length and stray character fails', () => {
  const sig = load('valid/001-allowed.json').signature as string;
  assert.ok(isCanonicalB64url(ATT_KEY) && isCanonicalB64url(sig));
  assert.equal(respellings(ATT_KEY).length, 3);
  assert.equal(respellings(sig).length, 15);
  for (const s of [...respellings(ATT_KEY), ...respellings(sig)]) assert.equal(isCanonicalB64url(s), false);
  for (const s of ['', 'A', 'AAAAA', ATT_KEY + '=', ATT_KEY + '\n', 'ab+/', null, 7]) {
    assert.equal(isCanonicalB64url(s), false, String(s));
  }
  for (let n = 1; n < 70; n++) {
    const s = Buffer.from(Array.from({ length: n }, (_, i) => (i * 37 + n) & 0xff)).toString('base64url');
    assert.ok(isCanonicalB64url(s), s);
  }
});

const VECTORS: Array<[string, string, string]> = [
  // file, reason under the pinned key, reason with the embedded key
  ['invalid/024-signature-non-canonical-final-char.json', DECODE, DECODE],
  ['invalid/025-public-key-non-canonical-final-char.json', 'public_key does not match trusted key', DECODE],
  ['action/invalid/024-signature-non-canonical-final-char.json', DECODE, DECODE],
  ['action/invalid/025-public-key-non-canonical-final-char.json', 'public_key does not match trusted key', DECODE],
];

for (const [rel, pinnedReason, embeddedReason] of VECTORS) {
  test(`${rel} is refused pinned and integrity-only`, () => {
    const action = rel.startsWith('action/');
    const profile = action ? { profile: 'ACTION-v1' as const } : {};
    const rec = load(rel);
    const pinned = verifyReceipt(rec, { trustedPublicKey: action ? ACT_KEY : ATT_KEY, ...profile });
    const embedded = verifyReceipt(rec, { allowUntrustedEmbeddedKey: true, ...profile });
    assert.deepEqual([pinned.valid, pinned.reason], [false, pinnedReason]);
    assert.deepEqual([embedded.valid, embedded.reason], [false, embeddedReason]);
  });
}

test('every respelling of a valid receipt signature is refused with the decode reason', () => {
  const rec = load('valid/001-allowed.json');
  assert.equal(verifyReceipt(rec, { trustedPublicKey: ATT_KEY }).valid, true);
  for (const s of respellings(rec.signature)) {
    const r = verifyReceipt({ ...rec, signature: s }, { trustedPublicKey: ATT_KEY });
    assert.deepEqual([r.valid, r.reason], [false, DECODE]);
  }
});

test('the live public head refuses a respelled signature or pinned key', () => {
  const head = load('transparency/valid/sth-public-live.json');
  const key = head._trusted_public_key as string;
  assert.equal(verifySignedTreeHead(head, key).valid, true);
  const reason = 'signature and key must be base64url without padding';
  for (const s of respellings(head.signature)) {
    assert.equal(verifySignedTreeHead({ ...head, signature: s }, key).reason, reason);
  }
  for (const k of respellings(key)) assert.equal(verifySignedTreeHead(head, k).reason, reason);
  for (const f of ['sth-public-signature-non-canonical.json', 'sth-public-pinned-key-non-canonical.json']) {
    const h = load(`transparency/invalid/${f}`);
    assert.equal(verifySignedTreeHead(h, h._trusted_public_key).reason, reason);
  }
});
