/**
 * Small-order Ed25519 points (added in 1.5.3, 10 December 2026).
 *
 * A public key of order 1, 2, 4 or 8 lets a signature with S = 0 satisfy the
 * cofactorless equation for any message. Through 1.5.2 both verifiers accepted
 * 5 of these 16 ACTION-v1 cases and 4 ATTESTATION-v1 cases when the caller
 * pinned the small-order key itself (Chalkias et al., eprint 2020/1244). Both
 * now refuse a small-order key and a small-order R before the signature check.
 * tests/test_small_order.py carries the same cases with the same reasons.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { verifyReceipt, verifyActionRecord, _internal } from './index.js';
import { verifySignedTreeHead } from './transparency.js';

const VECTORS = join(__dirname, '..', '..', '..', 'test-vectors');
const SMALL_ORDER = [
  '0100000000000000000000000000000000000000000000000000000000000000', // identity
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // order 2
  '0000000000000000000000000000000000000000000000000000000000000000', // order 4
  '0000000000000000000000000000000000000000000000000000000000000080', // order 4
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a', // order 8
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa', // order 8
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', // order 8
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85', // order 8
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // y = p, non-canonical 0
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // y = p + 1, non-canonical 1
];
const b64 = (hex: string) => Buffer.from(hex, 'hex').toString('base64url');
const load = (p: string) => JSON.parse(readFileSync(join(VECTORS, p), 'utf8'));

test('every small-order encoding is recognised; a genuine key is not', () => {
  for (const hex of SMALL_ORDER) {
    assert.equal(_internal.smallOrderPoint(Buffer.from(hex, 'hex')), true, hex);
  }
  const genuine = Buffer.from('pOaccW6Csyo1POtxjixPH80oux9--YC1tzzaENT4vQ0', 'base64url');
  assert.equal(_internal.smallOrderPoint(genuine), false);
});

for (const [label, dir, check] of [
  ['ACTION-v1', 'action/valid', (r: unknown, k: string) => verifyActionRecord(r, { trustedPublicKey: k })],
  ['ATTESTATION-v1', 'valid', (r: unknown, k: string) => verifyReceipt(r as never, { trustedPublicKey: k })],
] as const) {
  test(`${label}: small-order key with S = 0 is refused for every R`, () => {
    const files = readdirSync(join(VECTORS, dir)).filter((f: string) => f.endsWith('.json')).sort();
    const base = load(join(dir, files[0]));
    for (const a of SMALL_ORDER) {
      for (const r of SMALL_ORDER) {
        const key = b64(a);
        const rec = { ...base, public_key: key, signature: b64(r + '00'.repeat(32)) };
        const res = check(rec, key);
        assert.equal(res.valid, false, `${a.slice(0, 4)}/${r.slice(0, 4)}`);
        assert.equal(res.reason, 'small-order public key', `${a.slice(0, 4)}/${r.slice(0, 4)}`);
      }
    }
  });

  test(`${label}: genuine key with a small-order R is refused by name`, () => {
    const files = readdirSync(join(VECTORS, dir)).filter((f: string) => f.endsWith('.json')).sort();
    const base = load(join(dir, files[0]));
    const s = Buffer.from(base.signature, 'base64url').subarray(32).toString('hex');
    for (const r of SMALL_ORDER) {
      const rec = { ...base, signature: b64(r + s) };
      const res = check(rec, base.public_key);
      assert.equal(res.reason, 'small-order signature R', r.slice(0, 4));
    }
  });
}

test('the new conformance vectors are refused by name under their own key', () => {
  const att = load('invalid/030-small-order-public-key.json');
  assert.equal(verifyReceipt(att, { trustedPublicKey: att.public_key }).reason, 'small-order public key');
  const act = load('action/invalid/029-small-order-public-key.json');
  assert.equal(verifyActionRecord(act, { trustedPublicKey: act.public_key }).reason, 'small-order public key');
});

test('a signed tree head under a small-order key is refused', () => {
  const head = load('transparency/valid/sth-public-live.json');
  const key = b64(SMALL_ORDER[0]);
  const forged = { ...head, public_key: key, signature: b64(SMALL_ORDER[0] + '00'.repeat(32)) };
  const res = verifySignedTreeHead(forged, key);
  assert.equal(res.valid, false);
  assert.equal(res.reason, 'tree head signature check failed');
  assert.equal(verifySignedTreeHead(head, head._trusted_public_key).valid, true);
});
