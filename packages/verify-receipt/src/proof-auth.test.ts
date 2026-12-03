/**
 * Authenticated proofs: what aqta-verify-proof may call valid (red-team
 * finding, 5 December 2026). The vectors are shared with the Python suite and
 * scripts/transparency-interop-sweep.mjs, which also runs both CLIs.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { authenticateConsistency, authenticateInclusion, recordLeafHash } from './proof-auth';

const TV = join(__dirname, '..', '..', '..', 'test-vectors');
const AUTH = join(TV, 'transparency', 'authenticated');
const PROOF = join(__dirname, 'verify-proof.js');

for (const f of readdirSync(AUTH).filter((n) => n.endsWith('.json')).sort()) {
  test(`authenticated/${f}`, () => {
    const v = JSON.parse(readFileSync(join(AUTH, f), 'utf8'));
    const ev = {
      trustedPublicKey: v.trusted_public_key ?? undefined,
      heads: v.heads,
      ...('record' in v ? { record: v.record } : {}),
      ...(v.leaf_hash !== undefined ? { leafHash: v.leaf_hash } : {}),
    };
    const r = v.kind === 'inclusion' ? authenticateInclusion(v.proof, ev) : authenticateConsistency(v.proof, ev);
    assert.equal(r.status, v.expect.status);
    assert.equal(r.reason ?? null, v.expect.reason);
  });
}

test('a bare inclusion proof is never valid on the command line: exit 3', () => {
  const r = spawnSync('node', [PROOF, join(TV, 'transparency', 'valid', 'inclusion-05.json')], { encoding: 'utf8' });
  assert.equal(r.status, 3);
  assert.ok(r.stdout.startsWith('! not authenticated  inclusion proof: root not authenticated'), r.stdout);
});

test('recordLeafHash refuses what it cannot derive', () => {
  assert.equal(recordLeafHash(null).reason, 'record must be an object');
  assert.equal(recordLeafHash({ v: 1 }).reason, 'record must carry a string signature');
});
