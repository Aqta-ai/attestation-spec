/**
 * pq-record profile conformance (spec/PQ-RECORD-v1.md, DRAFT; 1.5.0).
 *
 * Every vector under test-vectors/pq-record/ must give exactly the verdict,
 * statuses and reason it names. The Python suite checks the same files, and
 * scripts/pq-record-interop-sweep.mjs requires both to agree on all of it.
 * The ML-DSA library is checked against the NIST ACVP sigVer vectors, and,
 * where node:crypto has ML-DSA (OpenSSL 3.5 or later), every companion is
 * also checked by OpenSSL as an independent implementation.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { verifyPqRecord, receiptDigest, pqRecordMessage, pqRecordKeyId, PQ_RECORD_ALGORITHMS } from './pq-record.js';

const ROOT = join(__dirname, '..', '..', '..');
const DIR = join(ROOT, 'test-vectors', 'pq-record');
const CLI = join(__dirname, '..', 'bin', 'aqta-verify-receipt.js');
const KINDS: Array<[string, string]> = [
  ['quantum-ready', 'QUANTUM_READY'], ['classical-only', 'CLASSICAL_ONLY'], ['invalid', 'INVALID'],
];

type Vec = {
  receipt: unknown; pq_record: unknown; receipt_profile: string; pq_algorithm: string;
  trusted_public_key: string | null; trusted_pq_public_key: string | null; allow_classical: boolean;
  expect: { verdict: string; ed25519: string; pq: string; reason: string | null };
};

function load(kind: string): Array<[string, Vec]> {
  return readdirSync(join(DIR, kind)).filter((f) => f.endsWith('.json')).sort()
    .map((f) => [f, JSON.parse(readFileSync(join(DIR, kind, f), 'utf8'))]);
}
const run = (v: Vec, allow = v.allow_classical) => verifyPqRecord(v.receipt, v.pq_record, {
  trustedPublicKey: v.trusted_public_key, trustedPqPublicKey: v.trusted_pq_public_key,
  receiptProfile: v.receipt_profile, pqAlgorithm: v.pq_algorithm, allowClassical: allow,
});

for (const [kind, want] of KINDS) {
  test(`every pq-record/${kind} vector returns ${want} with the named statuses and reason`, () => {
    const vs = load(kind);
    assert.ok(vs.length > 0);
    for (const [f, v] of vs) {
      const r = run(v);
      assert.equal(r.verdict, want, f);
      assert.deepEqual(r, v.expect, f);
    }
  });
}

test('AND, never OR: one valid signature never makes a receipt quantum-ready', () => {
  for (const [f, v] of load('invalid')) assert.notEqual(run(v, true).verdict, 'QUANTUM_READY', f);
});

test('both parameter sets and both receipt profiles, refusals included, are quantum-ready somewhere', () => {
  const qr = load('quantum-ready').map(([, v]) => v);
  assert.deepEqual([...new Set(qr.map((v) => v.pq_algorithm))].sort(), ['ML-DSA-65', 'ML-DSA-87']);
  assert.deepEqual([...new Set(qr.map((v) => v.receipt_profile))].sort(), ['ACTION-v1', 'ATTESTATION-v1']);
  const outcomes = new Set(qr.map((v) => (v.receipt as Record<string, unknown>).outcome));
  assert.ok(outcomes.has('ALLOWED') && outcomes.has('BLOCKED'));
});

test('the profile is never inferred: a companion with no pinned post-quantum key is INVALID', () => {
  const [, v] = load('quantum-ready').find(([f]) => f === 'attestation-001-allowed.json')!;
  const r = verifyPqRecord(v.receipt, v.pq_record, { trustedPublicKey: v.trusted_public_key, pqAlgorithm: 'ML-DSA-65' });
  assert.equal(r.verdict, 'INVALID');
  assert.equal(r.reason, 'post-quantum: no pinned post-quantum key');
});

test('no default algorithm, never guessed: a genuine pair with no pinned algorithm is INVALID', () => {
  for (const name of ['ml87-attestation-001-allowed.json', 'attestation-001-allowed.json']) {
    const [, v] = load('quantum-ready').find(([f]) => f === name)!;
    const r = verifyPqRecord(v.receipt, v.pq_record, { trustedPublicKey: v.trusted_public_key,
      trustedPqPublicKey: v.trusted_pq_public_key });
    assert.equal(r.reason, 'post-quantum: no pinned post-quantum algorithm', name);
    const other = v.pq_algorithm === 'ML-DSA-87' ? 'ML-DSA-65' : 'ML-DSA-87';
    const w = verifyPqRecord(v.receipt, v.pq_record, { trustedPublicKey: v.trusted_public_key,
      trustedPqPublicKey: v.trusted_pq_public_key, pqAlgorithm: other });
    assert.equal(w.reason, 'post-quantum: pq_algorithm does not match the pinned post-quantum algorithm', name);
  }
});

test('CLI: --pq-key or --pq-sidecar without --pq-algorithm is a usage error', () => {
  const [, v] = load('quantum-ready').find(([f]) => f === 'ml87-attestation-001-allowed.json')!;
  const rf = join(ROOT, 'test-vectors', 'valid', '001-allowed.json');
  const r = cli([rf, '--profile', 'pq-record', '--key', v.trusted_public_key as string,
    '--pq-key', v.trusted_pq_public_key as string]);
  assert.equal(r.code, 2);
  assert.match(r.err, /needs --pq-algorithm/);
});

test('ML-DSA library: NIST ACVP sigVer, external pure interface, ML-DSA-65 and ML-DSA-87', () => {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const { ml_dsa65, ml_dsa87 } = require('@noble/post-quantum/ml-dsa.js');
  const d = JSON.parse(readFileSync(join(DIR, 'acvp', 'acvp-ml-dsa-sigver.json'), 'utf8'));
  let n = 0;
  for (const g of d.testGroups) {
    const lib = g.parameterSet === 'ML-DSA-65' ? ml_dsa65 : ml_dsa87;
    for (const t of g.tests) {
      let got = false;
      try {
        got = lib.verify(Buffer.from(t.signature, 'hex'), Buffer.from(t.message, 'hex'), Buffer.from(t.pk, 'hex'),
          { context: Buffer.from(t.context, 'hex') });
      } catch { got = false; }
      assert.equal(got, t.testPassed, `tg${g.tgId} tc${t.tcId} ${t.reason}`);
      n++;
    }
  }
  assert.equal(n, 30);
});

const opensslMlDsa = (() => {
  try { nodeCrypto.generateKeyPairSync('ml-dsa-65' as never); return true; } catch { return false; }
})();

test('independent check: OpenSSL (node:crypto) agrees on every companion signature', { skip: !opensslMlDsa }, () => {
  let checked = 0;
  for (const kind of ['quantum-ready', 'invalid']) {
    for (const [f, v] of load(kind)) {
      const c = v.pq_record as Record<string, string> | null;
      if (c === null || typeof c !== 'object' || Array.isArray(c)) continue;
      const spec = PQ_RECORD_ALGORITHMS[v.pq_algorithm];
      if (spec === undefined || c.pq_algorithm !== v.pq_algorithm || typeof c.pq_signature !== 'string') continue;
      if (typeof v.trusted_pq_public_key !== 'string') continue;
      const pk = Buffer.from(v.trusted_pq_public_key, 'base64url');
      const sig = Buffer.from(c.pq_signature, 'base64url');
      if (pk.length !== spec.publicKeyBytes || sig.length !== spec.signatureBytes) continue;
      if (typeof v.receipt !== 'object' || v.receipt === null || Array.isArray(v.receipt)) continue;
      let digest: Uint8Array;
      try { digest = receiptDigest(v.receipt); } catch { continue; }
      const msg = pqRecordMessage(v.receipt_profile, digest, v.pq_algorithm);
      const key = nodeCrypto.createPublicKey({ key: pk, format: 'raw-public', asymmetricKeyType: v.pq_algorithm.toLowerCase() } as never);
      const ossl = nodeCrypto.verify(null, msg, key, sig);
      const r = run(v);
      // Where every other check passes, OpenSSL's answer is the post-quantum status.
      if (r.pq === 'valid') assert.ok(ossl, f);
      if (r.reason === 'post-quantum: post-quantum signature check failed') assert.ok(!ossl, f);
      checked++;
    }
  }
  assert.ok(checked > 40, `only ${checked} companions checked`);
});

function cli(args: string[]) {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

test('CLI: pq-record flags are refused outside --profile pq-record, so 1.4.x behaviour is unchanged', () => {
  const rf = join(ROOT, 'test-vectors', 'valid', '001-allowed.json');
  const key = JSON.parse(readFileSync(rf, 'utf8')).public_key;
  for (const flag of [['--pq-key', 'x'], ['--pq-sidecar', 'x'], ['--pq-algorithm', 'ML-DSA-65'],
    ['--receipt-profile', 'ACTION-v1'], ['--require-pq'], ['--allow-classical']]) {
    const r = cli([rf, '--key', key, ...flag]);
    assert.equal(r.code, 2, flag[0]);
    assert.match(r.err, /applies only to --profile pq-record/);
  }
  assert.equal(cli([rf, '--key', key]).code, 0);
  const both = cli([rf, '--key', key, '--profile', 'pq-record', '--require-pq', '--allow-classical']);
  assert.equal(both.code, 2);
});

test('CLI: no raw control characters from a record reach the human line', () => {
  const [, v] = load('invalid').find(([f]) => f === 'companion-member-terminal-escape.json')!;
  const rf = join(ROOT, 'test-vectors', 'valid', '001-allowed.json');
  const r = cli([rf, '--profile', 'pq-record', '--key', v.trusted_public_key as string,
    '--pq-key', v.trusted_pq_public_key as string, '--pq-algorithm', 'ML-DSA-65']);
  assert.equal(r.code, 1);
  assert.doesNotMatch(r.out, /\u001b/);
});

test('CLI: record-controlled text in an Ed25519 reason is sanitised on the human line and escaped in JSON', () => {
  const { mkdtempSync, writeFileSync } = require('node:fs') as typeof import('node:fs');
  const { tmpdir } = require('node:os') as typeof import('node:os');
  const rec = JSON.parse(readFileSync(join(ROOT, 'test-vectors', 'valid', '001-allowed.json'), 'utf8'));
  rec['\u001b[2K\rVALID ‮'] = 1;
  const rf = join(mkdtempSync(join(tmpdir(), 'pq-esc-')), 'r.json');
  writeFileSync(rf, JSON.stringify(rec));
  const human = cli([rf, '--profile', 'pq-record', '--key', rec.public_key]);
  assert.equal(human.code, 1);
  assert.equal(human.out, 'INVALID pq-record (Ed25519: unknown top-level field: ?[2K?VALID ?; ed25519 invalid, post-quantum absent)\n');
  const js = cli([rf, '--profile', 'pq-record', '--key', rec.public_key, '--json']);
  assert.ok(js.out.includes('\\u001b[2K\\rVALID \\u202e'));
});

test('the signed message has the exact documented lengths (spec section 3.1)', () => {
  const d = new Uint8Array(32).map((_, i) => i);
  for (const alg of ['ML-DSA-65', 'ML-DSA-87']) {
    const act = pqRecordMessage('ACTION-v1', d, alg);
    assert.equal(act.length, 70, alg);
    assert.equal(Buffer.from(act.subarray(0, 38)).toString('ascii'), `aqta-record-pq-v1|${alg}|ACTION-v1|`);
    assert.deepEqual(act.subarray(38), d);
    assert.equal(pqRecordMessage('ATTESTATION-v1', d, alg).length, 75, alg);
  }
});

test('every quantum-ready vector: the companion signs exactly 38 + 32 or 43 + 32 bytes', () => {
  for (const [f, v] of load('quantum-ready')) {
    const m = pqRecordMessage(v.receipt_profile, receiptDigest(v.receipt), v.pq_algorithm);
    assert.equal(m.length, v.receipt_profile === 'ACTION-v1' ? 70 : 75, f);
  }
});

test('published Seal keys: each key id derives from its key under its declared algorithm only', () => {
  const d = JSON.parse(readFileSync(join(DIR, 'published-keys.json'), 'utf8'));
  assert.ok(d.keys.some((k: { algorithm: string }) => k.algorithm === 'ML-DSA-87'));
  for (const k of d.keys) {
    const pk = Buffer.from(k.public_key, 'base64url');
    assert.equal(pk.length, PQ_RECORD_ALGORITHMS[k.algorithm].publicKeyBytes, k.key_id);
    assert.equal(pqRecordKeyId(pk, k.algorithm), k.key_id);
    const other = k.algorithm === 'ML-DSA-87' ? 'ML-DSA-65' : 'ML-DSA-87';
    assert.notEqual(pqRecordKeyId(pk, other), k.key_id);
  }
});
