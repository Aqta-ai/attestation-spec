/**
 * How a size in a head or proof wrapper is read when its JSON spelling varies
 * (1.5.1). JSON.parse returns the same number for 11, 11.0 and 1.1e1, so this
 * verifier never saw the spelling; the Python verifier did, and refused the
 * last two until 1.5.1. These vectors pin the answer both must give. The
 * command reads each file from disk itself. Shared with the Python suite and
 * scripts/number-spelling-interop-sweep.mjs.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';

const NS = join(__dirname, '..', '..', '..', 'test-vectors', 'number-spelling');
const PROOF = join(__dirname, 'verify-proof.js');
const RECEIPT = join(__dirname, '..', 'bin', 'aqta-verify-receipt.js');

interface Entry {
  file: string;
  tool: 'proof' | 'witnessed';
  key: string;
  sth?: string[];
  leaf_hash?: string;
  witness_keys?: string[];
  tolerance_seconds?: number;
  expect: Record<string, unknown>;
}
const manifest: Entry[] = JSON.parse(readFileSync(join(NS, 'manifest.json'), 'utf8'));

for (const m of manifest) {
  test(`number-spelling/${m.file}`, () => {
    const path = join(NS, m.file);
    let argv: string[];
    if (m.tool === 'witnessed') {
      argv = [RECEIPT, path, '--json', '--profile', 'witnessed', '--key', m.key,
        '--witness-keys', (m.witness_keys ?? []).join(','), '--tolerance', String(m.tolerance_seconds)];
    } else {
      argv = [PROOF, path, '--json', '--key', m.key];
      for (const s of m.sth ?? []) argv.push('--sth', join(NS, s));
      if (m.leaf_hash) argv.push('--leaf-hash', m.leaf_hash);
    }
    const r = spawnSync('node', argv, { encoding: 'utf8' });
    const out = JSON.parse(r.stdout);
    const got: Record<string, unknown> = {};
    for (const k of Object.keys(m.expect)) got[k] = k === 'exit' ? r.status : out[k] ?? null;
    assert.deepEqual(got, m.expect);
  });
}

test('the directories hold what the manifest lists', () => {
  const onDisk = ['pass', 'fail']
    .flatMap((d) => readdirSync(join(NS, d)).filter((n) => n.endsWith('.json')).map((n) => `${d}/${n}`)).sort();
  assert.deepEqual(onDisk, manifest.map((m) => m.file).sort());
  assert.equal(manifest.filter((m) => m.file.startsWith('pass/')).length, 7);
  assert.equal(manifest.filter((m) => m.file.startsWith('fail/')).length, 11);
});
