// Byte-level interop sweep: both reference CLIs must return the same exit code
// on every file in test-vectors/bytes, and that code must match expected.json.
// These inputs cannot be JSON vectors because they are not valid UTF-8, and the
// library-level sweeps never see bytes at all. Verdict = exit code: 0 valid,
// 1 invalid, 2 malformed.
//
//   node scripts/bytes-interop-sweep.mjs
import { spawnSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const DIR = join(ROOT, 'test-vectors/bytes');
const TS_CLI = join(ROOT, 'packages/verify-receipt/dist/cli.js');
const TS_PROOF = join(ROOT, 'packages/verify-receipt/dist/verify-proof.js');
const PY_ENV = { ...process.env, PYTHONPATH: join(ROOT, 'packages/verify-receipt-py/src') };
const manifest = JSON.parse(readFileSync(join(DIR, 'expected.json'), 'utf8'));
const PIN = manifest.trusted_public_key;
const code = (r) => (r.status === null ? -1 : r.status);
// Output safety (5 December 2026, red-team review). A record's member names,
// outcome, version and id reach the terminal through the one-line result and
// stderr. Whatever the input, neither CLI may print a control character other
// than the line feed, DEL, a C1 control, a lone surrogate or a bidirectional
// formatting character, in any output mode. Vectors 011 to 013 carry exactly
// those; before 1.4.4 both CLIs printed them raw.
const UNSAFE = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const UTF8 = { LANG: 'en_US.UTF-8', LC_ALL: 'en_US.UTF-8', PYTHONIOENCODING: 'utf-8' };
function unsafeOutput(f, path) {
  const bad = [];
  for (const mode of [[], ['--json'], ['--pretty']]) {
    const runs = [
      ['ts', spawnSync('node', [TS_CLI, path, '--key', PIN, ...mode], { env: { ...process.env, ...UTF8 }, encoding: 'utf8' })],
      ['py', spawnSync('python3', ['-m', 'aqta_verify_receipt', path, '--key', PIN, ...mode], { env: { ...PY_ENV, ...UTF8 }, encoding: 'utf8' })],
    ];
    for (const [name, r] of runs) {
      for (const [stream, text] of [['stdout', r.stdout], ['stderr', r.stderr]]) {
        if (UNSAFE.test(text)) bad.push(`${name} ${mode.join(' ') || 'default'} ${stream}`);
      }
    }
  }
  return bad;
}
let failures = 0;
for (const f of readdirSync(DIR).filter((n) => n.endsWith('.bin')).sort()) {
  const path = join(DIR, f);
  const want = manifest.vectors[f]?.expected_exit;
  const ts = code(spawnSync('node', [TS_CLI, path, '--key', PIN]));
  const py = code(spawnSync('python3', ['-m', 'aqta_verify_receipt', path, '--key', PIN], { env: PY_ENV }));
  const unsafe = unsafeOutput(f, path);
  if (unsafe.length) {
    failures++;
    console.log(`FAIL ${f}: unsafe characters printed by ${unsafe.join('; ')}`);
  }
  // The proof commands read bytes too (29 Sep 2026: the Python one raised on
  // invalid UTF-8 and exited 1 where TypeScript exits 2). No file here is a
  // proof document, so both must refuse every one as malformed input.
  const tsProof = code(spawnSync('node', [TS_PROOF, path]));
  const pyProof = code(spawnSync('python3', ['-m', 'aqta_verify_receipt.verify_proof', path], { env: PY_ENV }));
  const ok = ts === py && ts === want && tsProof === 2 && pyProof === 2;
  if (!ok) failures++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${f.padEnd(36)} ts=${ts} py=${py} expected=${want} proof ts=${tsProof} py=${pyProof}`);
}
console.log(failures === 0 ? 'BYTES SWEEP CLEAN' : `${failures} BYTE-LEVEL DIVERGENCES`);
process.exit(failures === 0 ? 0 : 1);
