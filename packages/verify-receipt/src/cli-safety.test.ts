/**
 * What the CLIs print from a record. Member names, the outcome, the version
 * and the id are the record's own text; none of it may reach a terminal as a
 * control, C1 or bidirectional formatting character (red-team finding,
 * 5 December 2026). The Python suite has the same tests (test_cli_safety.py),
 * and scripts/bytes-interop-sweep.mjs checks both CLIs over every byte vector.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { jsonLine, termText, tooDeep, MAX_NESTING } from './clitext';

const CLI = join(__dirname, 'cli.js');
const PROOF = join(__dirname, 'verify-proof.js');
const TV = join(__dirname, '..', '..', '..', 'test-vectors');
const POC = join(TV, 'cli', 't07-forged-valid-line.json');
const PROD = '9Y3Eiq6V8QjRDUM5nPqSwKIOPQaoEU4SbagfYFdvWa4';
const VKEY = 'alWzEnrA_z9McN9z_MFfQCnH9mVgOwRZ26wrI7oix4E';
const UTF8: NodeJS.ProcessEnv = { ...process.env, LANG: 'en_US.UTF-8', LC_ALL: 'en_US.UTF-8' };
const UNSAFE = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/;

function run(bin: string, args: string[]) {
  const r = spawnSync('node', [bin, ...args], { env: UTF8, encoding: 'utf8' });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

test('T07: a forged green line in a member name is printed inert, in every mode', () => {
  for (const mode of [[], ['--json'], ['--pretty']]) {
    const r = run(CLI, [POC, '--key', PROD, ...mode]);
    assert.equal(r.code, 1);
    assert.ok(!UNSAFE.test(r.out) && !UNSAFE.test(r.err), `unsafe output in ${mode.join(' ') || 'default'}`);
  }
  const line = run(CLI, [POC, '--key', PROD]).out;
  assert.ok(line.startsWith('✕ invalid  unknown top-level field: ??[2K?[32m✓ valid?[0m'), line);
});

test('stderr names a duplicate member inert', () => {
  const r = run(CLI, [join(TV, 'bytes', '012-terminal-escape-in-duplicate-name.bin'), '--key', VKEY]);
  assert.equal(r.code, 2);
  assert.ok(r.err.startsWith('aqta-verify-receipt: duplicate member name: ??[2K'), r.err);
  assert.ok(!UNSAFE.test(r.err));
});

test('a bidirectional override in the outcome is not printed as itself', () => {
  const r = run(CLI, [join(TV, 'bytes', '013-bidi-override-in-outcome.bin'), '--key', VKEY]);
  assert.equal(r.code, 1);
  assert.ok(r.out.includes('invalid outcome: ?DEWOLLA'), r.out);
});

test('nesting beyond the limit is refused before parsing, with exit 2', () => {
  const r = run(CLI, [join(TV, 'bytes', '010-nesting-over-limit.bin'), '--key', VKEY]);
  assert.equal(r.code, 2);
  assert.equal(r.err, 'aqta-verify-receipt: input too deeply nested\n');
  assert.equal(run(CLI, [join(TV, 'bytes', '009-nesting-at-limit.bin'), '--key', VKEY]).code, 1);
  assert.equal(run(PROOF, [join(TV, 'bytes', '010-nesting-over-limit.bin')]).err, 'aqta-verify-proof: input too deeply nested\n');
});

test('v spelled 1.0 or 1e0 verifies, as 1 does', () => {
  for (const f of ['007-version-float-one.bin', '008-version-exponent-one.bin']) {
    assert.equal(run(CLI, [join(TV, 'bytes', f), '--key', VKEY]).code, 0, f);
  }
});

test('the valid line names the ACTION-v1 profile', () => {
  const r = run(CLI, [join(TV, 'action', 'valid', '001-allowed.json'), '--key', 'pOaccW6Csyo1POtxjixPH80oux9--YC1tzzaENT4vQ0', '--profile', 'action-1']);
  assert.equal(r.code, 0);
  assert.ok(r.out.trimEnd().endsWith('pinned issuer key, profile ACTION-v1'), r.out);
});

test('clitext helpers', () => {
  assert.equal(termText('a\x1b[31mb\u202ec\u0085d'), 'a?[31mb?c?d');
  assert.equal(termText('é', true), '?');
  assert.equal(jsonLine({ s: '\x7f\u202e\u2028' }), '{"s":"\\u007f\\u202e\\u2028"}');
  assert.equal(tooDeep('['.repeat(MAX_NESTING)), false);
  assert.equal(tooDeep('['.repeat(MAX_NESTING + 1)), true);
  assert.equal(tooDeep('"' + '['.repeat(200) + '"'), false);
});
