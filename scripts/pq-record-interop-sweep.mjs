// Cross-implementation interop sweep for the pq-record profile
// (spec/PQ-RECORD-v1.md, DRAFT; verifier 1.5.0, ML-DSA-65 and ML-DSA-87).
//
// Runs EVERY vector in test-vectors/pq-record/{quantum-ready,classical-only,invalid}
// through both reference verifiers (TypeScript in-process, Python in one
// subprocess batch) and requires the same verdict, the same Ed25519 and
// post-quantum statuses and the same reason on every one, and the expectation
// the vector names. Then probes surfaces no vector pins: for each vector, every
// receipt member and every companion member deleted, set to a number, a float,
// true, null, a list, an object, an empty string, a non-BMP string, a lone
// surrogate, or given a trailing line feed; the options varied (allow_classical
// flipped, either pin removed or not a string, the pinned algorithm swapped, the
// receipt profile swapped); receipt and companion members reordered. Any change
// to a signed receipt member or a companion member must never leave a pair
// QUANTUM_READY. Finally both CLIs on every vector, default line and --json:
// same exit code and byte-identical stdout, with no control or bidirectional
// character from a record on the human line.
//
// Every vector must match exactly, reason included. On probes, verdict and both
// statuses must match, and the reason must match exactly whenever the Ed25519
// signature verified. When it did not, the reason is the base verifier's own
// ATTESTATION-v1 or ACTION-v1 reason behind "Ed25519: "; the two base verifiers
// agree on verdicts but not always on that wording for malformed members (an
// existing difference outside this profile), so the sweep requires the prefix
// and counts the wording differences separately instead of hiding them.
// Exit 0 only on full agreement.
//
//   npm --prefix packages/verify-receipt run build
//   node scripts/pq-record-interop-sweep.mjs   (PYTHON=... a Python with cryptography >= 47)

import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync, spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);
const { verifyPqRecord } = require(join(ROOT, 'packages/verify-receipt/dist/pq-record.js'));
const PY = join(ROOT, 'packages/verify-receipt-py/src');
const PYTHON = process.env.PYTHON || 'python3';
const DIR = join(ROOT, 'test-vectors/pq-record');
const KINDS = ['quantum-ready', 'classical-only', 'invalid'];

function pyBatch(jobs) {
  const script = `
import json, sys
sys.path.insert(0, ${JSON.stringify(PY)})
from aqta_verify_receipt import verify_pq_record
jobs = json.load(sys.stdin)
out = []
for j in jobs:
    kw = {}
    if "profile" in j: kw["receipt_profile"] = j["profile"]
    if "alg" in j: kw["pq_algorithm"] = j["alg"]
    r = verify_pq_record(j["receipt"], j["pq"], trusted_public_key=j["ed"], trusted_pq_public_key=j["pqPin"],
                         allow_classical=j["allow"], **kw)
    out.append({"verdict": r.verdict, "ed25519": r.ed25519, "pq": r.pq, "reason": r.reason})
sys.stdout.write(json.dumps(out))
`;
  const out = execFileSync(PYTHON, ['-c', script], { input: JSON.stringify(jobs), maxBuffer: 1 << 30 });
  return JSON.parse(out.toString());
}

const jobs = [];
// mustFail applies to probes derived from a QUANTUM_READY vector: a change to
// one of those must never leave it QUANTUM_READY. A probe of an invalid vector
// may legitimately repair it (deleting the extra member, say), so it is only
// required to agree across the two implementations.
let currentReady = false;
function add(label, j, expected = null, mustFail = false) {
  jobs.push({ label, ...j, expected, mustFail: mustFail && currentReady });
}

const vectors = [];
for (const kind of KINDS) {
  for (const f of readdirSync(join(DIR, kind)).filter((x) => x.endsWith('.json')).sort()) {
    const v = JSON.parse(readFileSync(join(DIR, kind, f), 'utf8'));
    vectors.push([`${kind}/${f}`, v]);
    add(`${kind}/${f}`, { receipt: v.receipt, pq: v.pq_record, ed: v.trusted_public_key, pqPin: v.trusted_pq_public_key,
      profile: v.receipt_profile, alg: v.pq_algorithm, allow: v.allow_classical }, v.expect);
  }
}

const clone = (x) => JSON.parse(JSON.stringify(x));
const BAD = [
  ['deleted', undefined], ['number', 1], ['float', 1.5], ['true', true], ['null', null], ['list', []],
  ['object', {}], ['empty', ''], ['non-bmp', '\u{1F600}'], ['lone-surrogate', '\uD800'], ['line-feed', null],
];
function mutate(obj, key, name, val) {
  const m = clone(obj);
  if (name === 'deleted') delete m[key];
  else if (name === 'line-feed') {
    if (typeof m[key] !== 'string') return null;
    m[key] = m[key] + '\n';
  } else m[key] = val;
  if (name !== 'deleted' && JSON.stringify(m[key]) === JSON.stringify(obj[key])) return null; // not a change
  return m;
}
const isObj = (x) => typeof x === 'object' && x !== null && !Array.isArray(x);

for (const [label, v] of vectors) {
  currentReady = v.expect.verdict === 'QUANTUM_READY';
  const base = { receipt: v.receipt, pq: v.pq_record, ed: v.trusted_public_key, pqPin: v.trusted_pq_public_key,
    profile: v.receipt_profile, alg: v.pq_algorithm, allow: v.allow_classical };
  add(`${label} :: allow_classical flipped`, { ...base, allow: !base.allow });
  add(`${label} :: no pinned pq key`, { ...base, pqPin: null }, null, true);
  add(`${label} :: no pinned ed25519 key`, { ...base, ed: null }, null, true);
  add(`${label} :: ed25519 pin not a string`, { ...base, ed: 7 }, null, true);
  add(`${label} :: pq pin not a string`, { ...base, pqPin: 7 }, null, true);
  add(`${label} :: pq pin non-bmp`, { ...base, pqPin: '\u{1F600}' }, null, true);
  add(`${label} :: pinned algorithm swapped`, { ...base, alg: base.alg === 'ML-DSA-65' ? 'ML-DSA-87' : 'ML-DSA-65' }, null, true);
  add(`${label} :: pinned algorithm ML-DSA-44`, { ...base, alg: 'ML-DSA-44' }, null, true);
  add(`${label} :: pinned algorithm lower case`, { ...base, alg: String(base.alg).toLowerCase() }, null, true);
  add(`${label} :: pinned algorithm not a string`, { ...base, alg: ['ML-DSA-65'] }, null, true);
  add(`${label} :: receipt profile swapped`, { ...base, profile: base.profile === 'ACTION-v1' ? 'ATTESTATION-v1' : 'ACTION-v1' }, null, true);
  add(`${label} :: receipt profile not a string`, { ...base, profile: 1 }, null, true);
  const profileOmitted = { ...base }; delete profileOmitted.profile; delete profileOmitted.alg;
  add(`${label} :: options omitted (defaults)`, profileOmitted);
  if (isObj(v.receipt)) {
    add(`${label} :: receipt members reordered`, { ...base, receipt: Object.fromEntries(Object.entries(v.receipt).reverse()) });
    for (const key of Object.keys(v.receipt)) {
      for (const [name, val] of BAD) {
        const m = mutate(v.receipt, key, name, val);
        if (m !== null) add(`${label} :: receipt.${key} ${name}`, { ...base, receipt: m }, null, true);
      }
    }
  }
  if (isObj(v.pq_record)) {
    add(`${label} :: companion members reordered`, { ...base, pq: Object.fromEntries(Object.entries(v.pq_record).reverse()) });
    for (const key of Object.keys(v.pq_record)) {
      for (const [name, val] of BAD) {
        const m = mutate(v.pq_record, key, name, val);
        if (m !== null) add(`${label} :: pq_record.${key} ${name}`, { ...base, pq: m }, null, true);
      }
    }
    add(`${label} :: companion extra member`, { ...base, pq: { ...v.pq_record, extra: 'x' } }, null, true);
  }
  add(`${label} :: companion is a string`, { ...base, pq: 'pq' }, null, true);
}
for (const [name, r] of [['null', null], ['array', []], ['string', 'receipt'], ['number', 1]]) {
  const [, v] = vectors[0];
  add(`receipt is ${name}`, { receipt: r, pq: v.pq_record, ed: v.trusted_public_key, pqPin: v.trusted_pq_public_key,
    profile: v.receipt_profile, alg: v.pq_algorithm, allow: false });
}

const py = pyBatch(jobs.map(({ receipt, pq, ed, pqPin, profile, alg, allow, ...rest }) => {
  const j = { receipt, pq: pq === undefined ? null : pq, ed, pqPin, allow };
  if ('profile' in rest || profile !== undefined) j.profile = profile;
  if (alg !== undefined) j.alg = alg;
  return j;
}));
let divergences = 0;
let wrong = 0;
const counts = { QUANTUM_READY: 0, CLASSICAL_ONLY: 0, INVALID: 0 };
const same = (a, b) => a.verdict === b.verdict && a.ed25519 === b.ed25519 && a.pq === b.pq
  && (a.reason ?? null) === (b.reason ?? null);
let wording = 0;
const sameProbe = (a, b) => {
  if (same(a, b)) return true;
  const ok = a.verdict === b.verdict && a.ed25519 === b.ed25519 && a.pq === b.pq && a.ed25519 === 'invalid'
    && a.reason?.startsWith('Ed25519: ') && b.reason?.startsWith('Ed25519: ');
  if (ok) wording++;
  return ok;
};
jobs.forEach((j, i) => {
  const opts = { trustedPublicKey: j.ed, trustedPqPublicKey: j.pqPin, allowClassical: j.allow };
  if (j.profile !== undefined) opts.receiptProfile = j.profile;
  if (j.alg !== undefined) opts.pqAlgorithm = j.alg;
  const ts = verifyPqRecord(j.receipt, j.pq, opts);
  const p = py[i];
  counts[ts.verdict]++;
  if (!(j.expected !== null ? same(ts, p) : sameProbe(ts, p))) {
    divergences++;
    console.log(`  DIVERGE ${j.label}`);
    console.log(`    ts: ${JSON.stringify(ts)}`);
    console.log(`    py: ${JSON.stringify(p)}`);
  } else if (j.expected !== null) {
    if (!same(ts, j.expected)) {
      wrong++;
      console.log(`  WRONG ${j.label}: expected ${JSON.stringify(j.expected)}, both gave ${JSON.stringify(ts)}`);
    } else {
      console.log(`  ok   ${j.label}: ${ts.verdict} ed25519=${ts.ed25519} pq=${ts.pq}${ts.reason ? ` "${ts.reason}"` : ''}`);
    }
  }
  if (j.mustFail && ts.verdict === 'QUANTUM_READY') {
    wrong++;
    console.log(`  WRONG ${j.label}: a change to a bound member, a pin or an option left the pair QUANTUM_READY`);
  }
});
const mustFail = jobs.filter((j) => j.mustFail).length;
console.log(`  ${mustFail} probes change a bound member, a pin or an option; none may be QUANTUM_READY`);

const tmp = mkdtempSync(join(tmpdir(), 'pq-record-sweep-'));
let cliAgree = 0;
let noAlg = 0;
const EXIT = { QUANTUM_READY: 0, INVALID: 1, CLASSICAL_ONLY: 3 };
for (const [label, v] of vectors) {
  if (!isObj(v.receipt) || typeof v.trusted_public_key !== 'string') continue; // the CLIs refuse these with exit 2 by design
  if (v.pq_algorithm === null && (v.pq_record !== null || v.trusted_pq_public_key !== null)) {
    // No pinned algorithm with a key or companion: both CLIs refuse with exit 2 (never inferred).
    noAlg++;
    continue;
  }
  const rf = join(tmp, 'receipt.json');
  const sf = join(tmp, 'pq-record.json');
  writeFileSync(rf, JSON.stringify(v.receipt));
  const flags = ['--profile', 'pq-record', '--json', '--key', v.trusted_public_key,
    '--receipt-profile', v.receipt_profile];
  if (v.pq_algorithm !== null) flags.push('--pq-algorithm', v.pq_algorithm);
  if (v.trusted_pq_public_key !== null) flags.push('--pq-key', v.trusted_pq_public_key);
  if (v.pq_record !== null) {
    writeFileSync(sf, JSON.stringify(v.pq_record));
    flags.push('--pq-sidecar', sf);
  }
  if (v.allow_classical) flags.push('--allow-classical');
  const env = { ...process.env, PYTHONPATH: PY, PYTHONIOENCODING: 'utf-8' };
  const t = spawnSync('node', [join(ROOT, 'packages/verify-receipt/bin/aqta-verify-receipt.js'), rf, ...flags]);
  const p = spawnSync(PYTHON, ['-m', 'aqta_verify_receipt', rf, ...flags], { env });
  const human = flags.filter((x) => x !== '--json');
  const th = spawnSync('node', [join(ROOT, 'packages/verify-receipt/bin/aqta-verify-receipt.js'), rf, ...human]);
  const ph = spawnSync(PYTHON, ['-m', 'aqta_verify_receipt', rf, ...human], { env });
  let tj = null; let pj = null;
  try { tj = JSON.parse(t.stdout.toString()); pj = JSON.parse(p.stdout.toString()); } catch { /* reported below */ }
  const UNSAFE = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/;
  const ok = tj && pj && t.status === p.status && t.stdout.equals(p.stdout)
    && t.status === EXIT[v.expect.verdict] && tj.verdict === v.expect.verdict && tj.reason === v.expect.reason
    && th.status === t.status && ph.status === t.status && th.stdout.equals(ph.stdout)
    && !UNSAFE.test(th.stdout.toString());
  if (ok) cliAgree++;
  else {
    wrong++;
    console.log(`  CLI DIVERGE ${label}: ts exit ${t.status} ${t.stdout}${t.stderr} | py exit ${p.status} ${p.stdout}${p.stderr}`);
  }
}
rmSync(tmp, { recursive: true, force: true });
const cliTotal = vectors.filter(([, v]) => isObj(v.receipt) && typeof v.trusted_public_key === 'string').length - noAlg;
console.log(`  CLI: ${cliAgree}/${cliTotal} vectors give the same exit code and byte-identical --json and default output from both CLIs`);

console.log(`\n${jobs.length} cases (${vectors.length} vectors + ${jobs.length - vectors.length} probes): `
  + `${counts.QUANTUM_READY} QUANTUM_READY, ${counts.CLASSICAL_ONLY} CLASSICAL_ONLY, ${counts.INVALID} INVALID; `
  + `${divergences} divergences, ${wrong} wrong verdicts; `
  + `${wording} probes where only the base verifiers' Ed25519 failure wording differs`);
process.exit(divergences === 0 && wrong === 0 ? 0 : 1);
