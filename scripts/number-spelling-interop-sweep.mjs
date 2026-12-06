// Cross-implementation sweep for the spelling of JSON numbers in proof wrappers.
//
// A JSON number has more than one spelling: 11, 11.0 and 1.1e1 are one number.
// A JavaScript parser returns the same value for all three, so the TypeScript
// verifier never sees the spelling. A Python parser returns an int for the
// first and a float for the other two. Until 1.5.1 the Python proof verifier
// required an int, so a signed tree head whose tree_size was written 11.0
// verified in TypeScript and was refused in Python.
//
// No earlier sweep could see that, because each one parsed a vector in
// JavaScript and handed Python the result of JSON.stringify, which writes 11
// whatever the file said. This sweep hands both implementations the BYTES.
//
// Three parts, and exit 0 only when every one is clean:
//
//   1. Vectors. Every file in test-vectors/number-spelling through both
//      command-line verifiers as separate processes, with the arguments in
//      manifest.json. Same stdout byte for byte, same exit code, and the exit
//      code, verdict and reason the manifest expects.
//
//   2. Command-line mutants. Every numeric token of the passing vectors and
//      their support heads, rewritten in every spelling below, written to a
//      file and read by both command-line verifiers: aqta-verify-proof for a
//      head, a proof or a history bundle, and aqta-verify-receipt
//      --profile witnessed for a witnessed bundle. The TypeScript command is a
//      process per mutant. The Python command's own main() is called once per
//      mutant inside one Python process, on the same file, which is the code
//      the console script runs.
//
//   3. Library mutants. Every numeric token of every transparency, adversary,
//      authenticated and witnessed vector (the witnessed corpus is sampled, as
//      noted below), rewritten and parsed from bytes by each implementation's
//      own JSON parser, then given to the library. Same verdict and reason.
//
// A mutant is never required to pass or fail. It is required to get the same
// answer from both implementations.

import { readFileSync, readdirSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { spawn, spawnSync } from 'node:child_process';
import { availableParallelism } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const V = join(ROOT, 'test-vectors');
const NS = join(V, 'number-spelling');
// SWEEP_PY_SRC points the sweep at another Python source tree, to show that it
// fails against a release before 1.5.1.
const PY = process.env.SWEEP_PY_SRC ?? join(ROOT, 'packages/verify-receipt-py/src');
const PY_ENV = { ...process.env, PYTHONPATH: PY };
const TS_PROOF_CLI = join(ROOT, 'packages/verify-receipt/dist/verify-proof.js');
const TS_RECEIPT_CLI = join(ROOT, 'packages/verify-receipt/bin/aqta-verify-receipt.js');

const { verifyInclusionProof, verifyConsistencyProof, verifySignedTreeHead, assessHistory } = await import(
  join(ROOT, 'packages/verify-receipt/dist/transparency.js'));
const { authenticateInclusion, authenticateConsistency } = await import(
  join(ROOT, 'packages/verify-receipt/dist/proof-auth.js'));
const { verifyWitnessed } = await import(join(ROOT, 'packages/verify-receipt/dist/witnessed.js'));

const WITNESSED_PIN = readFileSync(join(V, 'witnessed/INDEX.md'), 'utf8')
  .split('Vector issuer key (pin it): `')[1].split('`')[0];

// The TypeScript half of part 3 runs in several copies of this script.
const WORKER = process.argv[2] === '--ts-library-worker';
const T0 = Date.now();
const problems = [];
const counts = { vectors: 0, cli: 0, library: 0 };

/* ------------------------------------------------------------------------ */
/* Numeric tokens and their spellings                                        */
/* ------------------------------------------------------------------------ */

/** Every JSON number token in a document, as byte offsets, with the member
    name it is the value of. Works on bytes so the offsets mean the same thing
    to Python: every structural character is ASCII, and no byte of a
    multi-byte UTF-8 sequence equals a quote or a backslash. */
function numberTokens(buf) {
  const s = buf.toString('latin1');
  const out = [];
  let lastString = null;
  let key = null;
  for (let i = 0; i < s.length;) {
    const c = s[i];
    if (c === '"') {
      let j = i + 1;
      while (j < s.length && s[j] !== '"') j += s[j] === '\\' ? 2 : 1;
      lastString = s.slice(i + 1, j);
      i = j + 1;
    } else if (c === ':') {
      key = lastString;
      i++;
    } else if (c === '-' || (c >= '0' && c <= '9')) {
      const m = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(s.slice(i, i + 64));
      out.push({ start: i, end: i + m[0].length, text: m[0], key });
      i += m[0].length;
    } else {
      if (c === ',' || c === '{' || c === '[') key = c === '[' ? key : null;
      i++;
    }
  }
  return out;
}

/** The same integer in exponent form with a fractional mantissa: 11 -> 1.1e1. */
function mantissaForm(t) {
  if (!/^[1-9]\d*$/.test(t)) return null;
  return t.length === 1 ? `${t}0e-1` : `${t[0]}.${t.slice(1)}e${t.length - 1}`;
}

/** Spellings that keep the value. Both implementations must reach the verdict
    they reach for the plain spelling, and above all the same one. */
function sameValue(t) {
  if (!/^(?:0|[1-9]\d*)$/.test(t)) return [];
  const out = [`${t}.0`, `${t}.000`, `${t}e0`, `${t}E0`, `${t}e+0`, `${t}.0e-0`,
    // Below the resolution of a double at this magnitude: parses to the integer.
    `${t}.0000000000000000000000001`];
  const m = mantissaForm(t);
  if (m) out.push(m);
  if (t === '0') out.push('-0', '-0.0');
  return out;
}

/** Spellings that change the value or are not a number at all. */
function otherValue(t) {
  const n = /^(?:0|[1-9]\d*)$/.test(t) ? BigInt(t) : null;
  const out = [`${t}.5`, `${t}.25e0`, `-${t}`, `-${t}.0`, `${t}e1`, `${t}e-1`, `${t}e400`, `${t}e-400`,
    `${t}.999999999999999999999999`,
    '9007199254740991', '9007199254740991.0', '9007199254740992', '9007199254740992.0', '9007199254740993',
    '1e16', '1e400', '-1', '0', '0.0',
    'true', 'false', 'null', `"${t}"`, `"${t}.0"`, `[${t}]`, '{}',
    // Not JSON. Both must refuse the document itself.
    `0${t}`, `+${t}`, `${t}.`, `.${t}`, '0x0B', 'NaN', 'Infinity', '-Infinity', `1_0`, '١١'];
  if (n !== null) out.push(String(n + 1n), `${n + 1n}.0`);
  return out;
}

const ALL = (t) => [...sameValue(t), ...otherValue(t)];
/** The spellings used where the corpus is large: one of each kind. */
const CORE = (t) => {
  const same = sameValue(t);
  return [same[0], same[2], mantissaForm(t), same[6], `${t}.5`, `-${t}`, 'true', `"${t}"`, 'null',
    '9007199254740992.0', `${t}e400`, /^(?:0|[1-9]\d*)$/.test(t) ? `${BigInt(t) + 1n}.0` : null].filter(Boolean);
};

const splice = (buf, tok, rep) =>
  Buffer.concat([buf.subarray(0, tok.start), Buffer.from(rep, 'utf8'), buf.subarray(tok.end)]);

/* ------------------------------------------------------------------------ */
/* Part 1: the vectors, both commands as processes                           */
/* ------------------------------------------------------------------------ */

function proofArgs(m, file) {
  const a = [file, '--json', '--key', m.key];
  for (const s of m.sth ?? []) a.push('--sth', join(NS, s));
  if (m.leaf_hash) a.push('--leaf-hash', m.leaf_hash);
  return a;
}
function witnessedArgs(m, file) {
  return [file, '--json', '--profile', 'witnessed', '--key', m.key, '--witness-keys', m.witness_keys.join(','),
    '--tolerance', String(m.tolerance_seconds)];
}
const argsFor = (m, file) => (m.tool === 'witnessed' ? witnessedArgs(m, file) : proofArgs(m, file));

function runTs(m, args) {
  const r = spawnSync('node', [m.tool === 'witnessed' ? TS_RECEIPT_CLI : TS_PROOF_CLI, ...args], { encoding: 'utf8' });
  return { exit: r.status, stdout: r.stdout };
}
function runPy(m, args) {
  const mod = m.tool === 'witnessed' ? 'aqta_verify_receipt' : 'aqta_verify_receipt.verify_proof';
  const r = spawnSync('python3', ['-m', mod, ...args], { encoding: 'utf8', env: PY_ENV });
  return { exit: r.status, stdout: r.stdout };
}

const manifest = JSON.parse(readFileSync(join(NS, 'manifest.json'), 'utf8'));
for (const m of WORKER ? [] : manifest) {
  const args = argsFor(m, join(NS, m.file));
  const ts = runTs(m, args);
  const py = runPy(m, args);
  counts.vectors++;
  if (ts.exit !== py.exit || ts.stdout !== py.stdout) {
    problems.push(`DIVERGENCE ${m.file}: ts exit=${ts.exit} ${ts.stdout.trim()} | py exit=${py.exit} ${py.stdout.trim()}`);
    continue;
  }
  let out;
  try { out = JSON.parse(ts.stdout.trim()); } catch {
    problems.push(`NO VERDICT ${m.file}: exit ${ts.exit}`);
    continue;
  }
  const wrong = Object.entries(m.expect).filter(([k, v]) => (k === 'exit' ? ts.exit : out[k] ?? null) !== v);
  if (wrong.length) {
    problems.push(`WRONG VERDICT ${m.file}: both say exit=${ts.exit} ${ts.stdout.trim()}, expected ${JSON.stringify(m.expect)}`);
  } else {
    console.log(`  ok   ${m.file}: exit=${ts.exit} ${ts.stdout.trim()}`);
  }
}

/* ------------------------------------------------------------------------ */
/* Part 2: mutants through both commands                                     */
/* ------------------------------------------------------------------------ */

const tmp = mkdtempSync(join(tmpdir(), 'aqta-number-spelling-'));
const cliJobs = [];   // { label, tool, args }
let serial = 0;

for (const m of WORKER ? [] : manifest.filter((x) => x.file.startsWith('pass/'))) {
  // The vector, with its own spellings undone, is the base: every token is
  // then rewritten from the plain integer.
  const plain = Buffer.from(JSON.stringify(JSON.parse(readFileSync(join(NS, m.file), 'utf8')), null, 1));
  for (const tok of numberTokens(plain)) {
    for (const rep of ALL(tok.text)) {
      const file = join(tmp, `m${serial++}.json`);
      writeFileSync(file, splice(plain, tok, rep));
      cliJobs.push({ label: `${m.file} ${tok.key}=${tok.text} -> ${rep}`, tool: m.tool, args: argsFor(m, file) });
    }
  }
  // And each signed head the proof is checked against, with the proof left alone.
  (m.sth ?? []).forEach((s, which) => {
    const head = readFileSync(join(NS, s));
    for (const tok of numberTokens(head)) {
      for (const rep of ALL(tok.text)) {
        const file = join(tmp, `m${serial++}.json`);
        writeFileSync(file, splice(head, tok, rep));
        const mm = { ...m, sth: undefined };
        const args = proofArgs(mm, join(NS, m.file));
        m.sth.forEach((orig, i) => args.push('--sth', i === which ? file : join(NS, orig)));
        cliJobs.push({ label: `${m.file} head ${s} ${tok.key}=${tok.text} -> ${rep}`, tool: m.tool, args });
      }
    }
  });
}

/* The Python command's main(), called once per job in one process. It reads
   the file from disk itself, parses it itself and writes its own stdout. */
const PY_CLI_BATCH = `
import contextlib, io, json, sys
sys.path.insert(0, ${JSON.stringify(PY)})
from aqta_verify_receipt import verify_proof
from aqta_verify_receipt import __main__ as receipt_cli
out = []
for job in json.load(sys.stdin):
    so, se = io.StringIO(), io.StringIO()
    code = None
    with contextlib.redirect_stdout(so), contextlib.redirect_stderr(se):
        try:
            if job["tool"] == "witnessed":
                code = receipt_cli.main(job["args"])
            else:
                verify_proof.main(job["args"])
        except SystemExit as e:
            code = e.code
        except BaseException as e:  # a traceback is a finding, not a verdict
            code = "crash: " + repr(e)
    out.append({"exit": code, "stdout": so.getvalue()})
sys.stdout.write(json.dumps(out))
`;
if (!WORKER) {
  const r = spawnSync('python3', ['-c', PY_CLI_BATCH], { input: JSON.stringify(cliJobs), encoding: 'utf8', maxBuffer: 1 << 30 });
  if (r.status !== 0) {
    problems.push(`PYTHON BATCH FAILED: ${String(r.stderr).trim().split('\n').pop()}`);
  } else {
    const py = JSON.parse(r.stdout);
    // One TypeScript process per mutant, several at a time.
    const tsOut = new Array(cliJobs.length);
    let next = 0;
    const worker = async () => {
      for (let i = next++; i < cliJobs.length; i = next++) {
        tsOut[i] = await new Promise((resolve) => {
          const job = cliJobs[i];
          const child = spawn('node', [job.tool === 'witnessed' ? TS_RECEIPT_CLI : TS_PROOF_CLI, ...job.args],
            { stdio: ['ignore', 'pipe', 'ignore'] });
          let stdout = '';
          child.stdout.setEncoding('utf8');
          child.stdout.on('data', (d) => { stdout += d; });
          child.on('close', (exit) => resolve({ exit, stdout }));
        });
      }
    };
    await Promise.all(Array.from({ length: Math.min(8, availableParallelism()) }, worker));
    cliJobs.forEach((job, i) => {
      const ts = tsOut[i];
      counts.cli++;
      if (ts.exit !== py[i].exit || ts.stdout !== py[i].stdout) {
        problems.push(`CLI DIVERGENCE ${job.label}: ts exit=${ts.exit} ${ts.stdout.trim()} | py exit=${py[i].exit} ${py[i].stdout.trim()}`);
      }
    });
  }
}
rmSync(tmp, { recursive: true, force: true });
if (!WORKER) console.log(`  ok   command-line mutants compared: ${counts.cli}`);

/* ------------------------------------------------------------------------ */
/* Part 3: mutants through both libraries, parsed from bytes                 */
/* ------------------------------------------------------------------------ */

const libFiles = [];   // { path, runner, edits: [[start, end, rep]], labels }
function addFile(path, runner, spellings, keep = () => true) {
  const buf = readFileSync(path);
  const toks = numberTokens(buf).filter((t) => t.key !== 'tolerance_seconds').filter(keep);
  const edits = [];
  const labels = [];
  for (const tok of toks) {
    for (const rep of spellings(tok.text)) {
      edits.push([tok.start, tok.end, rep]);
      labels.push(`${tok.key}=${tok.text} -> ${rep}`);
    }
  }
  if (edits.length) libFiles.push({ path, runner, edits, labels });
}
const list = (dir) => readdirSync(join(V, dir)).filter((f) => f.endsWith('.json')).sort().map((f) => join(V, dir, f));

for (const bucket of ['transparency/valid', 'transparency/invalid']) {
  for (const p of list(bucket)) {
    const name = p.split('/').pop();
    addFile(p, { kind: name.startsWith('inclusion') ? 'inclusion' : name.startsWith('sth') ? 'sth' : 'consistency' }, ALL);
  }
}
for (const p of list('transparency/adversary')) addFile(p, { kind: 'history' }, ALL);
for (const p of list('transparency/authenticated')) addFile(p, { kind: 'auth' }, ALL);
for (const m of manifest) {
  const p = join(NS, m.file);
  if (m.tool === 'witnessed') {
    addFile(p, { kind: 'witnessed', key: m.key, witness_keys: m.witness_keys, tolerance: m.tolerance_seconds }, ALL);
  } else {
    const doc = JSON.parse(readFileSync(p, 'utf8'));
    const kind = 'heads' in doc ? 'history' : 'audit_path' in doc ? 'auth-files' : 'consistency_path' in doc ? 'auth-files' : 'sth';
    addFile(p, { kind, key: m.key, sth: (m.sth ?? []).map((s) => join(NS, s)), leaf_hash: m.leaf_hash ?? null }, ALL);
  }
}
/* The witnessed corpus is 44 bundles and about 840 numeric tokens, and each
   verdict costs a dozen or more signature checks. Sampled so the sweep stays
   in minutes: every token of the passing bundles with one spelling of each
   kind, every spelling on the one-record bundle, and on the failing and
   incomplete bundles the first occurrence of each numeric member. */
for (const p of list('witnessed/pass')) {
  addFile(p, { kind: 'witnessed-wrapped' }, p.endsWith('005-one-record.json') ? ALL : CORE);
}
for (const bucket of ['witnessed/fail', 'witnessed/incomplete']) {
  for (const p of list(bucket)) {
    const seen = new Set();
    addFile(p, { kind: 'witnessed-wrapped' }, CORE, (t) => (seen.has(t.key) ? false : (seen.add(t.key), true)));
  }
}

const loadPlain = (path) => JSON.parse(readFileSync(path, 'utf8'));

function tsLibrary(runner, bytes) {
  let doc;
  try { doc = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); } catch { return { error: 'not JSON' }; }
  try {
    switch (runner.kind) {
      case 'sth': {
        const r = verifySignedTreeHead(doc, runner.key ?? doc._trusted_public_key ?? '');
        return { valid: r.valid, reason: r.reason ?? null };
      }
      case 'inclusion': { const r = verifyInclusionProof(doc); return { valid: r.valid, reason: r.reason ?? null }; }
      case 'consistency': { const r = verifyConsistencyProof(doc); return { valid: r.valid, reason: r.reason ?? null }; }
      case 'history': {
        const r = assessHistory(doc, runner.key ?? doc.trusted_public_key ?? '');
        return { valid: r.valid, verdict: r.verdict, reason: r.reason ?? null };
      }
      case 'auth': {
        const ev = { trustedPublicKey: doc.trusted_public_key ?? undefined, heads: doc.heads ?? [],
          ...(Object.prototype.hasOwnProperty.call(doc, 'record') ? { record: doc.record } : {}),
          ...(doc.leaf_hash !== undefined ? { leafHash: doc.leaf_hash } : {}) };
        const r = doc.kind === 'inclusion' ? authenticateInclusion(doc.proof, ev) : authenticateConsistency(doc.proof, ev);
        return { status: r.status, reason: r.reason ?? null };
      }
      case 'auth-files': {
        const ev = { trustedPublicKey: runner.key, heads: runner.sth.map(loadPlain),
          ...(runner.leaf_hash ? { leafHash: runner.leaf_hash } : {}) };
        const r = 'audit_path' in doc ? authenticateInclusion(doc, ev) : authenticateConsistency(doc, ev);
        return { status: r.status, reason: r.reason ?? null };
      }
      case 'witnessed': {
        const r = verifyWitnessed(doc, { trustedPublicKey: runner.key, witnessKeys: runner.witness_keys, toleranceSeconds: runner.tolerance });
        return { verdict: r.verdict, reason: r.reason ?? null };
      }
      case 'witnessed-wrapped': {
        const r = verifyWitnessed(doc.bundle, { trustedPublicKey: WITNESSED_PIN, witnessKeys: doc.witness_keys, toleranceSeconds: doc.tolerance_seconds });
        return { verdict: r.verdict, reason: r.reason ?? null };
      }
      default: throw new Error(`unknown runner ${runner.kind}`);
    }
  } catch (e) {
    return { crash: String(e) };
  }
}

if (WORKER) {
  const out = JSON.parse(readFileSync(0, 'utf8')).map((f) => {
    const buf = readFileSync(f.path);
    return f.edits.map(([start, end, rep]) => tsLibrary(f.runner, splice(buf, { start, end }, rep)));
  });
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
  await new Promise(() => {});
}

const PY_LIB_BATCH = `
import json, sys
sys.path.insert(0, ${JSON.stringify(PY)})
from aqta_verify_receipt import verify_witnessed
from aqta_verify_receipt.transparency import (
    verify_inclusion_proof, verify_consistency_proof, verify_signed_tree_head, assess_history)
from aqta_verify_receipt.proof_auth import authenticate_inclusion, authenticate_consistency

PIN = ${JSON.stringify(WITNESSED_PIN)}

def no_constants(token):
    # The guard both command-line verifiers apply: RFC 8259 has no NaN or Infinity.
    raise ValueError(token)

def load(raw):
    return json.loads(raw.decode("utf-8"), parse_constant=no_constants)

def run(runner, raw):
    try:
        doc = load(raw)
    except (ValueError, RecursionError):
        return {"error": "not JSON"}
    k = runner["kind"]
    if k == "sth":
        r = verify_signed_tree_head(doc, runner.get("key") or doc.get("_trusted_public_key") or "")
        return {"valid": r.valid, "reason": r.reason}
    if k == "inclusion":
        r = verify_inclusion_proof(doc); return {"valid": r.valid, "reason": r.reason}
    if k == "consistency":
        r = verify_consistency_proof(doc); return {"valid": r.valid, "reason": r.reason}
    if k == "history":
        r = assess_history(doc, runner.get("key") or doc.get("trusted_public_key") or "")
        return {"valid": r.valid, "verdict": r.verdict, "reason": r.reason}
    if k == "auth":
        if doc["kind"] == "inclusion":
            r = authenticate_inclusion(doc["proof"], trusted_public_key=doc.get("trusted_public_key"),
                heads=doc.get("heads", []), record=doc.get("record"), has_record="record" in doc,
                leaf_hash_hex=doc.get("leaf_hash"))
        else:
            r = authenticate_consistency(doc["proof"], trusted_public_key=doc.get("trusted_public_key"),
                heads=doc.get("heads", []))
        return {"status": r.status, "reason": r.reason}
    if k == "auth-files":
        heads = [load(open(p, "rb").read()) for p in runner["sth"]]
        if "audit_path" in doc:
            r = authenticate_inclusion(doc, trusted_public_key=runner["key"], heads=heads,
                leaf_hash_hex=runner.get("leaf_hash"))
        else:
            r = authenticate_consistency(doc, trusted_public_key=runner["key"], heads=heads)
        return {"status": r.status, "reason": r.reason}
    if k == "witnessed":
        r = verify_witnessed(doc, trusted_public_key=runner["key"], witness_keys=runner["witness_keys"],
            tolerance_seconds=runner["tolerance"])
        return {"verdict": r.verdict, "reason": r.reason}
    if k == "witnessed-wrapped":
        r = verify_witnessed(doc["bundle"], trusted_public_key=PIN, witness_keys=doc["witness_keys"],
            tolerance_seconds=doc["tolerance_seconds"])
        return {"verdict": r.verdict, "reason": r.reason}
    raise ValueError(k)

out = []
for f in json.load(sys.stdin):
    raw = open(f["path"], "rb").read()
    res = []
    for start, end, rep in f["edits"]:
        try:
            res.append(run(f["runner"], raw[:start] + rep.encode("utf-8") + raw[end:]))
        except BaseException as e:  # a traceback is a finding, not a verdict
            res.append({"crash": repr(e)})
    out.append(res)
sys.stdout.write(json.dumps(out))
`;
{
  const payload = libFiles.map(({ path, runner, edits }) => ({ path, runner, edits }));
  const run = (cmd, args, input) => new Promise((resolve) => {
    const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (status) => resolve({ status, stdout, stderr }));
    child.stdin.end(input);
  });
  // Python in one process; TypeScript in several, the files dealt out largest first.
  const n = Math.min(8, availableParallelism());
  const hands = Array.from({ length: n }, () => []);
  payload.map((f, i) => i).sort((a, b) => payload[b].edits.length - payload[a].edits.length)
    .forEach((i, turn) => hands[turn % n].push(i));
  const [pyRun, ...tsRuns] = await Promise.all([
    run('python3', ['-c', PY_LIB_BATCH], JSON.stringify(payload)),
    ...hands.map((hand) => run('node', [fileURLToPath(import.meta.url), '--ts-library-worker'],
      JSON.stringify(hand.map((i) => payload[i])))),
  ]);
  const failed = [pyRun, ...tsRuns].find((r) => r.status !== 0);
  if (failed) {
    problems.push(`LIBRARY BATCH FAILED: ${failed.stderr.trim().split('\n').pop()}`);
  } else {
    const py = JSON.parse(pyRun.stdout);
    const ts = new Array(payload.length);
    tsRuns.forEach((r, h) => JSON.parse(r.stdout).forEach((res, x) => { ts[hands[h][x]] = res; }));
    libFiles.forEach((f, i) => {
      const rel = f.path.slice(V.length + 1);
      f.edits.forEach((edit, j) => {
        const a = JSON.stringify(ts[i][j], Object.keys(ts[i][j]).sort());
        const b = JSON.stringify(py[i][j], Object.keys(py[i][j]).sort());
        counts.library++;
        if (a !== b || ts[i][j].crash !== undefined) {
          problems.push(`LIBRARY DIVERGENCE ${rel} ${f.labels[j]}: ts=${a} py=${b}`);
        }
      });
    });
  }
}
console.log(`  ok   library mutants compared: ${counts.library}`);

console.log(`\nvectors: ${counts.vectors}, command-line mutants: ${counts.cli}, library mutants: ${counts.library}, ${Math.round((Date.now() - T0) / 1000)}s`);
if (problems.length) {
  for (const p of problems.slice(0, 200)) console.log(`  ${p}`);
  if (problems.length > 200) console.log(`  ... and ${problems.length - 200} more`);
  console.log(`\nSWEEP FAILED: ${problems.length} problem(s)`);
  process.exit(1);
}
console.log('SWEEP CLEAN: both implementations agree on every spelling, and every vector has its expected verdict');
