// Cross-implementation sweep for canonical base64url (2 Dec 2026).
//
// The final character of an 86-character Ed25519 signature carries four unused
// bits, and of a 43-character key two. A decoder ignores them, so before 1.4.3
// both reference verifiers accepted up to 16 spellings of one genuine
// signature. Not a forgery (the decoded bytes are identical), but it broke the
// rule that strict base64url gives every signature and key exactly one
// accepted spelling.
//
// For EVERY vector of every profile (ATTESTATION-v1, ACTION-v1, chain,
// complete, witnessed, public and per-org signed tree heads) this sweep runs
// the vector itself, then derives one probe per non-zero pattern of unused
// bits on every signed field it carries (signature, public_key,
// approver_public_key, head_signature, log_public_key, at any depth) and on
// every relying-party key input (the pinned key, approver_keys,
// executor_keys, witness_keys). Each item goes through both reference
// verifiers (TypeScript in-process, Python in one subprocess batch), and the
// sweep requires:
//   - the same verdict and the same reason from both implementations;
//   - the verdict the vector's directory names, for the vector itself;
//   - that no probe of an accepted vector is accepted.
// ATTESTATION-v1 and ACTION-v1 records are checked twice, under the pinned key
// and integrity-only with the embedded key, because a pin compares the key as
// a string and so hides the key's own spelling rule.
//
//   node scripts/b64url-interop-sweep.mjs
//
// SWEEP_IMPL_ROOT=<another checkout> runs that checkout's verifiers over this
// tree's vectors, to count what an older release accepted. Exit 0 only when
// clean.

import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const IMPL = process.env.SWEEP_IMPL_ROOT || ROOT;
const DIST = join(IMPL, 'packages/verify-receipt/dist');
const PY = join(IMPL, 'packages/verify-receipt-py/src');
const V = join(ROOT, 'test-vectors');

const { verifyReceipt } = await import(join(DIST, 'index.js'));
const { verifyChain } = await import(join(DIST, 'chain.js'));
const { verifyComplete } = await import(join(DIST, 'complete.js'));
const { verifyWitnessed } = await import(join(DIST, 'witnessed.js'));
const { verifySignedTreeHead } = await import(join(DIST, 'transparency.js'));

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const SIGNED_FIELDS = new Set(['signature', 'public_key', 'approver_public_key', 'head_signature', 'log_public_key']);
const KEY_PARAMS = ['approver_keys', 'executor_keys', 'witness_keys'];
const ATT_PIN = 'alWzEnrA_z9McN9z_MFfQCnH9mVgOwRZ26wrI7oix4E';
const ACT_PIN = 'pOaccW6Csyo1POtxjixPH80oux9--YC1tzzaENT4vQ0';
const pinFrom = (index) => readFileSync(index, 'utf8').match(/issuer key[^`]*`([A-Za-z0-9_-]+)`/)[1];
const CHAIN_PIN = pinFrom(join(V, 'chain/INDEX.md'));
const E79_PIN = pinFrom(join(V, 'complete/INDEX.md'));

/** Unused-bit mask of the final character, or 0 when the length has none. */
function unusedMask(s) {
  const rem = s.length % 4;
  return rem === 2 ? 0x0f : rem === 3 ? 0x03 : 0;
}

/** Every non-canonical spelling of a canonical base64url value. */
function spellings(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]+$/.test(s)) return [];
  const mask = unusedMask(s);
  const i = ALPHABET.indexOf(s[s.length - 1]);
  if (mask === 0 || (i & mask) !== 0) return [];
  const out = [];
  for (let m = 1; m <= mask; m++) out.push([m, s.slice(0, -1) + ALPHABET[i | m]]);
  return out;
}

const clone = (x) => JSON.parse(JSON.stringify(x));

/**
 * Paths to every signed base64url field, at any depth. A signed tree head's own
 * `public_key` member is skipped: it is outside the signed bytes and no
 * verifier reads it (the head verifies under the pinned key, which the probes
 * below do respell), so respelling it changes nothing that is checked.
 */
function signedPaths(node, path = [], family = '') {
  const out = [];
  if (family === 'sth' && path.length === 0 && node && typeof node === 'object') {
    const { public_key: _unread, ...rest } = node;
    return signedPaths(rest, path);
  }
  if (Array.isArray(node)) node.forEach((x, i) => out.push(...signedPaths(x, [...path, i])));
  else if (node && typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) {
      if (SIGNED_FIELDS.has(k) && typeof v === 'string') out.push([...path, k]);
      else out.push(...signedPaths(v, [...path, k]));
    }
  }
  return out;
}

function setAt(obj, path, value) {
  let o = obj;
  for (const p of path.slice(0, -1)) o = o[p];
  o[path[path.length - 1]] = value;
}
const getAt = (obj, path) => path.reduce((o, p) => o[p], obj);

// ---- the vectors ------------------------------------------------------------------------------------------------

const jobs = [];
const vectors = [];

function listJson(dir) {
  return existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith('.json')).sort() : [];
}

for (const [dir, expectValid] of [['valid', true], ['invalid', false]]) {
  for (const f of listJson(join(V, dir))) {
    const rec = JSON.parse(readFileSync(join(V, dir, f), 'utf8'));
    vectors.push({ label: `att/${dir}/${f}`, family: 'receipt', subject: rec, params: { pin: ATT_PIN }, expect: expectValid });
    vectors.push({ label: `att/${dir}/${f} [embedded key]`, family: 'receipt', subject: rec, params: { pin: null }, expect: null });
  }
  for (const f of listJson(join(V, 'action', dir))) {
    const rec = JSON.parse(readFileSync(join(V, 'action', dir, f), 'utf8'));
    const p = { profile: 'ACTION-v1' };
    vectors.push({ label: `action/${dir}/${f}`, family: 'receipt', subject: rec, params: { ...p, pin: ACT_PIN }, expect: expectValid });
    vectors.push({ label: `action/${dir}/${f} [embedded key]`, family: 'receipt', subject: rec, params: { ...p, pin: null }, expect: null });
  }
  for (const f of listJson(join(V, 'transparency', dir)).filter((x) => x.startsWith('sth'))) {
    const head = JSON.parse(readFileSync(join(V, 'transparency', dir, f), 'utf8'));
    vectors.push({ label: `transparency/${dir}/${f}`, family: 'sth', subject: head, params: { pin: head._trusted_public_key }, expect: expectValid });
  }
}
for (const [family, pin] of [['chain', CHAIN_PIN], ['complete', E79_PIN], ['witnessed', E79_PIN]]) {
  for (const kind of ['pass', 'fail', 'incomplete']) {
    for (const f of listJson(join(V, family, kind))) {
      const { bundle, ...rest } = JSON.parse(readFileSync(join(V, family, kind, f), 'utf8'));
      vectors.push({ label: `${family}/${kind}/${f}`, family, subject: bundle, params: { ...rest, pin }, expect: kind.toUpperCase() });
    }
  }
}

let probes = 0;
for (const v of vectors) {
  jobs.push({ ...v, base: v.label, probe: false });
  for (const path of signedPaths(v.subject, [], v.family)) {
    for (const [m, s] of spellings(getAt(v.subject, path))) {
      const subject = clone(v.subject);
      setAt(subject, path, s);
      jobs.push({ ...v, subject, label: `${v.label} :: ${path.join('.')} bits=${m}`, base: v.label, probe: true, expect: null });
      probes++;
    }
  }
  if (typeof v.params.pin === 'string' && v.params.pin) {
    for (const [m, s] of spellings(v.params.pin)) {
      jobs.push({ ...v, params: { ...v.params, pin: s }, label: `${v.label} :: pinned key bits=${m}`, base: v.label, probe: true, expect: null });
      probes++;
    }
  }
  for (const k of KEY_PARAMS) {
    const keys = v.params[k];
    if (!Array.isArray(keys)) continue;
    keys.forEach((key, i) => {
      for (const [m, s] of spellings(key)) {
        const changed = [...keys];
        changed[i] = s;
        jobs.push({ ...v, params: { ...v.params, [k]: changed }, label: `${v.label} :: ${k}[${i}] bits=${m}`, base: v.label, probe: true, expect: null });
        probes++;
      }
    });
  }
}

// ---- both implementations ---------------------------------------------------------------------------------------

function tsRun(j) {
  const p = j.params;
  const pin = p.pin ?? undefined;
  switch (j.family) {
    case 'receipt': {
      const opts = pin ? { trustedPublicKey: pin } : { allowUntrustedEmbeddedKey: true };
      if (p.profile) opts.profile = p.profile;
      const r = verifyReceipt(j.subject, opts);
      return { ok: r.valid, verdict: r.valid ? 'VALID' : 'INVALID', reason: r.reason ?? null };
    }
    case 'sth': {
      const r = verifySignedTreeHead(j.subject, pin ?? '');
      return { ok: r.valid, verdict: r.valid ? 'VALID' : 'INVALID', reason: r.reason ?? null };
    }
    case 'chain': {
      const r = verifyChain(j.subject, { trustedPublicKey: pin, approverKeys: p.approver_keys });
      return { ok: r.verdict === 'PASS', verdict: r.verdict, reason: r.reason ?? null };
    }
    case 'complete': {
      const r = verifyComplete(j.subject, { trustedPublicKey: pin, reviewFrom: p.review_from ?? undefined,
        reviewTo: p.review_to ?? undefined, executorKeys: p.executor_keys });
      return { ok: r.verdict === 'PASS', verdict: r.verdict, reason: r.reason ?? null };
    }
    case 'witnessed': {
      const opts = { trustedPublicKey: pin, witnessKeys: p.witness_keys };
      if ('tolerance_seconds' in p) opts.toleranceSeconds = p.tolerance_seconds;
      const r = verifyWitnessed(j.subject, opts);
      return { ok: r.verdict === 'PASS', verdict: r.verdict, reason: r.reason ?? null };
    }
    default:
      throw new Error(j.family);
  }
}

function pyBatch(items) {
  const script = `
import json, sys
sys.path.insert(0, ${JSON.stringify(PY)})
from aqta_verify_receipt import verify_receipt, verify_chain, verify_complete, verify_witnessed
from aqta_verify_receipt.transparency import verify_signed_tree_head
out = []
for j in json.load(sys.stdin):
    p, f, s = j["params"], j["family"], j["subject"]
    pin = p.get("pin")
    if f == "receipt":
        kw = {"trusted_public_key": pin} if pin else {"allow_untrusted_embedded_key": True}
        if p.get("profile"):
            kw["profile"] = p["profile"]
        r = verify_receipt(s, **kw)
        out.append({"ok": r.valid, "verdict": "VALID" if r.valid else "INVALID", "reason": r.reason})
        continue
    if f == "sth":
        r = verify_signed_tree_head(s, pin or "")
        out.append({"ok": r.valid, "verdict": "VALID" if r.valid else "INVALID", "reason": r.reason})
        continue
    if f == "chain":
        r = verify_chain(s, trusted_public_key=pin, approver_keys=p.get("approver_keys"))
    elif f == "complete":
        r = verify_complete(s, trusted_public_key=pin, review_from=p.get("review_from"),
                            review_to=p.get("review_to"), executor_keys=p.get("executor_keys"))
    else:
        kw = {"tolerance_seconds": p["tolerance_seconds"]} if "tolerance_seconds" in p else {}
        r = verify_witnessed(s, trusted_public_key=pin, witness_keys=p.get("witness_keys"), **kw)
    out.append({"ok": r.verdict == "PASS", "verdict": r.verdict, "reason": r.reason})
sys.stdout.write(json.dumps(out))
`;
  const out = execFileSync('python3', ['-c', script], { input: JSON.stringify(items), maxBuffer: 1 << 30 });
  return JSON.parse(out.toString());
}

const py = pyBatch(jobs.map(({ family, subject, params }) => ({ family, subject, params })));

// Vectors whose reason wording already differs by design (see
// action-interop-sweep.mjs): verdicts must agree, wording may not.
const baseWording = new Map();
let divergences = 0;
let wrong = 0;
let accepted = 0;
const baseOk = new Map();
const perFamily = {};

jobs.forEach((j, i) => {
  const ts = tsRun(j);
  const p = py[i];
  const fam = (perFamily[j.family] ??= { vectors: 0, probes: 0 });
  fam[j.probe ? 'probes' : 'vectors']++;
  if (!j.probe) {
    baseOk.set(j.label, ts.ok);
    baseWording.set(j.label, ts.reason === p.reason);
  }
  const wordingExempt = baseWording.get(j.base) === false && ts.reason !== p.reason;
  if (ts.verdict !== p.verdict || (ts.reason !== p.reason && !wordingExempt)) {
    divergences++;
    console.log(`  DIVERGE ${j.label}\n    ts: ${JSON.stringify(ts)}\n    py: ${JSON.stringify(p)}`);
    return;
  }
  if (!j.probe && j.expect !== null) {
    const got = j.family === 'receipt' || j.family === 'sth' ? ts.ok : ts.verdict;
    if (got !== j.expect) {
      wrong++;
      console.log(`  WRONG ${j.label}: expected ${j.expect}, both gave ${ts.verdict} (${ts.reason})`);
    }
  }
  if (j.probe && ts.ok) {
    accepted++;
    console.log(`  ACCEPTED ${j.label}: a non-canonical spelling verified`);
  }
});

for (const [f, c] of Object.entries(perFamily)) {
  console.log(`  ${f.padEnd(10)} ${String(c.vectors).padStart(4)} vector runs  ${String(c.probes).padStart(6)} probes`);
}
console.log(`\n${vectors.length} vector runs, ${probes} derived probes, ${jobs.length} items through both implementations`);
console.log(`${divergences} divergences, ${wrong} wrong vector verdicts, ${accepted} non-canonical spellings accepted`);
const clean = divergences === 0 && wrong === 0 && accepted === 0;
console.log(clean ? 'B64URL SWEEP CLEAN: both implementations agree, every vector is correct, and no non-canonical spelling verifies'
  : 'B64URL SWEEP FAILED');
process.exit(clean ? 0 : 1);
