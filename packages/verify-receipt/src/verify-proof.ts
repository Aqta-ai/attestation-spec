#!/usr/bin/env node
/**
 * aqta-verify-proof
 *
 * Checks a transparency proof offline. Separate from aqta-verify-receipt
 * because the questions are different: a receipt asks "did the issuer assert
 * this", a proof asks "is this entry in the issuer's log, and has that log
 * only ever grown". Conflating them into one command invites a reader to think
 * a valid signature answered the second question. It does not.
 *
 *   aqta-verify-proof inclusion.json --sth sth.json --key <pinned> --record receipt.json
 *   aqta-verify-proof consistency.json --sth old.json --sth new.json --key <pinned>
 *   aqta-verify-proof sth.json --key <published key>
 *   curl -s https://api.aqta.ai/v1/public/transparency/proof/<id> |
 *     aqta-verify-proof - --sth sth.json --key <pinned> --record receipt.json
 *
 * Exit 0 valid, 1 invalid, 2 usage or IO, 3 not authenticated: an inclusion or
 * consistency proof whose arithmetic holds but whose root is not a signed head
 * verified under the pinned key, or (inclusion) whose leaf is not bound to a
 * record or leaf hash the caller supplied. Exit 3 is never a pass.
 */
import { readFileSync } from 'fs';
import {
  assessHistory,
  verifySignedTreeHead,
} from './transparency.js';
import { authenticateConsistency, authenticateInclusion } from './proof-auth.js';
import { jsonLine, termText, tooDeep } from './clitext.js';

const USAGE = `aqta-verify-proof <file|-> [--key <base64url>] [--sth <head.json>]...
                  [--record <record.json> | --leaf-hash <hex>] [--json] [-q]

  Detects the document type from its fields:
    audit_path        an RFC 6962 inclusion proof
    consistency_path  an RFC 6962 consistency proof
    signature         a signed tree head, which needs --key
    heads             a history bundle (several heads, consistency and
                      inclusion proofs), which needs --key

  A proof document is not signed, so its own root proves nothing. An
  inclusion proof is valid only with a signed tree head at the same size
  (--sth, checked under --key) and the record it is about (--record) or its
  leaf hash (--leaf-hash). A consistency proof needs a signed head for each
  end. Without them the result is "not authenticated", exit 3.

  Exit 0 valid, 1 invalid, 2 usage or IO, 3 not authenticated.

  A proof establishes that what you were shown is in the log. It does not
  establish that what you were not shown is irrelevant.
`;

/** Record-derived text for the terminal: controls and bidi overrides become '?'. */
const clean = (s: string): string => termText(s);

function fail(msg: string): never {
  process.stderr.write(`aqta-verify-proof: ${clean(msg)}\n`);
  process.exit(2);
}

/** Reads and parses one JSON document with the same rules for every input. */
function readJson(file: string, what: string): unknown {
  let raw: string;
  const where = file === '-' ? 'stdin' : file;
  try {
    // Bytes first, then a fatal decoder. readFileSync(…, 'utf8') replaced invalid
    // sequences with U+FFFD, so a file that was never signed could decode back onto
    // the signed payload and verify. ignoreBOM keeps a BOM in the text so JSON.parse
    // rejects it, as Python does. Reported under the bounty, 12 September 2026.
    const bytes = file === '-' ? readFileSync(0) : readFileSync(file);
    raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch (err) {
    if (err instanceof TypeError) fail(`cannot read ${where}: not valid UTF-8`);
    fail(`cannot read ${where}`);
  }
  if (tooDeep(raw)) fail(what === 'input' ? 'input too deeply nested' : `${what} ${where}: input too deeply nested`);
  try {
    return JSON.parse(raw);
  } catch {
    fail(what === 'input' ? 'input is not valid JSON' : `${what} ${where}: not valid JSON`);
  }
}

function main(): void {
  const args = process.argv.slice(2);
  let file = '';
  let key: string | undefined;
  const sthFiles: string[] = [];
  let recordFile: string | undefined;
  let leafHashArg: string | undefined;
  let asJson = false;
  let quiet = false;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--key') key = args[++i];
    else if (a === '--sth') {
      const v = args[++i];
      if (v === undefined) fail('--sth needs a file');
      sthFiles.push(v);
    } else if (a === '--record') {
      recordFile = args[++i];
      if (recordFile === undefined) fail('--record needs a file');
    } else if (a === '--leaf-hash') {
      leafHashArg = args[++i];
      if (leafHashArg === undefined) fail('--leaf-hash needs a value');
    } else if (a === '--json') asJson = true;
    else if (a === '-q' || a === '--quiet') quiet = true;
    else if (a === '-h' || a === '--help') {
      process.stdout.write(USAGE);
      process.exit(0);
    } else if (!file) file = a;
    else fail(`unexpected argument ${a}`);
  }
  if (!file) {
    process.stderr.write(USAGE);
    process.exit(2);
  }
  if (sthFiles.length > 0 && !key) fail('--sth needs --key <published key> to check the head');
  if (recordFile !== undefined && leafHashArg !== undefined) fail('use --record or --leaf-hash, not both');
  if ([file, ...sthFiles, ...(recordFile !== undefined ? [recordFile] : [])].filter((f) => f === '-').length > 1) {
    fail('only one input can be read from stdin');
  }

  const doc = readJson(file, 'input') as Record<string, unknown>;
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) {
    fail('input must be a JSON object');
  }

  // Some endpoints wrap the proof in an envelope; accept either shape. Only
  // an object counts as an envelope: a signed tree head carries a string
  // "proof" hint naming the endpoint, and unwrapping that crashed the check
  // (4 Sep 2026). A document is its own envelope unless a nested object says
  // otherwise.
  const isEnvelope = (v: unknown): v is Record<string, unknown> =>
    typeof v === 'object' && v !== null && !Array.isArray(v);
  const candidate = [doc.proof, doc.inclusion_proof, doc.consistency_proof].find(isEnvelope);
  const inner = (candidate ?? doc) as Record<string, unknown>;

  let kind: string;
  let result: { valid: boolean; reason?: string; verdict?: string };
  let status: string | undefined;

  const isProof = !('heads' in inner) && ('audit_path' in inner || 'consistency_path' in inner);
  if (!isProof && (sthFiles.length > 0 || recordFile !== undefined || leafHashArg !== undefined)) {
    fail('--sth, --record and --leaf-hash apply only to an inclusion or consistency proof');
  }
  if (isProof && !('audit_path' in inner) && (recordFile !== undefined || leafHashArg !== undefined)) {
    fail('--record and --leaf-hash apply only to an inclusion proof');
  }

  if ('heads' in inner) {
    kind = 'history bundle';
    if (!key) fail('a history bundle needs --key <published key>');
    result = assessHistory(inner, key);
  } else if (isProof) {
    const heads = sthFiles.map((f) => readJson(f, 'signed head'));
    let r;
    if ('audit_path' in inner) {
      kind = 'inclusion proof';
      const record = recordFile !== undefined ? readJson(recordFile, 'record') : undefined;
      r = authenticateInclusion(inner, {
        trustedPublicKey: key,
        heads,
        ...(recordFile !== undefined ? { record } : {}),
        ...(leafHashArg !== undefined ? { leafHash: leafHashArg } : {}),
      });
    } else {
      kind = 'consistency proof';
      r = authenticateConsistency(inner, { trustedPublicKey: key, heads });
    }
    status = r.status;
    result = { valid: r.status === 'valid', reason: r.reason };
  } else if ('signature' in inner && 'root_hash' in inner) {
    kind = 'signed tree head';
    if (!key) fail('a signed tree head needs --key <published key>');
    result = verifySignedTreeHead(inner, key);
  } else {
    fail('unrecognised document: expected audit_path, consistency_path, or a signed tree head');
  }

  if (!quiet) {
    if (asJson) {
      process.stdout.write(
        jsonLine({
          valid: result.valid,
          kind,
          ...(status !== undefined ? { status } : {}),
          reason: result.valid ? null : result.reason ?? 'verification failed',
          ...(result.verdict ? { verdict: result.verdict } : {}),
        }) + '\n'
      );
    } else {
      const unauth = status === 'unauthenticated';
      const mark = result.valid ? '✓ valid' : unauth ? '! not authenticated' : '✕ invalid';
      const verdict = result.verdict ? ` [${result.verdict}]` : '';
      const signed = result.valid && status === 'valid'
        ? kind === 'inclusion proof'
          ? ': root signed by the pinned key, leaf bound'
          : ': both roots signed by the pinned key'
        : '';
      const detail = result.valid
        ? `${kind}${verdict}${signed}`
        : `${kind}${verdict}: ${result.reason ?? 'verification failed'}`;
      process.stdout.write(`${mark}  ${clean(detail)}\n`);
    }
  }
  process.exit(result.valid ? 0 : status === 'unauthenticated' ? 3 : 1);
}

main();
