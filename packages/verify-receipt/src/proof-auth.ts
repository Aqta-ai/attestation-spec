/**
 * Authenticated proof checks: what aqta-verify-proof reports as "valid".
 *
 * verifyInclusionProof and verifyConsistencyProof (./transparency.ts) check
 * the Merkle arithmetic against the roots the proof document itself carries.
 * That document is unsigned, so anyone can build a self-consistent proof for a
 * leaf the log never held, with a root of their choosing, and the arithmetic
 * passes. Until 1.4.4 the CLI printed "valid inclusion proof" for exactly that
 * (red-team finding, 5 December 2026).
 *
 * Here a proof is VALID only when:
 *   - the arithmetic holds;
 *   - every root it relies on is the root of a signed tree head that verifies
 *     under the pinned issuer key, at the same tree size; and
 *   - for inclusion, the leaf is bound to something the caller holds: the
 *     record itself, whose log entry is hashed here, or a leaf hash.
 * Missing evidence is UNAUTHENTICATED, never valid. Contradicting evidence (a
 * signed head at the proof's size with a different root, a leaf that is not
 * the record's) is INVALID.
 *
 * The check order is a cross-implementation contract with the Python module
 * aqta_verify_receipt.proof_auth: the first failure wins, and both name the
 * same reason for the same input. scripts/transparency-interop-sweep.mjs
 * holds them to it over test-vectors/transparency/authenticated.
 */
import { _internal } from './index.js';
import {
  leafHash,
  verifyConsistencyProof,
  verifyInclusionProof,
  verifySignedTreeHead,
} from './transparency.js';

export type ProofStatus = 'valid' | 'invalid' | 'unauthenticated';

export interface AuthenticatedProofResult {
  status: ProofStatus;
  reason?: string;
}

export interface ProofEvidence {
  /** The pinned issuer key every head must verify under. */
  trustedPublicKey?: string;
  /** Signed tree heads the caller obtained (for example from /v1/public/transparency/sth). */
  heads?: unknown[];
  /** Inclusion only: the record the proof is about. Its log entry is hashed here. */
  record?: unknown;
  /** Inclusion only: the expected leaf hash, 64 lowercase hex, when the record is not to hand. */
  leafHash?: string;
}

const HEX64 = /^[0-9a-f]{64}$/;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/** Log entry tags (spec/CHECKPOINT-v1.md section 6), by the record's `v`. */
function entryTag(v: unknown): number | null {
  if (typeof v === 'number' && v === 1) return 0x00; // ATTESTATION-v1 receipt
  if (v === 'action-1') return 0x02;
  if (v === 'use-1') return 0x03;
  if (v === 'checkpoint-1') return 0x04;
  return null;
}

function u64be(n: number): Uint8Array {
  const out = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    out[i] = n % 256;
    n = Math.floor(n / 256);
  }
  return out;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/**
 * The RFC 6962 leaf hash, as lowercase hex, of a record's public log entry.
 *
 * ACTION-v1, USE-v1 and CHECKPOINT-v1 entries are
 *   tag || uint64be(len(payload)) || payload || utf8(signature)
 * (spec/CHECKPOINT-v1.md section 6). An ATTESTATION-v1 receipt entry carries
 * an anchor field first, empty for a receipt that names no anchor:
 *   0x00 || uint64be(0) || uint64be(len(payload)) || payload || utf8(signature)
 * The payload is the canonical signed bytes. The entry type is chosen by the
 * record's `v`; a wrong choice can only produce a leaf that does not match.
 * A receipt bound to an anchor has a different entry: pass its leaf hash.
 */
export function recordLeafHash(record: unknown): { leaf?: string; reason?: string } {
  if (typeof record !== 'object' || record === null || Array.isArray(record)) {
    return { reason: 'record must be an object' };
  }
  const r = record as Record<string, unknown>;
  const tag = entryTag(r.v);
  if (tag === null) {
    return { reason: 'record type has no log entry this tool can derive (receipt, action, use or checkpoint)' };
  }
  if (typeof r.signature !== 'string') return { reason: 'record must carry a string signature' };
  const payloadObj: Record<string, unknown> = { ...r };
  delete payloadObj.signature;
  let payload: Uint8Array;
  try {
    payload = new TextEncoder().encode(_internal.canonicalValue(payloadObj));
  } catch {
    return { reason: 'record is not canonicalisable' };
  }
  // TextEncoder would write U+FFFD for a lone surrogate where Python's encoder
  // refuses; both refuse.
  if (LONE_SURROGATE.test(r.signature)) return { reason: 'record is not canonicalisable' };
  const sig = new TextEncoder().encode(r.signature);
  const head = tag === 0x00 ? [new Uint8Array([0x00]), u64be(0)] : [new Uint8Array([tag])];
  const entry = concat([...head, u64be(payload.length), payload, sig]);
  return { leaf: Buffer.from(leafHash(entry)).toString('hex') };
}

type Head = { tree_size: number; root_hash: string };

/** Verifies every head; the first that fails names the reason. */
function verifiedHeads(
  heads: Array<[string, unknown]>,
  key: string
): { heads: Head[]; reason?: string } {
  const out: Head[] = [];
  for (const [label, h] of heads) {
    const r = verifySignedTreeHead(h, key);
    if (!r.valid) return { heads: out, reason: `${label}: ${r.reason ?? 'verification failed'}` };
    const hh = h as Record<string, unknown>;
    out.push({ tree_size: hh.tree_size as number, root_hash: hh.root_hash as string });
  }
  return { heads: out };
}

/** 'ok', 'missing', or the contradiction for one (size, root) pair. */
function rootStatus(heads: Head[], size: number, root: string): 'ok' | 'missing' | string {
  const atSize = heads.filter((h) => h.tree_size === size);
  if (atSize.some((h) => h.root_hash === root)) return 'ok';
  if (atSize.length > 0) {
    return `the signed head at tree size ${size} has a different root: this proof does not match the signed log`;
  }
  return 'missing';
}

function headList(ev: ProofEvidence): Array<[string, unknown]> {
  const list = Array.isArray(ev.heads) ? ev.heads : [];
  return list.map((h, i) => [`signed head ${i}`, h] as [string, unknown]);
}

/**
 * An inclusion proof, authenticated. Order: the arithmetic; the expected leaf
 * (malformed record or leaf hash); every head under the key (an embedded head
 * first, when the proof document carries its own signature); a contradicting
 * head; a leaf mismatch; then what is missing, root before leaf.
 */
export function authenticateInclusion(proof: unknown, ev: ProofEvidence = {}): AuthenticatedProofResult {
  const math = verifyInclusionProof(proof);
  if (!math.valid) return { status: 'invalid', reason: math.reason ?? 'verification failed' };
  const p = proof as Record<string, unknown>;

  let expected: string | undefined;
  if (ev.record !== undefined) {
    const d = recordLeafHash(ev.record);
    if (d.leaf === undefined) return { status: 'invalid', reason: d.reason ?? 'record has no log entry' };
    expected = d.leaf;
  }
  if (ev.leafHash !== undefined) {
    if (typeof ev.leafHash !== 'string' || !HEX64.test(ev.leafHash)) {
      return { status: 'invalid', reason: 'leaf hash must be 64 lowercase hex characters' };
    }
    if (expected !== undefined && expected !== ev.leafHash) {
      return { status: 'invalid', reason: 'the supplied leaf hash is not the supplied record\'s' };
    }
    expected = ev.leafHash;
  }

  // A proof document that carries its own signature is offering itself as a
  // signed head. Before 1.4.4 that signature was never checked.
  const heads = headList(ev);
  if (p.signature !== undefined) heads.unshift(['embedded tree head', proof]);
  let verified: Head[] = [];
  if (heads.length > 0) {
    if (typeof ev.trustedPublicKey !== 'string') {
      return { status: 'unauthenticated', reason: 'root not authenticated: a signed head was given but no pinned key to check it' };
    }
    const v = verifiedHeads(heads, ev.trustedPublicKey);
    if (v.reason !== undefined) return { status: 'invalid', reason: v.reason };
    verified = v.heads;
  }

  const root = rootStatus(verified, p.tree_size as number, p.root_hash as string);
  if (root !== 'ok' && root !== 'missing') return { status: 'invalid', reason: root };
  if (expected !== undefined && expected !== p.leaf_hash) {
    return {
      status: 'invalid',
      reason: ev.record !== undefined
        ? 'leaf_hash is not the supplied record\'s log entry'
        : 'leaf_hash does not match the supplied leaf hash',
    };
  }
  if (root === 'missing') {
    return {
      status: 'unauthenticated',
      reason: verified.length === 0
        ? 'root not authenticated: no signed tree head given'
        : `root not authenticated: no signed head at tree size ${p.tree_size as number}`,
    };
  }
  if (expected === undefined) {
    return { status: 'unauthenticated', reason: 'leaf not bound: no record or leaf hash given' };
  }
  return { status: 'valid' };
}

/**
 * A consistency proof, authenticated: both endpoints must be signed heads.
 * Order: the arithmetic; every head; a contradicting head (old, then new);
 * then a missing endpoint (old, then new).
 */
export function authenticateConsistency(proof: unknown, ev: ProofEvidence = {}): AuthenticatedProofResult {
  const math = verifyConsistencyProof(proof);
  if (!math.valid) return { status: 'invalid', reason: math.reason ?? 'verification failed' };
  const p = proof as Record<string, unknown>;

  const heads = headList(ev);
  let verified: Head[] = [];
  if (heads.length > 0) {
    if (typeof ev.trustedPublicKey !== 'string') {
      return { status: 'unauthenticated', reason: 'roots not authenticated: a signed head was given but no pinned key to check it' };
    }
    const v = verifiedHeads(heads, ev.trustedPublicKey);
    if (v.reason !== undefined) return { status: 'invalid', reason: v.reason };
    verified = v.heads;
  }
  const oldRoot = rootStatus(verified, p.old_size as number, p.old_root as string);
  const newRoot = rootStatus(verified, p.new_size as number, p.new_root as string);
  for (const s of [oldRoot, newRoot]) {
    if (s !== 'ok' && s !== 'missing') return { status: 'invalid', reason: s };
  }
  if (verified.length === 0) {
    return { status: 'unauthenticated', reason: 'roots not authenticated: no signed tree head given' };
  }
  if (oldRoot === 'missing') {
    return { status: 'unauthenticated', reason: `roots not authenticated: no signed head at tree size ${p.old_size as number}` };
  }
  if (newRoot === 'missing') {
    return { status: 'unauthenticated', reason: `roots not authenticated: no signed head at tree size ${p.new_size as number}` };
  }
  return { status: 'valid' };
}
