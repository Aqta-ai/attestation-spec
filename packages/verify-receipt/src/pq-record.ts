/**
 * The pq-record profile (spec/PQ-RECORD-v1.md, DRAFT; verifier 1.5.0).
 *
 * A receipt (ATTESTATION-v1 or ACTION-v1) keeps its Ed25519 signature and its
 * exact bytes. A detached companion, PQ-RECORD-v1, carries an ML-DSA-65 or
 * ML-DSA-87 signature (FIPS 204, pure, empty context) over
 *
 *   "aqta-record-pq-v1|" || pq_algorithm || "|" || receipt_profile || "|"
 *   || SHA-256(canonical JSON of the whole receipt, signature included)
 *
 * The digest covers the receipt's `signature` member, so the post-quantum
 * signature binds that exact Ed25519 signature.
 *
 * AND, never OR: QUANTUM_READY only if both verify against keys the caller
 * pinned. No companion is INVALID unless allowClassical is set, and then
 * CLASSICAL_ONLY. The receipt profile and the pinned algorithm are named by the
 * caller, never inferred from shape. The Python implementation must agree on
 * every vector (scripts/pq-record-interop-sweep.mjs).
 *
 * ML-DSA-65 and ML-DSA-87 come from @noble/post-quantum, pinned to 0.7.1 and loaded lazily:
 * it is ESM-only and needs Node 20.19 or later. On older Node this profile
 * fails closed (INVALID, with a reason naming the requirement) and every other
 * profile keeps working. No lattice arithmetic is implemented here.
 */
import { createHash } from 'node:crypto';
import { _internal, verifyReceipt } from './index';
import { isCanonicalB64url, B64URL_STRICT } from './b64url';

export const PQ_RECORD_VERSION = 'pq-record-1';
export const PQ_RECORD_PREFIX = 'aqta-record-pq-v1|';
export const RECEIPT_PROFILES = ['ATTESTATION-v1', 'ACTION-v1'] as const;
export type ReceiptProfile = (typeof RECEIPT_PROFILES)[number];
export const PQ_RECORD_MEMBERS = ['v', 'receipt_profile', 'receipt_sha256', 'pq_algorithm', 'pq_key_id', 'pq_signature'] as const;
const HEX64 = /^[0-9a-f]{64}$/;

export interface PqRecordResult {
  verdict: 'QUANTUM_READY' | 'CLASSICAL_ONLY' | 'INVALID';
  ed25519: 'valid' | 'invalid' | 'not_checked';
  pq: 'valid' | 'invalid' | 'absent' | 'not_checked';
  reason: string | null;
}
export interface PqRecordOptions {
  /** The pinned Ed25519 issuer key, base64url. */
  trustedPublicKey: unknown;
  /** The pinned post-quantum key, base64url (1952 bytes for ML-DSA-65, 2592 for ML-DSA-87). */
  trustedPqPublicKey?: unknown;
  /** ATTESTATION-v1 (default) or ACTION-v1. */
  receiptProfile?: unknown;
  /**
   * The algorithm the post-quantum key is pinned for: ML-DSA-65 or ML-DSA-87. No default: a companion
   * checked without it is INVALID (no pinned post-quantum algorithm). Never inferred from a length.
   */
  pqAlgorithm?: unknown;
  /** A missing companion is CLASSICAL_ONLY instead of INVALID. Never makes anything QUANTUM_READY. */
  allowClassical?: boolean;
}

/**
 * Algorithm name -> key id prefix, public key bytes, signature bytes. A name
 * not in this table is refused, never skipped. The algorithm is always the one
 * the caller pinned and the companion declares; lengths are checked against it
 * and never used to guess it. SLH-DSA-SHA2-128s (key id prefix aqta-pqrh-) is
 * reserved by the draft but not implemented by 1.5.0.
 */
export const PQ_RECORD_ALGORITHMS: Record<string, { keyIdPrefix: string; publicKeyBytes: number; signatureBytes: number }> = {
  'ML-DSA-65': { keyIdPrefix: 'aqta-pqr-', publicKeyBytes: 1952, signatureBytes: 3309 },
  'ML-DSA-87': { keyIdPrefix: 'aqta-pqr87-', publicKeyBytes: 2592, signatureBytes: 4627 },
};
const isAlg = (a: unknown): a is string =>
  typeof a === 'string' && Object.prototype.hasOwnProperty.call(PQ_RECORD_ALGORITHMS, a);

type Verifier = { verify(sig: Uint8Array, msg: Uint8Array, pk: Uint8Array, opts?: { context?: Uint8Array }): boolean };
const loaded: Record<string, Verifier | null> = {};
function loadMlDsa(alg: string): Verifier | null {
  if (!(alg in loaded)) {
    try {
      // ESM-only package; require(esm) works on Node >= 20.19.
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      const mod = require('@noble/post-quantum/ml-dsa.js');
      const v = alg === 'ML-DSA-65' ? mod.ml_dsa65 : alg === 'ML-DSA-87' ? mod.ml_dsa87 : undefined;
      loaded[alg] = v === undefined ? null : (v as Verifier);
    } catch {
      loaded[alg] = null;
    }
  }
  return loaded[alg];
}

/** null when canonical; otherwise the reason, using the same rule as every 1.4.3 signature and key decode. */
function b64urlProblem(value: unknown): string | null {
  if (typeof value !== 'string' || !B64URL_STRICT.test(value) || value.length % 4 === 1) return 'not base64url';
  if (!isCanonicalB64url(value)) return 'non-canonical base64url';
  return null;
}
const fromB64url = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, 'base64url'));

/** The algorithm's key id prefix followed by the first 16 hex characters of SHA-256 over the raw public key. */
export function pqRecordKeyId(publicKey: Uint8Array, algorithm: string): string {
  const alg = PQ_RECORD_ALGORITHMS[algorithm];
  if (alg === undefined) throw new Error('unsupported post-quantum algorithm');
  return alg.keyIdPrefix + createHash('sha256').update(publicKey).digest('hex').slice(0, 16);
}

/** SHA-256 over the canonical JSON of the whole receipt, signature included. */
export function receiptDigest(receipt: unknown): Uint8Array {
  const bytes = Buffer.from(_internal.canonicalValue(receipt), 'utf8');
  return new Uint8Array(createHash('sha256').update(bytes).digest());
}

/** The exact bytes the companion signs. */
export function pqRecordMessage(receiptProfile: string, digest: Uint8Array, algorithm: string): Uint8Array {
  return new Uint8Array(Buffer.concat([
    Buffer.from(`${PQ_RECORD_PREFIX}${algorithm}|${receiptProfile}|`, 'ascii'),
    Buffer.from(digest),
  ]));
}

function checkPq(receipt: Record<string, unknown>, companion: unknown, profile: string, pinned: unknown, pinnedAlg: string | null):
  ['valid' | 'invalid' | 'absent', string | null] {
  if (companion === undefined || companion === null) return ['absent', null];
  // No default algorithm: the caller names the one its key is pinned for, never inferred.
  if (pinnedAlg === null) return ['invalid', 'no pinned post-quantum algorithm'];
  if (typeof companion !== 'object' || Array.isArray(companion)) return ['invalid', 'pq-record must be a JSON object'];
  const s = companion as Record<string, unknown>;
  const keys = Object.keys(s);
  if (keys.length !== PQ_RECORD_MEMBERS.length || !PQ_RECORD_MEMBERS.every((k) => Object.prototype.hasOwnProperty.call(s, k))) {
    return ['invalid', 'pq-record members must be exactly v, receipt_profile, receipt_sha256, pq_algorithm, pq_key_id, pq_signature'];
  }
  if (!PQ_RECORD_MEMBERS.every((k) => typeof s[k] === 'string')) return ['invalid', 'pq-record members must be strings'];
  if (s.v !== PQ_RECORD_VERSION) return ['invalid', 'unsupported pq-record version'];
  if (!isAlg(s.pq_algorithm)) return ['invalid', 'unsupported pq_algorithm'];
  const alg = s.pq_algorithm;
  if (alg !== pinnedAlg) return ['invalid', 'pq_algorithm does not match the pinned post-quantum algorithm'];
  const { publicKeyBytes, signatureBytes } = PQ_RECORD_ALGORITHMS[alg];
  if (s.receipt_profile !== profile) return ['invalid', 'pq-record names a different receipt profile'];
  if (pinned === undefined || pinned === null) return ['invalid', 'no pinned post-quantum key'];
  let bad = b64urlProblem(pinned);
  if (bad !== null) return ['invalid', `pinned post-quantum key: ${bad}`];
  const pk = fromB64url(pinned as string);
  if (pk.length !== publicKeyBytes) return ['invalid', `pinned post-quantum key length != ${publicKeyBytes} bytes`];
  bad = b64urlProblem(s.pq_signature);
  if (bad !== null) return ['invalid', `pq_signature: ${bad}`];
  const sig = fromB64url(s.pq_signature as string);
  if (sig.length !== signatureBytes) return ['invalid', `pq_signature length != ${signatureBytes} bytes`];
  if (s.pq_key_id !== pqRecordKeyId(pk, alg)) return ['invalid', 'pq_key_id does not match the pinned post-quantum key'];
  if (!HEX64.test(s.receipt_sha256 as string)) return ['invalid', 'receipt_sha256 must be 64 lowercase hex characters'];
  let digest: Uint8Array;
  try {
    digest = receiptDigest(receipt);
  } catch {
    return ['invalid', 'receipt is not canonicalisable'];
  }
  if (s.receipt_sha256 !== Buffer.from(digest).toString('hex')) return ['invalid', 'pq-record is bound to a different receipt'];
  const v = loadMlDsa(alg);
  if (v === null) return ['invalid', `${alg} unavailable: needs @noble/post-quantum 0.7.1 on Node 20.19 or later`];
  let ok = false;
  try {
    // Pure ML-DSA, empty context (FIPS 204 section 5.3, ctx of length 0).
    ok = v.verify(sig, pqRecordMessage(profile, digest, alg), pk) === true;
  } catch {
    ok = false;
  }
  return ok ? ['valid', null] : ['invalid', 'post-quantum signature check failed'];
}

/**
 * Verify a receipt and its PQ-RECORD-v1 companion (null or undefined when there
 * is none) under the pq-record profile. Both keys are pinned by the caller;
 * keys embedded in either record are never trusted on their own.
 */
export function verifyPqRecord(receipt: unknown, pqRecord: unknown, opts: PqRecordOptions): PqRecordResult {
  const profile = opts.receiptProfile === undefined ? 'ATTESTATION-v1' : opts.receiptProfile;
  if (typeof profile !== 'string' || !(RECEIPT_PROFILES as readonly string[]).includes(profile)) {
    return { verdict: 'INVALID', ed25519: 'not_checked', pq: 'not_checked', reason: 'unsupported receipt profile' };
  }
  const pinnedAlg = opts.pqAlgorithm === undefined || opts.pqAlgorithm === null ? null : opts.pqAlgorithm;
  if (pinnedAlg !== null && !isAlg(pinnedAlg)) {
    return { verdict: 'INVALID', ed25519: 'not_checked', pq: 'not_checked', reason: 'unsupported pinned post-quantum algorithm' };
  }
  if (typeof receipt !== 'object' || receipt === null || Array.isArray(receipt)) {
    return { verdict: 'INVALID', ed25519: 'not_checked', pq: 'not_checked', reason: 'receipt must be a JSON object' };
  }
  const r = receipt as Record<string, unknown>;
  let edValid: boolean;
  let edReason: string | undefined;
  if (typeof opts.trustedPublicKey !== 'string' || opts.trustedPublicKey === '') {
    edValid = false;
    edReason = 'no pinned Ed25519 key';
  } else {
    const ed = verifyReceipt(r, profile === 'ACTION-v1'
      ? { trustedPublicKey: opts.trustedPublicKey, profile: 'ACTION-v1' }
      : { trustedPublicKey: opts.trustedPublicKey });
    edValid = ed.valid;
    edReason = ed.reason;
  }
  const edStatus = edValid ? 'valid' : 'invalid';
  const [pqStatus, pqReason] = checkPq(r, pqRecord, profile, opts.trustedPqPublicKey, pinnedAlg);

  if (edStatus !== 'valid') {
    return { verdict: 'INVALID', ed25519: edStatus, pq: pqStatus, reason: `Ed25519: ${edReason}` };
  }
  if (pqStatus === 'absent') {
    return opts.allowClassical === true
      ? { verdict: 'CLASSICAL_ONLY', ed25519: edStatus, pq: pqStatus, reason: 'no post-quantum signature; classical only' }
      : { verdict: 'INVALID', ed25519: edStatus, pq: pqStatus,
          reason: 'post-quantum signature missing; the pq-record profile requires it' };
  }
  if (pqStatus !== 'valid') {
    return { verdict: 'INVALID', ed25519: edStatus, pq: pqStatus, reason: `post-quantum: ${pqReason}` };
  }
  return { verdict: 'QUANTUM_READY', ed25519: edStatus, pq: pqStatus, reason: null };
}
