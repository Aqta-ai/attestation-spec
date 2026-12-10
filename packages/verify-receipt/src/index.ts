/**
 * aqta-verify-receipt
 *
 * Offline verifier for Seal attestation receipts (ATTESTATION-v1).
 * Verifies the Ed25519 signature on a receipt using only the published
 * public key: no dependency on any third-party server.
 *
 * Spec: https://github.com/Aqta-ai/attestation-spec/blob/main/spec/ATTESTATION-v1.md
 */

import nacl from 'tweetnacl';
import naclUtil from 'tweetnacl-util';
import { B64URL_STRICT, isCanonicalB64url } from './b64url.js';

/** Required top-level fields of an ATTESTATION-v1 receipt. */
export interface AttestationReceipt {
  v: number;
  attestation_id: string;
  trace_id: string;
  org_id: string;
  request_hash: string;
  model: string;
  outcome: 'ALLOWED' | 'BLOCKED' | 'SUPPRESSED' | 'PASSED';
  policy_applied: string[];
  cost_prevented_eur: number;
  timestamp: string;
  public_key: string;
  signature: string;
}

/**
 * Required top-level fields of an ACTION-v1 record (spec/ACTION-v1.md §4).
 *
 * Every field is a string or an array of strings by design: the profile has
 * no numeric fields, so the number-canonicalisation divergence class cannot
 * occur here.
 */
export interface ActionRecord {
  v: string;
  action_id: string;
  org_id: string;
  session_id: string;
  intent_hash: string;
  agent: string;
  tool: string;
  args_hash: string;
  outcome: 'ALLOWED' | 'BLOCKED';
  policy_applied: string[];
  timestamp: string;
  public_key: string;
  signature: string;
}

export interface VerifyOptions {
  /**
   * Trusted issuer public key (base64url, no padding). Required to check who
   * issued the receipt: the receipt must carry this key and verify under it.
   *
   * Omit only with `allowUntrustedEmbeddedKey: true` for integrity-only
   * checks against whatever key the receipt embeds (anyone can self-sign).
   */
  trustedPublicKey?: string;

  /**
   * If true, verify against the receipt's embedded `public_key` without
   * pinning an issuer. Result includes `keySource: "untrusted"`. Default
   * false: without `trustedPublicKey`, verification fails.
   */
  allowUntrustedEmbeddedKey?: boolean;

  /**
   * If true, unknown top-level fields in the receipt cause rejection. Default
   * true per spec §4: "Verifiers MUST reject receipts containing unknown
   * top-level fields."
   */
  strictFields?: boolean;

  /**
   * Name of a non-ATTESTATION-v1 envelope the caller is deliberately
   * verifying. Foreign envelopes carry their own field sets, so none of
   * ATTESTATION-v1's structural or semantic rules apply; naming one here is
   * how a caller says it understands that. Without it, a foreign envelope is
   * rejected rather than silently verified under weaker rules.
   */
  envelope?: EnvelopeFormat;

  /**
   * Verification profile to apply. ACTION-v1 §7 forbids auto-detection by
   * field shape, so the caller must name the profile explicitly; without it,
   * an ACTION-v1 record is rejected by the ATTESTATION-v1 rules. Mutually
   * exclusive with `envelope`: a profile applies the full structural and
   * semantic rule set, never the signature-only foreign-envelope path.
   */
  profile?: 'ACTION-v1';
}

export type KeySource = 'pinned' | 'untrusted';

export interface VerifyResult {
  /** Which envelope format was recognised, when one was. */
  envelope?: EnvelopeFormat;
  valid: boolean;
  reason?: string;
  /** Present when `valid` is true. */
  keySource?: KeySource;
}

const ALLOWED_OUTCOMES: ReadonlySet<string> = new Set([
  'ALLOWED',
  'BLOCKED',
  'SUPPRESSED',
  'PASSED',
]);

const REQUIRED_FIELDS: ReadonlySet<string> = new Set([
  'v',
  'attestation_id',
  'trace_id',
  'org_id',
  'request_hash',
  'model',
  'outcome',
  'policy_applied',
  'cost_prevented_eur',
  'timestamp',
  'public_key',
  'signature',
]);

/**
 * ACTION-v1 outcomes (spec §5). SUPPRESSED and PASSED are ATTESTATION-v1
 * outcomes only: an action record attests an authorisation decision, which
 * is either granted or refused.
 */
const ACTION_OUTCOMES: ReadonlySet<string> = new Set(['ALLOWED', 'BLOCKED']);

/**
 * ACTION-v1 required fields (spec §4). Iteration order is the presence-check
 * order shared with the Python verifier; both implementations must emit the
 * same missing-field reason for the same record.
 */
const ACTION_REQUIRED_FIELDS: ReadonlySet<string> = new Set([
  'v',
  'action_id',
  'org_id',
  'session_id',
  'intent_hash',
  'agent',
  'tool',
  'args_hash',
  'outcome',
  'policy_applied',
  'timestamp',
  'public_key',
  'signature',
]);

/** Decode a base64url string (no padding) into a Uint8Array. */
function base64urlDecode(s: string): Uint8Array {
  const padded = s + '='.repeat((4 - (s.length % 4)) % 4);
  const b64 = padded.replace(/-/g, '+').replace(/_/g, '/');
  return naclUtil.decodeBase64(b64);
}

/** Foreign envelopes carry standard base64, optionally padded (anchor-v1). */
const B64_ANY = /^[A-Za-z0-9_+/-]+=*$/;

/**
 * Reject a signature or public key not spelled as base64url without padding
 * (spec §4). `base64urlDecode` pads and re-alphabets before decoding, so it
 * would otherwise accept padded or standard-alphabet spellings of the same
 * bytes; `signature` is not covered by the signature, so each accepted
 * spelling is a distinct byte string for one decision. The same holds for the
 * unused low bits of the final character, so the spelling must also be
 * canonical (./b64url.ts, 2 Dec 2026). The Python verifier is strict here, and
 * the reason string matches so both agree byte for byte.
 */
function base64urlStrictReason(sig: unknown, pub: unknown): string | null {
  const bad = (s: unknown) => !isCanonicalB64url(s);
  return bad(sig) || bad(pub) ? 'signature decode error: not base64url' : null;
}

/**
 * Canonical JSON serialisation per ATTESTATION-v1 §6.
 *
 * Equivalent to Python's:
 *   json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
 *
 * This function handles only the receipt shape (flat object with scalar +
 * array values). It is NOT a general-purpose canonical-JSON library.
 */
function canonicalise(payload: Record<string, unknown>): Uint8Array {
  return new TextEncoder().encode(canonicalValue(payload));
}

/**
 * RFC 3339 with an explicit offset, range-checked without Date.
 *
 * Must stay character-for-character identical to _RFC3339_OFFSET in the Python
 * verifier; the two implementations agreeing on what a timestamp is is the
 * whole point of having two. Identical text is not identical behaviour: here
 * `\d` is ASCII only and `$` matches only at the end of the input, so the
 * Python side compiles with re.ASCII and matches with fullmatch().
 */
const RFC3339_OFFSET =
  /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])[Tt ]([01]\d|2[0-3]):[0-5]\d:([0-5]\d|60)(\.\d+)?([Zz]|[+-]([01]\d|2[0-3]):[0-5]\d)$/;

/** Matches an unpaired surrogate, which has no UTF-8 encoding. */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/**
 * The deepest array and object nesting canonicalValue accepts, counting the
 * record itself as depth 1. Matches the Python verifier and the CLIs'
 * pre-parse limit (./clitext.ts): Python raised RecursionError on deep input,
 * and this side overflowed the stack at a different depth.
 */
const MAX_NESTING = 64;

function canonicalValue(v: unknown, depth = 0): string {
  if (typeof v === 'object' && v !== null && depth + 1 > MAX_NESTING) {
    throw new Error('nesting too deep');
  }
  if (v === null || v === undefined) {
    return 'null';
  }
  if (Array.isArray(v)) {
    return '[' + v.map((x) => canonicalValue(x, depth + 1)).join(',') + ']';
  }
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error('non-finite number');
    // JSON.stringify implements ECMA-262 Number::toString, which is exactly
    // the number grammar RFC 8785 (JCS) 3.2.2.3 specifies. Python's default
    // float repr does not agree with it below 1e-4, so the Python verifier
    // implements this algorithm rather than the reverse.
    return JSON.stringify(v);
  }
  if (typeof v === 'string') {
    // JSON.stringify escapes a lone surrogate to \uXXXX and would happily sign
    // it, while a UTF-8 encoder cannot represent it at all. Rejecting in both
    // implementations is the only way they agree on such a receipt.
    if (LONE_SURROGATE.test(v)) throw new Error('string contains an unpaired surrogate');
    return JSON.stringify(v);
  }
  if (typeof v === 'boolean') {
    return JSON.stringify(v);
  }
  if (typeof v === 'object') {
    // Nested objects sort too. No conformant receipt nests, but Python sorted
    // recursively and this did not, so the two would have diverged the moment
    // a field ever did.
    const o = v as Record<string, unknown>;
    return (
      '{' +
      Object.keys(o)
        .sort()
        .map((k) => `${JSON.stringify(k)}:${canonicalValue(o[k], depth + 1)}`)
        .join(',') +
      '}'
    );
  }
  throw new Error(`not canonicalisable: ${typeof v}`);
}

/**
 * Verify a Seal attestation receipt.
 *
 * Pinning is required by default. A self-signed receipt must not return
 * `valid: true` unless `allowUntrustedEmbeddedKey` is set.
 *
 * @param receipt  The full receipt object (including `signature`).
 * @param options  Verification constraints.
 * @returns        `{ valid: true, keySource }` if the signature is valid under
 *                 the pinned (or explicitly allowed embedded) public key;
 *                 otherwise `{ valid: false, reason: string }`.
 *
 * @example
 *   const result = verifyReceipt(receipt, {
 *     trustedPublicKey: '9Y3Eiq6V8QjRDUM5nPqSwKIOPQaoEU4SbagfYFdvWa4',
 *   });
 *   if (!result.valid) throw new Error(`Receipt invalid: ${result.reason}`);
 */
/**
 * Envelope formats this verifier can read.
 *
 * The point of accepting more than one is that an auditor should install a
 * single tool, not one per issuer. The formats differ only in which fields
 * carry the signature and the signer's key, and in base64 versus base64url
 * encoding, which `base64urlDecode` already normalises. The canonicalisation
 * rule is the same in both: sorted keys, no whitespace, literal UTF-8.
 */
export type EnvelopeFormat = 'ATTESTATION-v1' | 'anchor-v1' | 'ACTION-v1';

/**
 * Envelopes the shared signature path can carry. ACTION-v1 is deliberately
 * absent: it is a verification profile with its own structural and semantic
 * rules, never a signature-only envelope, and `detectEnvelope` never
 * returns it. It appears in `EnvelopeFormat` only so `VerifyResult.envelope`
 * can name it on success.
 */
type SignedEnvelope = Exclude<EnvelopeFormat, 'ACTION-v1'>;

const ENVELOPE_FIELDS: Record<SignedEnvelope, { signature: string; publicKey: string }> = {
  'ATTESTATION-v1': { signature: 'signature', publicKey: 'public_key' },
  'anchor-v1': { signature: 'signature_b64', publicKey: 'public_key_b64' },
};

/** Identify an envelope by the field names it carries, or null if unrecognised. */
export function detectEnvelope(receipt: unknown): SignedEnvelope | null {
  if (typeof receipt !== 'object' || receipt === null) return null;
  const r = receipt as Record<string, unknown>;
  if (typeof r.signature === 'string' && typeof r.public_key === 'string') {
    return 'ATTESTATION-v1';
  }
  if (typeof r.signature_b64 === 'string' && typeof r.public_key_b64 === 'string') {
    return 'anchor-v1';
  }
  return null;
}

/** The Ed25519 group order L, RFC 8032 section 5.1. */
const ED25519_L =
  7237005577332262213973186563042994240857116359379907606001950938285454250989n;

/**
 * RFC 8032 5.1.7 requires the signature scalar S to decode in [0, L).
 *
 * tweetnacl omits this check, so 16 byte-distinct signatures verified for any
 * one receipt: S, S+L, ... S+15L. No forgery, since producing any of them
 * needs a genuine signature over unchanged content, but the two published
 * verifiers returned different verdicts on identical bytes, and a transparency
 * log that keys a leaf on receipt bytes would see 16 distinct leaves for one
 * decision.
 */
function canonicalScalar(sig: Uint8Array): boolean {
  let s = 0n;
  for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(sig[i]);
  return s < ED25519_L;
}

/** Curve25519 field prime p = 2^255 - 19. */
const ED25519_P = (1n << 255n) - 19n;
/** y of the order-8 point whose encoding begins c717 (RFC 8032 Edwards form). */
const ED25519_Y8 =
  0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7n;

/**
 * True when a 32-byte Edwards encoding names a point of order 1, 2, 4 or 8.
 *
 * The eight such points have y in {0, 1, p-1, Y8, p-Y8}. The sign bit is
 * cleared and y reduced mod p, so non-canonical spellings (y + p) are caught
 * as well. A small-order public key lets a signature with S = 0 verify for any
 * message; a small-order R is refused alongside it, as libsodium does. Taming
 * the many EdDSAs, Chalkias et al., eprint 2020/1244. Pure integer arithmetic,
 * so the Python verifier applies the identical rule (`_small_order_point`).
 */
function smallOrderPoint(enc: Uint8Array): boolean {
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(enc[i]);
  y = (y & ((1n << 255n) - 1n)) % ED25519_P;
  return y === 0n || y === 1n || y === ED25519_P - 1n || y === ED25519_Y8 || y === ED25519_P - ED25519_Y8;
}

/**
 * Signature check shared by every envelope.
 *
 * Deliberately makes no claim about the receipt's meaning: it answers only
 * "were these bytes signed by this key". Format-specific structural rules,
 * such as ATTESTATION-v1's twelve-field requirement, are applied by the
 * caller before this runs.
 */
function verifySignedEnvelope(
  r: Record<string, unknown>,
  envelope: SignedEnvelope,
  options: VerifyOptions
): VerifyResult {
  const fields = ENVELOPE_FIELDS[envelope];
  const pinned = options.trustedPublicKey;
  const allowUntrusted = options.allowUntrustedEmbeddedKey === true;

  if (pinned === undefined && !allowUntrusted) {
    return {
      valid: false,
      reason:
        'trustedPublicKey required (pass allowUntrustedEmbeddedKey for integrity-only)',
    };
  }

  const embeddedKey = r[fields.publicKey] as string;
  if (pinned !== undefined && pinned !== embeddedKey) {
    return { valid: false, reason: 'public key does not match trusted key' };
  }

  const payload: Record<string, unknown> = { ...r };
  delete payload[fields.signature];

  let canonical: Uint8Array;
  try {
    canonical = canonicalise(payload);
  } catch (e) {
    return { valid: false, reason: `failed to canonicalise: ${String(e)}` };
  }

  // Foreign envelopes carry standard base64, so the alphabet and padding are
  // relaxed here and nowhere else, matching Python's _b64_any_decode.
  const anyBad = (v: unknown) => typeof v !== 'string' || !B64_ANY.test(v);
  if (anyBad(r[fields.signature]) || anyBad(embeddedKey)) {
    return { valid: false, reason: 'signature decode error: not base64' };
  }
  try {
    const sig = base64urlDecode(r[fields.signature] as string);
    const pub = base64urlDecode(embeddedKey);
    if (sig.length !== 64) return { valid: false, reason: 'signature length != 64 bytes' };
    if (pub.length !== 32) return { valid: false, reason: 'public key length != 32 bytes' };
    if (!canonicalScalar(sig)) {
      return { valid: false, reason: 'non-canonical signature scalar' };
    }
    if (smallOrderPoint(pub)) {
      return { valid: false, reason: 'small-order public key' };
    }
    if (smallOrderPoint(sig.subarray(0, 32))) {
      return { valid: false, reason: 'small-order signature R' };
    }
    if (!nacl.sign.detached.verify(canonical, sig, pub)) {
      return { valid: false, reason: 'signature check failed' };
    }
    return {
      valid: true,
      envelope,
      keySource: pinned !== undefined ? 'pinned' : 'untrusted',
    };
  } catch (e) {
    return { valid: false, reason: `signature decode error: ${String(e)}` };
  }
}

export function verifyReceipt(
  receipt: unknown,
  options: VerifyOptions = {}
): VerifyResult {
  // Profile selection is explicit and exclusive. A profile applies a full
  // structural and semantic rule set; a foreign-envelope opt-in skips all of
  // them and checks the signature alone. Naming both is a contradiction, and
  // naming ACTION-v1 as an envelope would route an action record through the
  // signature-only path, which is exactly the bypass §7 forbids.
  if (options.profile !== undefined && options.envelope !== undefined) {
    return { valid: false, reason: 'profile and envelope are mutually exclusive' };
  }
  if (options.envelope === 'ACTION-v1') {
    return {
      valid: false,
      reason: 'ACTION-v1 is a profile, not a foreign envelope; use the profile option',
    };
  }

  if (typeof receipt !== 'object' || receipt === null) {
    return { valid: false, reason: 'receipt is not an object' };
  }
  const r = receipt as Record<string, unknown>;

  // The profile branch runs before envelope detection: ACTION-v1 §7 forbids
  // selecting a profile by inspecting the input's fields.
  if (options.profile !== undefined) {
    if (options.profile !== 'ACTION-v1') {
      return { valid: false, reason: `unknown profile: ${String(options.profile)}` };
    }
    return verifyActionV1(r, options);
  }

  const envelope = detectEnvelope(r);
  if (envelope === null) {
    return {
      valid: false,
      reason:
        'unrecognised envelope: expected signature/public_key or signature_b64/public_key_b64',
    };
  }
  // Other issuers' envelopes carry their own field sets, so only the signature
  // is checked. The structural rules below are ATTESTATION-v1's alone.
  //
  // Which is why it has to be opted into. Detecting a foreign envelope purely
  // by field name meant any object naming its fields signature_b64 and
  // public_key_b64 skipped every structural and semantic rule: a payload with
  // v:99, outcome:"MAYBE" and request_hash:"nope" verified, and so did an
  // object that was not a receipt at all. Exit 0 then answered "were these
  // bytes signed by that key" rather than "is this a conformant receipt".
  if (envelope !== 'ATTESTATION-v1') {
    if (options.envelope !== envelope) {
      return {
        valid: false,
        reason: `envelope ${envelope} requires explicit opt-in (pass envelope: '${envelope}'); ATTESTATION-v1 rules do not apply to it`,
      };
    }
    return verifySignedEnvelope(r, envelope, options);
  }

  // Structural checks
  for (const field of REQUIRED_FIELDS) {
    if (!(field in r)) {
      return { valid: false, reason: `missing required field: ${field}` };
    }
  }
  if (options.strictFields !== false) {
    // The first unknown member by UTF-16 code unit (default sort), the same in
    // both verifiers. This used to name the first in insertion order, which
    // JavaScript puts integer-like names ahead of, and Python the first in
    // code-point order, so a record with two unknown members got two reasons.
    const unknown = Object.keys(r).filter((k) => !REQUIRED_FIELDS.has(k)).sort();
    if (unknown.length > 0) {
      return { valid: false, reason: `unknown top-level field: ${unknown[0]}` };
    }
  }

  // Semantic sanity
  if (r.v !== 1) {
    return { valid: false, reason: `unsupported version: ${r.v}` };
  }
  // The type is its own check, worded as ACTION-v1 words it: the Python
  // verifier raised on a list or object here (an unhashable set lookup), and
  // both now return the same reason for any non-string outcome.
  if (typeof r.outcome !== 'string') {
    return { valid: false, reason: 'outcome must be a string' };
  }
  if (!ALLOWED_OUTCOMES.has(r.outcome)) {
    return { valid: false, reason: `invalid outcome: ${r.outcome}` };
  }
  if (!Array.isArray(r.policy_applied)) {
    return { valid: false, reason: 'policy_applied must be an array' };
  }
  if (typeof r.request_hash !== 'string' || !/^[0-9a-f]{64}$/.test(r.request_hash)) {
    return { valid: false, reason: 'request_hash must be 64 lowercase hex chars' };
  }
  // The remaining §7 semantic checks. The Python verifier has always applied
  // these; this one did not, so the two reference implementations returned
  // different answers for the same receipt. A format whose verifiers disagree
  // cannot settle a dispute, so they are enforced identically in both.
  if (!r.policy_applied.every((p: unknown) => typeof p === 'string')) {
    return { valid: false, reason: 'policy_applied must contain only strings' };
  }
  // Default .sort() compares UTF-16 code units, which is what the spec means by
  // lexicographic order (ATTESTATION-v1 s5 / ACTION-v1 s6, RFC 8785). Do NOT replace this
  // with localeCompare or a code-point comparator: the Python verifier was changed to match
  // THIS behaviour after the two implementations split on a non-BMP identifier.
  // Reported through the forgery bounty, 9 September 2026.
  const sorted = [...(r.policy_applied as string[])].sort();
  if ((r.policy_applied as string[]).some((p, i) => p !== sorted[i])) {
    return { valid: false, reason: 'policy_applied must be in lexicographic order' };
  }
  if (typeof r.cost_prevented_eur !== 'number' || !Number.isFinite(r.cost_prevented_eur)) {
    return { valid: false, reason: 'cost_prevented_eur must be a number' };
  }
  if (r.cost_prevented_eur < 0) {
    return { valid: false, reason: 'cost_prevented_eur must be non-negative' };
  }
  // Well-formedness only. Freshness stays informative per CONFORMANCE.md, so
  // an old receipt still verifies offline; a timestamp that is not a datetime
  // with an explicit offset is a malformed field, not a stale one.
  //
  // The range checks live in the pattern rather than in Date.parse. Deferring
  // to V8 made this verifier reject "2016-12-31T23:59:60Z", a real leap second
  // and legal RFC 3339, while still accepting February 30th because V8 rolls it
  // forward. Python had no such clause, so the two disagreed on both. This
  // pattern is character-for-character the one in the Python verifier.
  if (
    typeof r.timestamp !== 'string' ||
    !RFC3339_OFFSET.test(r.timestamp)
  ) {
    return {
      valid: false,
      reason: 'timestamp must be an RFC 3339 datetime with an explicit offset',
    };
  }

  const pinned = options.trustedPublicKey;
  const allowUntrusted = options.allowUntrustedEmbeddedKey === true;

  if (pinned === undefined && !allowUntrusted) {
    return {
      valid: false,
      reason:
        'trustedPublicKey required (pass allowUntrustedEmbeddedKey for integrity-only)',
    };
  }

  // Public-key pinning
  if (pinned !== undefined && pinned !== r.public_key) {
    return {
      valid: false,
      reason: 'public_key does not match trusted key',
    };
  }

  // Canonical payload (all fields except signature)
  const payload: Record<string, unknown> = { ...r };
  delete payload.signature;

  let canonical: Uint8Array;
  try {
    canonical = canonicalise(payload);
  } catch (e) {
    return { valid: false, reason: `failed to canonicalise: ${String(e)}` };
  }

  // Ed25519 verification
  const spelling = base64urlStrictReason(r.signature, r.public_key);
  if (spelling !== null) return { valid: false, reason: spelling };
  try {
    const sig = base64urlDecode(r.signature as string);
    const pub = base64urlDecode(r.public_key as string);
    if (sig.length !== 64) {
      return { valid: false, reason: 'signature length != 64 bytes' };
    }
    if (pub.length !== 32) {
      return { valid: false, reason: 'public key length != 32 bytes' };
    }
    if (!canonicalScalar(sig)) {
      return { valid: false, reason: 'non-canonical signature scalar' };
    }
    if (smallOrderPoint(pub)) {
      return { valid: false, reason: 'small-order public key' };
    }
    if (smallOrderPoint(sig.subarray(0, 32))) {
      return { valid: false, reason: 'small-order signature R' };
    }
    const ok = nacl.sign.detached.verify(canonical, sig, pub);
    if (!ok) {
      return { valid: false, reason: 'signature check failed' };
    }
    return {
      valid: true,
      envelope: 'ATTESTATION-v1',
      keySource: pinned !== undefined ? 'pinned' : 'untrusted',
    };
  } catch (e) {
    return { valid: false, reason: `signature decode error: ${String(e)}` };
  }
}

/**
 * ACTION-v1 profile verification (spec/ACTION-v1.md §4-§7).
 *
 * Same key family, same canonicalisation, same signature construction as
 * ATTESTATION-v1; different subject and different structural rules. The
 * check order below is a shared cross-implementation contract with the
 * Python verifier: first failure wins, and both implementations must emit
 * the same reason for the same record.
 */
function verifyActionV1(
  r: Record<string, unknown>,
  options: VerifyOptions
): VerifyResult {
  // Structural checks
  for (const field of ACTION_REQUIRED_FIELDS) {
    if (!(field in r)) {
      return { valid: false, reason: `missing required field: ${field}` };
    }
  }
  if (options.strictFields !== false) {
    const unknown = Object.keys(r).filter((k) => !ACTION_REQUIRED_FIELDS.has(k)).sort();
    if (unknown.length > 0) {
      return { valid: false, reason: `unknown top-level field: ${unknown[0]}` };
    }
  }

  // Version tag. ATTESTATION-v1 uses the integer 1; this profile uses the
  // string "action-1", so the two record types are structurally disjoint.
  if (r.v !== 'action-1') {
    return { valid: false, reason: "v must be the string 'action-1'" };
  }

  // Type checks: every field except policy_applied is a string.
  for (const field of ACTION_REQUIRED_FIELDS) {
    if (field === 'v') continue; // exact value already checked above
    if (field === 'policy_applied') {
      if (!Array.isArray(r.policy_applied)) {
        return { valid: false, reason: 'policy_applied must be an array' };
      }
    } else if (typeof r[field] !== 'string') {
      return { valid: false, reason: `${field} must be a string` };
    }
  }

  // Semantic sanity (spec §5, §7)
  if (!ACTION_OUTCOMES.has(r.outcome as string)) {
    return { valid: false, reason: 'outcome must be ALLOWED or BLOCKED' };
  }
  if ((r.tool as string).length === 0) {
    return { valid: false, reason: 'tool must be a non-empty string' };
  }
  if (!/^[0-9a-f]{64}$/.test(r.args_hash as string)) {
    return { valid: false, reason: 'args_hash must be 64 lowercase hex characters' };
  }
  const intentHash = r.intent_hash as string;
  if (intentHash !== '' && !/^[0-9a-f]{64}$/.test(intentHash)) {
    return { valid: false, reason: "intent_hash must be '' or 64 lowercase hex characters" };
  }
  if (intentHash !== '' && (r.session_id as string) === '') {
    return { valid: false, reason: 'intent_hash requires a non-empty session_id' };
  }
  if (!(r.policy_applied as unknown[]).every((p) => typeof p === 'string')) {
    return { valid: false, reason: 'policy_applied must contain only strings' };
  }
  // Default .sort() compares UTF-16 code units, which is what the spec means by
  // lexicographic order (ATTESTATION-v1 s5 / ACTION-v1 s6, RFC 8785). Do NOT replace this
  // with localeCompare or a code-point comparator: the Python verifier was changed to match
  // THIS behaviour after the two implementations split on a non-BMP identifier.
  // Reported through the forgery bounty, 9 September 2026.
  const sorted = [...(r.policy_applied as string[])].sort();
  if ((r.policy_applied as string[]).some((p, i) => p !== sorted[i])) {
    return { valid: false, reason: 'policy_applied must be in lexicographic order' };
  }
  if (!RFC3339_OFFSET.test(r.timestamp as string)) {
    return {
      valid: false,
      reason: 'timestamp must be an RFC 3339 datetime with an explicit offset',
    };
  }

  const pinned = options.trustedPublicKey;
  const allowUntrusted = options.allowUntrustedEmbeddedKey === true;

  if (pinned === undefined && !allowUntrusted) {
    return {
      valid: false,
      reason:
        'trustedPublicKey required (pass allowUntrustedEmbeddedKey for integrity-only)',
    };
  }

  // Public-key pinning
  if (pinned !== undefined && pinned !== r.public_key) {
    return {
      valid: false,
      reason: 'public_key does not match trusted key',
    };
  }

  // Canonical payload (all fields except signature). No numeric fields exist
  // in this profile, so the number-canonicalisation path is never exercised,
  // but the shared canonicalise function is used unchanged.
  const payload: Record<string, unknown> = { ...r };
  delete payload.signature;

  let canonical: Uint8Array;
  try {
    canonical = canonicalise(payload);
  } catch (e) {
    return { valid: false, reason: `failed to canonicalise: ${String(e)}` };
  }

  // Ed25519 verification
  const spelling = base64urlStrictReason(r.signature, r.public_key);
  if (spelling !== null) return { valid: false, reason: spelling };
  try {
    const sig = base64urlDecode(r.signature as string);
    const pub = base64urlDecode(r.public_key as string);
    if (sig.length !== 64) {
      return { valid: false, reason: 'signature length != 64 bytes' };
    }
    if (pub.length !== 32) {
      return { valid: false, reason: 'public key length != 32 bytes' };
    }
    if (!canonicalScalar(sig)) {
      return { valid: false, reason: 'non-canonical signature scalar' };
    }
    if (smallOrderPoint(pub)) {
      return { valid: false, reason: 'small-order public key' };
    }
    if (smallOrderPoint(sig.subarray(0, 32))) {
      return { valid: false, reason: 'small-order signature R' };
    }
    const ok = nacl.sign.detached.verify(canonical, sig, pub);
    if (!ok) {
      return { valid: false, reason: 'signature check failed' };
    }
    return {
      valid: true,
      envelope: 'ACTION-v1',
      keySource: pinned !== undefined ? 'pinned' : 'untrusted',
    };
  } catch (e) {
    return { valid: false, reason: `signature decode error: ${String(e)}` };
  }
}

/**
 * Verify a Seal ACTION-v1 action record. Convenience wrapper for
 * `verifyReceipt(record, { ...options, profile: 'ACTION-v1' })`; the profile
 * must be named explicitly because ACTION-v1 §7 forbids auto-detection.
 */
export function verifyActionRecord(
  record: unknown,
  options: Omit<VerifyOptions, 'profile' | 'envelope'> = {}
): VerifyResult {
  return verifyReceipt(record, { ...options, profile: 'ACTION-v1' });
}

/**
 * Fetch the Seal public key from the published URL and return it as a
 * base64url string ready to pass to `verifyReceipt` as `trustedPublicKey`.
 *
 * **PIN THE RESULT.** This helper performs a live HTTPS fetch. Calling it
 * inside a verification loop collapses the trust model back to "trust the
 * issuer's server right now", which is exactly what the attestation format
 * is designed to avoid.
 *
 * Correct usage:
 *   1. Call this once on first use.
 *   2. Persist the returned string (configuration file, database, KMS,
 *      environment variable, secret manager).
 *   3. Pass the persisted value as `trustedPublicKey` on every subsequent
 *      verification.
 *   4. Rotate only in response to a documented key-rotation notice
 *      received via a channel you already trust.
 *
 * Re-fetching the key on every verification is a misuse.
 */
export async function fetchPublishedPublicKey(
  url = 'https://app.aqta.ai/security/pubkey.txt'
): Promise<string> {
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`failed to fetch public key: HTTP ${res.status}`);
  }
  return (await res.text()).trim();
}

/**
 * Transparency proof verification (RFC 6962). A receipt signature answers what
 * the issuer asserted; these answer whether the entry is in the issuer's log
 * and whether that log has only ever grown. Node-only: proof checking is a CLI
 * and server job, and the receipt surface above stays isomorphic.
 */
export {
  verifyInclusionProof,
  verifyConsistencyProof,
  verifySignedTreeHead,
  leafHash,
} from './transparency.js';
export type {
  InclusionProof,
  ConsistencyProof,
  SignedTreeHead,
  ProofResult,
} from './transparency.js';

/**
 * Shared internals for the chain profile (src/chain.ts). Not part of the
 * public API: exported so GRANT-v1 and USE-v1 use the same canonicalisation,
 * timestamp grammar and strict base64url as ACTION-v1, never a second copy.
 */
export const _internal = {
  canonicalValue,
  RFC3339_OFFSET,
  B64URL_STRICT,
  isCanonicalB64url,
  base64urlDecode,
  canonicalScalar,
  smallOrderPoint,
};

/**
 * Authenticated proof checks (1.4.4): a proof is valid only against a signed
 * tree head verified under the pinned key and, for inclusion, a leaf bound to
 * the record or a leaf hash. verifyInclusionProof and verifyConsistencyProof
 * above check the arithmetic alone, against the roots the unsigned proof
 * document carries.
 */
export { authenticateInclusion, authenticateConsistency, recordLeafHash } from './proof-auth.js';
export type { AuthenticatedProofResult, ProofEvidence, ProofStatus } from './proof-auth.js';
