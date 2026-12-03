/**
 * Shared rules for what the command-line tools print and what they will parse.
 *
 * Everything a record carries is untrusted, and that includes its member
 * names, its outcome, its version and its id, all of which reach the terminal
 * through the one-line result or a stderr message. A record that put ESC,
 * carriage return or a bidirectional override in one of those strings could
 * move the cursor, recolour the line or reorder it, and print "valid" over a
 * rejected record (red-team finding, 5 December 2026). Every record-derived
 * string goes through termText before it is printed. The Python CLIs apply the
 * identical rule (aqta_verify_receipt/_clitext.py).
 */

/**
 * Code points that are never printed as themselves: C0 controls, DEL, C1
 * controls, unpaired surrogates, the bidirectional formatting characters
 * (ALM, LRM, RLM, LRE to RLO, LRI to PDI) and the line and paragraph
 * separators.
 */
export function isUnsafeCodePoint(cp: number): boolean {
  return (
    cp < 0x20 ||
    (cp >= 0x7f && cp <= 0x9f) ||
    (cp >= 0xd800 && cp <= 0xdfff) ||
    cp === 0x061c ||
    cp === 0x200e ||
    cp === 0x200f ||
    (cp >= 0x2028 && cp <= 0x202e) ||
    (cp >= 0x2066 && cp <= 0x2069)
  );
}

/**
 * A record-derived string made safe to print: every unsafe code point becomes
 * '?', and so does anything outside printable ASCII when `asciiOnly` is set.
 */
export function termText(s: string, asciiOnly = false): string {
  let out = '';
  for (const ch of s) {
    const cp = ch.codePointAt(0) as number;
    out += isUnsafeCodePoint(cp) || (asciiOnly && cp > 0x7e) ? '?' : ch;
  }
  return out;
}

/**
 * Machine JSON for stdout. JSON.stringify escapes C0 controls and lone
 * surrogates already; this also escapes DEL, C1 and the bidirectional and
 * separator characters, so the line is safe on a terminal and parses to the
 * same values. Python's CLIs produce the same bytes.
 */
export function jsonLine(value: unknown): string {
  return JSON.stringify(value).replace(
    /[\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g,
    (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')
  );
}

/**
 * The deepest array and object nesting either CLI will parse. RFC 8259
 * section 9 lets a parser set this limit. No record type nests deeper than a
 * few levels; Python's parser raised RecursionError on input nested 20,000
 * deep, so both CLIs refuse anything deeper than this, with the same message,
 * before parsing.
 */
export const MAX_NESTING = 64;

/**
 * True when the text opens more than MAX_NESTING arrays or objects at once.
 * Brackets inside strings do not count. Runs on any text, valid JSON or not,
 * and both CLIs run it before the parser, so they agree on which inputs it
 * refuses.
 */
export function tooDeep(raw: string): boolean {
  let depth = 0;
  let inString = false;
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if (inString) {
      if (c === 0x5c) i += 1; // backslash: skip the escaped character
      else if (c === 0x22) inString = false;
    } else if (c === 0x22) {
      inString = true;
    } else if (c === 0x5b || c === 0x7b) {
      depth += 1;
      if (depth > MAX_NESTING) return true;
    } else if (c === 0x5d || c === 0x7d) {
      depth -= 1;
    }
  }
  return false;
}
