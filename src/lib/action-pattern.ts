// Matching of envelope patterns, for evaluateAAE() in ./aae.ts.
// Invariant: docs/invariants/aae-pattern-cost.md

/** Longest action or resource, in characters. */
export const MAX_VALUE_LENGTH = 2048;
/** Characters in all patterns of one envelope together. */
export const MAX_PATTERN_LENGTH = 16384;

const STAR = 42;
const SLASH = 47;

/**
 * Does the pattern match the whole value? `**` stands for any characters, `*` for
 * any characters except `/`, everything else for itself. The work is at most
 * pattern length times value length.
 */
export function matchesPattern(pattern: string, value: string): boolean {
  const n = value.length;
  // reach[i]: the part of the pattern read so far matches the first i characters.
  const reach = new Uint8Array(n + 1);
  reach[0] = 1;
  for (let p = 0; p < pattern.length; p++) {
    const code = pattern.charCodeAt(p);
    if (code !== STAR) {
      for (let i = n; i > 0; i--) reach[i] = reach[i - 1] && value.charCodeAt(i - 1) === code ? 1 : 0;
      reach[0] = 0;
      continue;
    }
    const any = pattern.charCodeAt(p + 1) === STAR;
    if (any) p++;
    for (let i = 1; i <= n; i++) {
      if (reach[i - 1] && (any || value.charCodeAt(i - 1) !== SLASH)) reach[i] = 1;
    }
  }
  return reach[n] === 1;
}
