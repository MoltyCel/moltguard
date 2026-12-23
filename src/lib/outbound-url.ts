// Values in the URL of an outgoing call (docs/invariants/outbound-urls.md).

/**
 * One path segment. encodeURIComponent() leaves `.` and `..` as they are, and the
 * URL parser resolves both, so they are refused, as is an empty segment.
 */
export function pathSegment(value: string | number): string {
  const text = String(value);
  if (text === '' || text === '.' || text === '..') throw new TypeError('not a path segment');
  return encodeURIComponent(text);
}
