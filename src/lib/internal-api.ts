/**
 * Addresses inside this host (docs/invariants/internal-loopback.md).
 *
 * MoltGuard and moltrust-api run on one host and talk plain HTTP. That is only
 * acceptable while the traffic never leaves the loopback interface, so the
 * address is written here once and an override is checked before it is used.
 *
 * 127.0.0.1 and not `localhost`: the name may resolve to ::1, where
 * moltrust-api does not listen and another process could.
 */

/** The only address MoltGuard listens on. */
export const LISTEN_HOST = '127.0.0.1';

/** moltrust-api on this host. */
export const INTERNAL_API = 'http://127.0.0.1:8000';

/**
 * The address set in the environment variable `name`, or `fallback` when it is
 * unset. Throws unless the address is on 127.0.0.1 or uses https. The error
 * names the variable, not its value.
 */
export function internalUrl(name: string, fallback: string): string {
  const value = process.env[name];
  if (!value) return fallback;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${name} is not a URL`);
  }
  if (url.hostname === 'localhost') url.hostname = LISTEN_HOST;
  if (url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === LISTEN_HOST)) {
    return url.href;
  }
  throw new Error(`${name} must be an http address on ${LISTEN_HOST} or an https address`);
}
