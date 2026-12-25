// The one path for an error nobody anticipated (docs/invariants/internal-errors.md).
//
// The text of such an error is written for us: a database error names tables
// and columns, an RPC error carries the URL it called, key included. It goes to
// the log under an id, and the caller gets the id.
import { randomBytes } from 'node:crypto';
import type { Context } from 'hono';

const MAX_LOGGED = 4000;

// scheme://host stays, the rest of a URL goes: RPC providers put the key into
// the path, a database URL has the password in front of the host.
function withoutUrlSecrets(text: string): string {
  return text.replace(/\b([a-z][a-z0-9+.-]*:\/\/)(?:[^\s\/@"'<>]*@)?([^\s\/?#"'<>)]*)[^\s"'<>)]*/gi, '$1$2/…');
}

/** Logs the error on one line and returns the id that finds the line. */
export function logInternal(where: string, err: unknown): string {
  const id = 'err_' + randomBytes(8).toString('hex');
  const text = err instanceof Error ? (err.stack ?? `${err.name}: ${err.message}`) : String(err);
  const line = withoutUrlSecrets(text).replace(/\s*[\r\n]+\s*/g, ' | ').slice(0, MAX_LOGGED);
  console.error(`[internal_error] id=${id} ${where}: ${line}`);
  return id;
}

/** The 500 answer: the id and nothing else. */
export function internalError(c: Context, where: string, err: unknown) {
  return c.json({ error: 'internal_error', id: logInternal(where, err) }, 500);
}
