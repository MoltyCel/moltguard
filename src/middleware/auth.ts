// JWT-based authentication middleware for internal harness routes.
// HS256 signing via native Node crypto. Password verified via bcryptjs.

import type { Context, MiddlewareHandler } from 'hono';
import { createHmac, timingSafeEqual } from 'node:crypto';
import bcrypt from 'bcryptjs';
import { getClientIp, ipToBigInt } from './clientIp.js';

/** RFC 7518 section 3.2: an HS256 key is at least as long as the hash output. */
const MIN_JWT_SECRET_BYTES = 32;

/**
 * Refuse to serve with an unusable auth configuration.
 *
 * An empty JWT_SECRET does not disable token checking — it makes every token
 * forgeable, because signJWT/verifyJWT then HMAC with the empty string and the
 * source is public. That is a complete bypass of the internal harness without
 * ever needing the password. JWT_SECRET was also missing from .env.example, so
 * an operator following the example started in exactly that state.
 *
 * A short JWT_SECRET is refused too: anyone holding one token can guess the
 * secret offline and then sign tokens of their own.
 *
 * Called from the entrypoint before any listener is bound.
 */
export function assertAuthConfig(): void {
  const missing: string[] = [];
  if (!process.env.JWT_SECRET) missing.push('JWT_SECRET');
  if (!process.env.HARNESS_PASSWORD_HASH) missing.push('HARNESS_PASSWORD_HASH');
  if (missing.length > 0) {
    throw new Error(
      `Missing required auth configuration: ${missing.join(', ')}. ` +
        'An empty JWT_SECRET makes every internal token forgeable. ' +
        'See .env.example.',
    );
  }
  if (Buffer.byteLength(getJwtSecret().trim()) < MIN_JWT_SECRET_BYTES) {
    throw new Error(
      `JWT_SECRET is shorter than ${MIN_JWT_SECRET_BYTES} bytes. ` +
        'Generate one with: openssl rand -hex 32',
    );
  }
}

// Read env vars lazily to ensure dotenv has loaded
function getJwtSecret(): string {
  return process.env.JWT_SECRET || '';
}
function getPasswordHash(): string {
  return process.env.HARNESS_PASSWORD_HASH || '';
}

/** Constant-time comparison of two base64url signatures. */
function signaturesMatch(a: string, b: string): boolean {
  const left = Buffer.from(a, 'base64url');
  const right = Buffer.from(b, 'base64url');
  // timingSafeEqual throws on a length mismatch; a differing length is already
  // a mismatch, and the length of an HMAC-SHA256 digest is not a secret.
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

function base64url(input: string): string {
  return Buffer.from(input).toString('base64url');
}

export function signJWT(payload: Record<string, unknown>): string {
  const header = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = base64url(JSON.stringify(payload));
  const sig = createHmac('sha256', getJwtSecret())
    .update(`${header}.${body}`)
    .digest('base64url');
  return `${header}.${body}.${sig}`;
}

export function verifyJWT(token: string): Record<string, unknown> {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Malformed');
  const [header, body, sig] = parts;
  const expected = createHmac('sha256', getJwtSecret())
    .update(`${header}.${body}`)
    .digest('base64url');
  if (!signaturesMatch(sig, expected)) throw new Error('Invalid signature');
  const payload = JSON.parse(Buffer.from(body, 'base64url').toString());
  // A token without a numeric exp would be valid forever.
  if (typeof payload?.exp !== 'number') throw new Error('Missing exp');
  if (payload.exp < Math.floor(Date.now() / 1000)) {
    throw new Error('Expired');
  }
  return payload;
}

export const authMiddleware: MiddlewareHandler = async (c, next) => {
  c.header('Cache-Control', 'no-store');
  // Skip auth for login endpoint
  if (c.req.path === '/internal/auth/login' && c.req.method === 'POST') {
    await next();
    return;
  }
  const auth = c.req.header('Authorization');
  if (!auth?.startsWith('Bearer ')) {
    return c.json({ error: 'unauthorized' }, 401);
  }
  try {
    const payload = verifyJWT(auth.slice(7));
    c.set('jwtPayload', payload);
    await next();
  } catch {
    return c.json({ error: 'unauthorized' }, 401);
  }
};

// --- Login throttle (docs/invariants/harness-login.md) ---

const LOCK_MS = 15 * 60_000;
const MAX_FAILURES_PER_CLIENT = 5;
// Bounds guessing from many addresses, which the limit per client cannot.
const MAX_FAILURES_TOTAL = 100;

type Failures = { count: number; until: number };
const failuresByClient = new Map<string, Failures>();
let failuresTotal: Failures = { count: 0, until: 0 };

/** One IPv6 client usually holds a whole /64, so that is the unit counted. */
function clientKey(address: string): string {
  const parsed = ipToBigInt(address);
  if (!parsed) return address;
  return parsed.v6 ? `v6:${parsed.value >> 64n}` : `v4:${parsed.value}`;
}

/**
 * Count one attempt as failed, or refuse it. Returns 0 when the password may be
 * checked, otherwise the milliseconds left. Synchronous, and called before the
 * check, so requests sent at the same time cannot share one free slot.
 */
function takeAttempt(key: string, now: number): number {
  if (failuresTotal.until <= now) {
    failuresTotal = { count: 0, until: now + LOCK_MS };
    // The map grows by at most MAX_FAILURES_TOTAL entries per window.
    for (const [k, f] of failuresByClient) if (f.until <= now) failuresByClient.delete(k);
  }
  const known = failuresByClient.get(key);
  const own = known && known.until > now ? known : { count: 0, until: now + LOCK_MS };
  if (own.count >= MAX_FAILURES_PER_CLIENT) return own.until - now;
  if (failuresTotal.count >= MAX_FAILURES_TOTAL) return failuresTotal.until - now;

  own.count++;
  failuresTotal.count++;
  // The lock runs from the last failure, not from the first.
  if (own.count === MAX_FAILURES_PER_CLIENT) own.until = now + LOCK_MS;
  failuresByClient.set(key, own);
  return 0;
}

function clearAttempts(key: string): void {
  failuresByClient.delete(key);
  failuresTotal.count = Math.max(0, failuresTotal.count - 1);
}

export async function loginHandler(c: Context) {
  const body = await c.req.json().catch(() => null);
  const password: unknown = body?.password;

  const key = clientKey(getClientIp(c));
  const waitMs = takeAttempt(key, Date.now());
  if (waitMs > 0) {
    const retryAfter = Math.ceil(waitMs / 1000);
    c.header('Retry-After', String(retryAfter));
    return c.json({ error: 'rate_limited', message: 'Too many failed logins. Try again later.', retryAfter }, 429);
  }

  const hash = getPasswordHash();
  if (typeof password !== 'string' || !password || !hash) {
    return c.json({ error: 'unauthorized' }, 401);
  }
  const valid = await bcrypt.compare(password, hash);
  if (!valid) {
    return c.json({ error: 'unauthorized' }, 401);
  }
  clearAttempts(key);
  const now = Math.floor(Date.now() / 1000);
  const token = signJWT({ sub: 'harness-operator', iat: now, exp: now + 86400 });
  return c.json({ token });
}
