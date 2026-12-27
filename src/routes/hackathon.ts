// Hackathon self-service API key system
// 72h temporary keys; they do not replace an x402 payment
import { timingSafeEqual } from 'node:crypto';
import { Hono } from 'hono';
import crypto from 'node:crypto';
import { storedForm } from '../lib/api-key-store.js';
import { clientKey, getClientIp } from '../middleware/clientIp.js';
import { query } from '../services/db.js';

const app = new Hono();

/** Constant-time string comparison for admin credentials. */
function secretsMatch(a: string, b: string): boolean {
  const left = Buffer.from(a, 'utf-8');
  const right = Buffer.from(b, 'utf-8');
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

// Rate limit per client (docs/invariants/hackathon-register-limit.md)
const ipLimits = new Map<string, { count: number; resetAt: number }>();

function checkRateLimit(client: string): boolean {
  const now = Date.now();
  const entry = ipLimits.get(client);
  if (!entry || now > entry.resetAt) {
    ipLimits.set(client, { count: 1, resetAt: now + 3600_000 });
    return true;
  }
  if (entry.count >= 3) return false;
  entry.count++;
  return true;
}

/**
 * Self-service registration belongs to a time-boxed event. It is off unless
 * HACKATHON_REGISTRATION_ENABLED is set to 1/true/yes/on for that event.
 * Keys issued earlier keep their own 72-hour expiry.
 */
export function hackathonRegistrationEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const v = String(env.HACKATHON_REGISTRATION_ENABLED ?? '').trim().toLowerCase();
  return v === '1' || v === 'true' || v === 'yes' || v === 'on';
}

// POST /hackathon/register — get a 72h API key
app.post('/hackathon/register', async (c) => {
  if (!hackathonRegistrationEnabled()) {
    return c.json({
      error: 'registration_closed',
      message: 'Hackathon key registration is closed.',
    }, 410);
  }

  if (!checkRateLimit(clientKey(getClientIp(c)))) {
    return c.json({ error: 'Rate limited — max 3 keys per hour per IP.' }, 429);
  }

  let body: any;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'Invalid JSON body' }, 400);
  }

  const email = (body.email || '').toLowerCase().trim();
  if (!email || !email.includes('@') || email.length > 255) {
    return c.json({ error: 'Valid email required' }, 422);
  }

  // Check for existing active key
  const existing = await query(
    `SELECT expires_at FROM hackathon_keys
     WHERE email = $1 AND active = TRUE AND expires_at > NOW()
     ORDER BY created_at DESC LIMIT 1`,
    [email]
  );

  // Never hand the key back out. The endpoint is unauthenticated and takes the
  // address from the request body, so echoing an active key turns knowledge of
  // a participant's e-mail address into possession of their key.
  if (existing.rows.length > 0) {
    return c.json({
      error: 'key_already_issued',
      expires_at: existing.rows[0].expires_at,
      message:
        'A hackathon key for this address is still valid. It was shown once at ' +
        'registration and is not retrievable. Wait for it to expire, or contact ' +
        'the organisers to have it revoked.',
    }, 409);
  }

  // The key is in this answer only; the row holds its digest
  // (docs/invariants/stored-keys-digest.md).
  const key = 'mt_hack_' + crypto.randomBytes(16).toString('hex');
  const expiresAt = new Date(Date.now() + 72 * 60 * 60 * 1000);

  await query(
    `INSERT INTO hackathon_keys (api_key, email, expires_at) VALUES ($1, $2, $3)`,
    [storedForm(key), email, expiresAt]
  );

  return c.json({
    api_key: key,
    expires_at: expiresAt.toISOString(),
    message: 'Your hackathon API key is valid for 72 hours. Add it as X-API-Key header.',
  }, 201);
});

// GET /hackathon/stats — admin overview
app.get('/hackathon/stats', async (c) => {
  const adminKey = c.req.header('x-admin-key');
  const expected = process.env.ADMIN_KEY || '';
  if (!expected || !adminKey || !secretsMatch(adminKey, expected)) {
    return c.json({ error: 'Forbidden' }, 403);
  }

  const summary = await query(`
    SELECT
      COUNT(*)::int as total_registrations,
      COUNT(CASE WHEN expires_at > NOW() THEN 1 END)::int as active_keys,
      COUNT(CASE WHEN call_count > 0 THEN 1 END)::int as keys_used,
      COALESCE(SUM(call_count), 0)::int as total_calls,
      MAX(created_at) as last_registration
    FROM hackathon_keys
  `);

  const recent = await query(`
    SELECT email, created_at, expires_at, call_count, last_used_at
    FROM hackathon_keys ORDER BY created_at DESC LIMIT 20
  `);

  return c.json({
    summary: summary.rows[0],
    recent_registrations: recent.rows,
  });
});

export default app;
