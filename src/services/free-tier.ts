/**
 * Free calls on the x402 read routes (ops ADOPT-2-FREETIER).
 *
 * Every caller that proves an identity gets FREE_CALLS_PER_MONTH calls per
 * calendar month (UTC) on the priced read routes, without paying. Measured
 * before this existed: about 60,000 402 answers in 30 days, and the MolTrust
 * discount earned 0 of 4,518 times. Nobody tried a priced route twice, so
 * nobody found out what the attestation would have saved them.
 *
 * Three rules hold everything here.
 *
 * 1. Only a proven identity is counted. Three proofs are accepted:
 *      wallet      an EIP-191 signature over the request (walletIdentity)
 *      did         the MolTrust gate headers with a proof that verified
 *                  (gateIdentity; a denial for the score still proves the DID)
 *      did         an X-API-Key bound to a registered, unrevoked DID
 *    An anonymous request has no allowance. It is answered exactly as before:
 *    no lookup, no write, the same 402.
 *
 * 2. A counter that cannot be read means no free call. Every failure on the
 *    way (database, lock, timeout) ends in `unavailable`, and the request gets
 *    the ordinary 402. The rule is "no fallback on the permitting side"
 *    (moltrust-api CLAUDE.md, 05.10.2026): an outage makes the answer
 *    stricter, never cheaper.
 *
 * 3. Credential issuance is never free. /hackathon keys and paid plans do not
 *    waive it either: a free signed credential for any fresh key is a
 *    self-service route to credentials, not a trial of a read check.
 */

import crypto from 'node:crypto';
import net from 'node:net';
import { recoverMessageAddress } from 'viem';
import pool, { query } from './db.js';
import { lookupForms } from '../lib/api-key-store.js';
import type { Decision } from '../middleware/moltrust-gate.js';

export const FREE_CALLS_PER_MONTH = 10;

/**
 * Free calls per network (/24 for IPv4, /48 for IPv6) and UTC day, across all
 * identities. The Sybil cap: a wallet or a DID costs nothing to create, so the
 * monthly allowance alone would let one host mint identities and read for
 * free indefinitely.
 *
 * Why 20. One /24 is usually one operator: a host, a NAT, a cloud subnet. 20
 * lets two of its identities spend their whole month on the same day, or an
 * operator with several agents try about twenty checks a day, which covers
 * every honest pattern seen in the 402 log so far (no foreign caller has
 * repeated a priced route more than a handful of times a day). For a farm that
 * rotates fresh keys behind one /24 it bounds the unpaid work at 20 calls a
 * day; at the in-scope list prices of 0.01 and 0.02 USDC that is at most 0.40
 * USDC of list price per /24 and day. No money moves either way.
 */
export const NET_DAILY_CAP = 20;

/** Age limit of a wallet signature, the same window the gate proof has. */
export const WALLET_MAX_AGE_SECONDS = 300;

/** What a wallet signs. Versioned like the gate binding. */
export const WALLET_BINDING_VERSION = 'moltrust-free/v1';

export const HEADER_WALLET = 'x-moltrust-wallet';
export const HEADER_WALLET_SIGNATURE = 'x-moltrust-wallet-signature';
export const HEADER_WALLET_TIMESTAMP = 'x-moltrust-wallet-timestamp';

/** The free way to the gate attestation: the trust-score route returns it. */
export const ATTESTATION_URL_TEMPLATE = 'https://api.moltrust.ch/skill/trust-score/{did}';
export const DOCS_URL = 'https://api.moltrust.ch/.well-known/x402.json';

/** The counter answers within this or not at all. */
const COUNTER_TIMEOUT_MS = 2000;

/** One lock for every grant, so two parallel calls cannot both slip under a cap. */
const LOCK_KEY = 402_0001;

/** Same prefix rule as the gate: nginx strips /guard before this process sees the path. */
const PUBLIC_PREFIX = process.env.GATE_PUBLIC_PREFIX ?? '/guard';

const MOLTRUST_OR_ANY_DID = /^did:[a-z0-9]+:[A-Za-z0-9._:%-]{1,200}$/;
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const SIGNATURE = /^0x[0-9a-fA-F]{130}$/;

export interface Identity {
  kind: 'wallet' | 'did';
  /** Lowercase address or the DID. Never echoed in a response. */
  id: string;
  via: 'wallet_signature' | 'gate_proof' | 'api_key';
  /** Key of the verified signature or proof; a second use of the same one is refused in any spelling. */
  proofHash: string | null;
}

export type FreeStatus =
  | 'granted'        // this call is free
  | 'exhausted'      // the identity used its month
  | 'network_cap'    // the /24 used its day
  | 'replayed'       // this signature or proof was used before
  | 'unavailable'    // the counter could not be read: no free call
  | 'invalid_proof'  // wallet headers present but the signature does not hold
  | 'anonymous'      // no identity presented
  | 'not_covered'    // credential issuance
  | 'not_checked';   // a payment header was sent; the caller pays

export interface FreeOutcome {
  status: FreeStatus;
  /** Calls left this month for the identity; null when unknown or not applicable. */
  remaining: number | null;
  /** When the binding limit resets, RFC 3339. */
  resetAt: string;
  detail?: string;
  /** Row id of a granted call, for release(). */
  rowId?: string;
  identity?: Identity | null;
}

/** Counted since start, read by /health. */
export const freeTierStats = {
  granted: 0, exhausted: 0, networkCap: 0, replayed: 0, unavailable: 0, invalidProof: 0,
};

// --- time ------------------------------------------------------------------

export function monthReset(now: Date = new Date()): string {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1)).toISOString();
}

export function dayReset(now: Date = new Date()): string {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1)).toISOString();
}

// --- network ---------------------------------------------------------------

function expandV6(ip: string): string[] | null {
  const [head, tail, ...rest] = ip.split('::');
  if (rest.length) return null;
  const h = head ? head.split(':') : [];
  const t = tail !== undefined ? (tail ? tail.split(':') : []) : null;
  if (t === null) return h.length === 8 ? h : null;
  const missing = 8 - h.length - t.length;
  if (missing < 1) return null;
  return [...h, ...Array(missing).fill('0'), ...t];
}

/**
 * The network a caller is capped by: a.b.c.0/24, or the first 48 bits of an
 * IPv6 address. null for anything that is not an address, and a request
 * without a network gets no free call.
 */
export function networkOf(ip: string | null | undefined): string | null {
  if (!ip) return null;
  let addr = ip.trim();
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(addr);
  if (mapped) addr = mapped[1];
  if (net.isIPv4(addr)) {
    const [a, b, c] = addr.split('.');
    return `${a}.${b}.${c}.0/24`;
  }
  if (net.isIPv6(addr)) {
    const groups = expandV6(addr.split('%')[0]);
    if (!groups) return null;
    return groups.slice(0, 3).map((g) => parseInt(g, 16).toString(16)).join(':') + '::/48';
  }
  return null;
}

// --- identities ------------------------------------------------------------

function sha256(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

/**
 * The replay key of a gate proof that verified: its 64 bytes, in one spelling.
 * The header is text and the decoder is lenient (spare bits, padding, `+/` for
 * `-_`, foreign characters), so a hash of the text counts one proof again in
 * every other spelling. docs/invariants/free-call-one-key.md
 */
function gateProofKey(proof: string): string {
  return sha256(Buffer.from(proof, 'base64url').toString('base64url'));
}

/**
 * The replay key of a wallet signature that verified: the message it covers.
 * The signature is no key, because (r, s) and (r, n - s) with v as 27/28 or 0/1
 * all recover to the same address.
 */
function walletProofKey(message: string): string {
  return sha256(message);
}

/** The string a wallet signs with personal_sign (EIP-191). */
export function walletBinding(method: string, path: string, address: string, timestamp: string): string {
  return [WALLET_BINDING_VERSION, method.toUpperCase(), path, address.toLowerCase(), timestamp].join('\n');
}

export type WalletCheck =
  | { present: false }
  | { present: true; identity: Identity }
  | { present: true; identity: null; detail: string };

/**
 * A wallet proves itself with three headers: the address, a unix timestamp,
 * and an EIP-191 signature over walletBinding(). Verified offline by ECDSA
 * recovery; a contract wallet (ERC-1271) would need a chain call in the
 * request path and is not accepted.
 */
export async function walletIdentity(
  method: string, path: string, get: (name: string) => string | undefined, nowMs: number = Date.now(),
): Promise<WalletCheck> {
  const address = (get(HEADER_WALLET) ?? '').trim();
  const signature = (get(HEADER_WALLET_SIGNATURE) ?? '').trim();
  const timestamp = (get(HEADER_WALLET_TIMESTAMP) ?? '').trim();
  if (!address && !signature && !timestamp) return { present: false };
  const fail = (detail: string): WalletCheck => ({ present: true, identity: null, detail });
  if (!ADDRESS.test(address)) return fail(`${HEADER_WALLET} must be 0x followed by 40 hex characters`);
  if (!SIGNATURE.test(signature)) return fail(`${HEADER_WALLET_SIGNATURE} must be a 65-byte 0x hex signature`);
  // A fraction is allowed: the signed message is the replay key, so two calls
  // on the same path in the same second would be one message and the second
  // would count as a replay.
  if (!/^\d{1,12}(\.\d{1,6})?$/.test(timestamp)) {
    return fail(`${HEADER_WALLET_TIMESTAMP} must be unix seconds, optionally with up to 6 decimals`);
  }
  const age = nowMs / 1000 - Number(timestamp);
  if (Math.abs(age) > WALLET_MAX_AGE_SECONDS) {
    return fail(`timestamp is ${Math.round(age)}s off, limit ${WALLET_MAX_AGE_SECONDS}s`);
  }
  const candidates = PUBLIC_PREFIX && !path.startsWith(PUBLIC_PREFIX) ? [path, PUBLIC_PREFIX + path] : [path];
  for (const candidate of candidates) {
    const message = walletBinding(method, candidate, address, timestamp);
    let recovered: string;
    try {
      recovered = await recoverMessageAddress({
        message,
        signature: signature as `0x${string}`,
      });
    } catch {
      continue;
    }
    if (recovered.toLowerCase() === address.toLowerCase()) {
      return {
        present: true,
        identity: { kind: 'wallet', id: address.toLowerCase(), via: 'wallet_signature', proofHash: walletProofKey(message) },
      };
    }
  }
  return fail('signature does not recover to the address. personal_sign '
    + `"${WALLET_BINDING_VERSION}\\nMETHOD\\nPATH\\nADDRESS(lowercase)\\nTIMESTAMP"; PATH tried: `
    + candidates.map((c) => JSON.stringify(c)).join(' or '));
}

/** Reasons the gate gives only after the caller's proof verified. */
const PROOF_VERIFIED: ReadonlySet<string> = new Set([
  'ok', 'score_withheld', 'score_missing', 'score_below_minimum', 'track_record_invalid', 'credential_missing',
]);

/**
 * A gate decision proves the DID when the proof over the request verified,
 * whatever the gate then thought of the score. proof_invalid also carries a
 * DID, but one the caller has not shown to be theirs.
 */
export function gateIdentity(gate: Decision | null, proof: string | undefined): Identity | null {
  if (!gate || !gate.did || !PROOF_VERIFIED.has(gate.reason) || !proof) return null;
  return { kind: 'did', id: gate.did, via: 'gate_proof', proofHash: gateProofKey(proof) };
}

/**
 * The DID an API key belongs to, if the agent is registered and not revoked.
 * Throws on a database failure; the caller turns that into `unavailable`.
 */
export async function apiKeyIdentity(apiKey: string): Promise<Identity | null> {
  if (!apiKey || apiKey.startsWith('mt_hack_') || apiKey.length > 200) return null;
  const r = await query(
    `SELECT k.owner_did FROM api_keys k JOIN agents a ON a.did = k.owner_did
      WHERE k.key = ANY($1::text[]) AND a.revoked_at IS NULL LIMIT 1`,
    [lookupForms(apiKey)],
  );
  const did = r.rows[0]?.owner_did;
  if (typeof did !== 'string' || !MOLTRUST_OR_ANY_DID.test(did)) return null;
  return { kind: 'did', id: did, via: 'api_key', proofHash: null };
}

// --- the counter -----------------------------------------------------------

let tableReady: Promise<void> | null = null;

function ensureTable(): Promise<void> {
  if (!tableReady) {
    tableReady = query(`
      CREATE TABLE IF NOT EXISTS x402_free_calls (
        id            BIGSERIAL PRIMARY KEY,
        ts            TIMESTAMPTZ NOT NULL DEFAULT now(),
        identity_kind TEXT NOT NULL CHECK (identity_kind IN ('wallet', 'did')),
        identity      TEXT NOT NULL,
        via           TEXT NOT NULL,
        net           TEXT NOT NULL,
        path          TEXT NOT NULL,
        price_key     TEXT NOT NULL,
        list_amount   BIGINT NOT NULL,
        proof_sha256  TEXT UNIQUE
      );
      CREATE INDEX IF NOT EXISTS x402_free_calls_identity_ts ON x402_free_calls (identity, ts);
      CREATE INDEX IF NOT EXISTS x402_free_calls_net_ts ON x402_free_calls (net, ts);
      COMMENT ON TABLE x402_free_calls IS
        'One row per free x402 call (ops ADOPT-2-FREETIER). Written by moltguard src/services/free-tier.ts.';
    `).then(() => undefined, (err) => {
      tableReady = null;
      throw err;
    });
  }
  return tableReady;
}

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`counter did not answer within ${ms} ms`)), ms);
    p.then((v) => { clearTimeout(t); resolve(v); }, (e) => { clearTimeout(t); reject(e); });
  });
}

export interface ConsumeInput {
  identity: Identity;
  net: string;
  path: string;
  priceKey: string;
  /** List price in USDC base units, for the report. */
  listAmount: number;
  now?: Date;
}

/**
 * Count one free call if the identity's month and the network's day both
 * allow it. Never throws: every failure is `unavailable`, and `unavailable`
 * is never free.
 */
export async function consumeFreeCall(input: ConsumeInput): Promise<FreeOutcome> {
  const now = input.now ?? new Date();
  const { identity } = input;
  try {
    return await withTimeout(consumeLocked(input, now), COUNTER_TIMEOUT_MS);
  } catch (err) {
    freeTierStats.unavailable += 1;
    return {
      status: 'unavailable', remaining: null, resetAt: monthReset(now), identity,
      detail: `free-call counter unavailable (${(err as Error).name}); the call is priced as usual`,
    };
  }
}

async function consumeLocked(input: ConsumeInput, now: Date): Promise<FreeOutcome> {
  await ensureTable();
  const { identity } = input;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock($1)', [LOCK_KEY]);
    const counts = await client.query(
      `SELECT
         (SELECT count(*) FROM x402_free_calls
           WHERE identity = $1 AND ts >= date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') AS month_used,
         (SELECT count(*) FROM x402_free_calls
           WHERE net = $2 AND ts >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') AS day_used,
         (SELECT count(*) FROM x402_free_calls WHERE proof_sha256 = $3) AS replays`,
      [identity.id, input.net, identity.proofHash],
    );
    const row = counts.rows[0];
    if (!row) throw new Error('counter returned no row');
    const monthUsed = Number(row.month_used);
    const dayUsed = Number(row.day_used);
    if (!Number.isFinite(monthUsed) || !Number.isFinite(dayUsed)) throw new Error('counter returned no number');
    const remaining = Math.max(0, FREE_CALLS_PER_MONTH - monthUsed);

    let status: FreeStatus | null = null;
    let resetAt = monthReset(now);
    if (Number(row.replays) > 0) status = 'replayed';
    else if (remaining === 0) status = 'exhausted';
    else if (dayUsed >= NET_DAILY_CAP) {
      status = 'network_cap';
      resetAt = dayReset(now);
    }
    if (status) {
      await client.query('COMMIT');
      if (status === 'replayed') freeTierStats.replayed += 1;
      if (status === 'exhausted') freeTierStats.exhausted += 1;
      if (status === 'network_cap') freeTierStats.networkCap += 1;
      return { status, remaining, resetAt, identity };
    }

    const inserted = await client.query(
      `INSERT INTO x402_free_calls (identity_kind, identity, via, net, path, price_key, list_amount, proof_sha256)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
      [identity.kind, identity.id, identity.via, input.net, input.path.slice(0, 200), input.priceKey,
        input.listAmount, identity.proofHash],
    );
    await client.query('COMMIT');
    const rowId = inserted.rows[0]?.id;
    if (rowId === undefined || rowId === null) throw new Error('insert returned no id');
    freeTierStats.granted += 1;
    return { status: 'granted', remaining: remaining - 1, resetAt, identity, rowId: String(rowId) };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Give a free call back when the handler did not answer 2xx. A failure here
 * costs the caller one free call and nothing else, so it is logged, not raised.
 */
export async function releaseFreeCall(rowId: string): Promise<void> {
  try {
    await query('DELETE FROM x402_free_calls WHERE id = $1', [rowId]);
  } catch (err) {
    console.warn(`[free-tier] release of ${rowId} failed: ${(err as Error).message}`);
  }
}

// --- the 402 block ---------------------------------------------------------

export interface FreeTierBlock {
  remaining_free: number | null;
  reset_at: string;
  attestation_url: string;
  status: FreeStatus;
  monthly_free_calls: number;
  detail?: string;
  how: string;
}

export const HOW_TEXT =
  `Each identity gets ${FREE_CALLS_PER_MONTH} free calls per calendar month (UTC) on the priced read routes, `
  + 'never on credential issuance. Prove the identity with one of: (a) a wallet: headers '
  + `${HEADER_WALLET}, ${HEADER_WALLET_TIMESTAMP} (unix seconds, decimals allowed; each call needs its own) and ${HEADER_WALLET_SIGNATURE}, an EIP-191 `
  + `personal_sign over "${WALLET_BINDING_VERSION}\\nMETHOD\\nPATH\\nADDRESS(lowercase)\\nTIMESTAMP"; `
  + '(b) the MolTrust gate headers x-moltrust-attestation, x-moltrust-timestamp, x-moltrust-proof; '
  + '(c) the X-API-Key of a registered agent. Anonymous calls have no free allowance. '
  + 'The attestation from attestation_url is free and earns the gate discount on paid calls.';

/**
 * What the 402 body says about free calls. The PAYMENT-REQUIRED header is not
 * touched: the x402 v2 HTTP transport leaves the body to the server ("Response
 * bodies are a server implementation concern", coinbase/x402
 * specs/transports-v2/http.md).
 */
export function freeTierBlock(outcome: FreeOutcome, now: Date = new Date()): FreeTierBlock {
  const did = outcome.identity?.kind === 'did' ? outcome.identity.id : null;
  const remaining = outcome.status === 'anonymous' || outcome.status === 'not_covered' ? 0 : outcome.remaining;
  return {
    remaining_free: remaining,
    reset_at: outcome.resetAt ?? monthReset(now),
    attestation_url: did ? ATTESTATION_URL_TEMPLATE.replace('{did}', encodeURIComponent(did)) : ATTESTATION_URL_TEMPLATE,
    status: outcome.status,
    monthly_free_calls: FREE_CALLS_PER_MONTH,
    ...(outcome.detail ? { detail: outcome.detail } : {}),
    how: HOW_TEXT,
  };
}
