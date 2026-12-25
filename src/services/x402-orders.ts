// The memory of signed payments: one row of x402_authorizations per EIP-3009
// nonce, from the first presentation to an hour after the settlement
// (migrations/2026-12-25_x402_kept_answers.sql).
//
// Life of a row: claimed → submitted to the facilitator → settled (tx_hash) →
// answered. It is deleted only where no money moved. One request at a time works
// on a row; it holds the lease.
import { query } from './db.js';
import type { PaidRequest } from './x402-request.js';

/** How long after the settlement the answer can be collected, and is kept. */
export const COLLECT_SECONDS = 3600;

/**
 * How often the handler runs for one settled payment. More than once only when it
 * failed or the process died, because a finished answer is kept.
 */
export const MAX_RUNS = 6;

/**
 * How long a request may work on a payment before another one takes over. The
 * facilitator call (15 s), the receipt read (15 s) and the handler fit in it; after
 * that the first request is taken for dead.
 */
export const LEASE_SECONDS = 120;

export interface KeptAnswer {
  status: number;
  headers: [string, string][];
  body: string;
}

export interface Order {
  nonce: string;
  payer: string | null;
  path: string;
  paymentId: string | null;
  fingerprint: string | null;
  proofDigest: string | null;
  /** The price it was accepted for, in USDC. */
  amount: number;
  validBefore: number;
  txHash: string | null;
  /** Unix seconds of the last submission, null if the facilitator never got it. */
  submittedAt: number | null;
  /** Another request is working on it. */
  leased: boolean;
  /** ISO time until which the answer can be collected, null before the settlement. */
  collectUntil: string | null;
  collectable: boolean;
  answer: KeptAnswer | null;
}

/** Holder of the lease. The text form of lease_until, which no other request has. */
export type Lease = string | null;

const LEASE = `NOW() + INTERVAL '${LEASE_SECONDS} seconds'`;
const WINDOW = `INTERVAL '${COLLECT_SECONDS} seconds'`;

/** Reserve a payment for a request. Undefined if the nonce or the payment id is taken. */
export async function claimOrder(
  o: { nonce: string; payer: string; validBefore: string; amount: number }, r: PaidRequest,
): Promise<{ lease: Lease } | undefined> {
  const result = await query(
    `INSERT INTO x402_authorizations
       (nonce, path, amount_usdc, payer, valid_before, route, payment_id, fingerprint, proof_digest, lease_until)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, ${LEASE})
     ON CONFLICT DO NOTHING
     RETURNING lease_until::text AS lease`,
    [o.nonce, r.path, o.amount, o.payer, o.validBefore, r.route, r.paymentId, r.fingerprint, r.proofDigest],
  );
  return (result.rowCount ?? 0) > 0 ? { lease: result.rows?.[0]?.lease ?? null } : undefined;
}

/**
 * The row of this nonce, or else the one the same payer opened on the same route
 * under the same payment id. The nonce wins: it is the same payment.
 */
export async function findOrder(nonce: string, payer: string, r: PaidRequest): Promise<Order | null> {
  const { rows } = await query(
    `SELECT a.tx_hash, a.nonce, a.payer, a.path, a.payment_id, a.fingerprint, a.proof_digest, a.amount_usdc,
            a.valid_before, a.answer, floor(extract(epoch FROM a.submitted_at)) AS submitted_at,
            COALESCE(a.lease_until, a.seen_at + INTERVAL '${LEASE_SECONDS} seconds') > NOW() AS leased,
            a.settled_at + ${WINDOW} AS collect_until,
            a.settled_at > NOW() - ${WINDOW} AS collectable
       FROM x402_authorizations a
      WHERE a.nonce = $1
         OR (a.payer = $2 AND a.route = $3 AND a.payment_id = $4)
      ORDER BY (a.nonce = $1) DESC
      LIMIT 1`,
    [nonce, payer, r.route, r.paymentId],
  );
  const row = rows?.[0];
  if (!row) return null;
  return {
    nonce: row.nonce,
    payer: row.payer ? String(row.payer).toLowerCase() : null,
    path: row.path,
    paymentId: row.payment_id ?? null,
    fingerprint: row.fingerprint ?? null,
    proofDigest: row.proof_digest ?? null,
    amount: Number(row.amount_usdc),
    validBefore: Number(row.valid_before ?? 0),
    txHash: row.tx_hash ?? null,
    submittedAt: row.submitted_at == null ? null : Number(row.submitted_at),
    leased: row.leased === true,
    collectUntil: row.collect_until ? new Date(row.collect_until).toISOString() : null,
    collectable: row.collectable === true,
    answer: row.answer ? (JSON.parse(row.answer) as KeptAnswer) : null,
  };
}

/** Become the one request that works on this row. Undefined if another one is. */
export async function takeLease(nonce: string): Promise<{ lease: Lease } | undefined> {
  const result = await query(
    `UPDATE x402_authorizations SET lease_until = ${LEASE}
      WHERE nonce = $1 AND answer IS NULL AND COALESCE(lease_until, seen_at + INTERVAL '${LEASE_SECONDS} seconds') <= NOW()
      RETURNING lease_until::text AS lease`,
    [nonce],
  );
  return (result.rowCount ?? 0) > 0 ? { lease: result.rows?.[0]?.lease ?? null } : undefined;
}

/** Let the next repeat in at once. A lease that was taken over is left alone. */
export async function freeLease(nonce: string, lease: Lease): Promise<void> {
  try {
    await query('UPDATE x402_authorizations SET lease_until = NOW() WHERE nonce = $1 AND lease_until::text = $2', [nonce, lease]);
  } catch (err: any) {
    // It runs out by itself.
    console.error('[x402] could not free the lease on a payment:', err?.message ?? err);
  }
}

/**
 * Written before the facilitator is called. If the process dies during the call,
 * this is what says that the money may have moved. A failure here stops the
 * request before anything is charged.
 */
export async function markSubmitted(nonce: string): Promise<void> {
  await query('UPDATE x402_authorizations SET submitted_at = NOW() WHERE nonce = $1', [nonce]);
}

/** Bind the payment to its transaction. Returns until when the answer can be collected. */
export async function bindSettlement(nonce: string, payer: string, txHash: string): Promise<string | null> {
  const { rows } = await query(
    `UPDATE x402_authorizations SET payer = $2, tx_hash = $3, settled_at = COALESCE(settled_at, NOW())
      WHERE nonce = $1
      RETURNING settled_at + ${WINDOW} AS collect_until`,
    [nonce, payer, txHash],
  );
  return rows?.[0]?.collect_until ? new Date(rows[0].collect_until).toISOString() : null;
}

/** Count a run of the handler, before it starts. False when they are used up. */
export async function startRun(nonce: string): Promise<boolean> {
  const result = await query(
    `UPDATE x402_authorizations SET runs = runs + 1 WHERE nonce = $1 AND runs < ${MAX_RUNS}`, [nonce]);
  return (result.rowCount ?? 0) > 0;
}

/**
 * Keep the answer a settled payment bought. The first one stays. `proofDigest` is
 * the holder proof it was given for, which can be a later one than the first.
 */
export async function keepAnswer(nonce: string, answer: KeptAnswer, proofDigest: string | null): Promise<void> {
  await query(
    `UPDATE x402_authorizations SET answer = $2, proof_digest = $3, lease_until = NOW()
      WHERE nonce = $1 AND answer IS NULL AND tx_hash IS NOT NULL`,
    [nonce, JSON.stringify(answer), proofDigest],
  );
}

/**
 * Give a payment back to its payer: the row is gone and the same authorization
 * can be presented as new. A row that names a transaction stays. Whoever calls
 * this has made sure that nothing was charged and nothing still can be.
 */
export async function releaseOrder(nonce: string): Promise<void> {
  try {
    await query('DELETE FROM x402_authorizations WHERE nonce = $1 AND tx_hash IS NULL', [nonce]);
  } catch {
    // A stuck row costs one unusable nonce; failing the request is worse.
  }
}

/** Drop the answers and payment ids whose time is over. The nonce stays, so the payment stays spent. */
export async function forgetAnswers(): Promise<void> {
  await query(
    `UPDATE x402_authorizations SET answer = NULL, payment_id = NULL
      WHERE settled_at <= NOW() - ${WINDOW} AND (answer IS NOT NULL OR payment_id IS NOT NULL)`,
  );
}
