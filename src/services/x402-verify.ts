// x402 payment verification — on-chain, single-use.
//
// The previous check parsed a client-supplied base64 JSON blob and compared
// four field values. Nothing in it was bound to a real payment: no signature,
// no chain lookup, no uniqueness. Anyone could mint
//   {"network":8453,"recipient":"0x3802…","amount":<price>,"token":"0x8335…"}
// and use it forever on every priced endpoint.
//
// A receipt must now carry the hash of a settled Base transaction. The hash is
// claimed in the database before the chain is consulted, so two concurrent
// requests cannot spend the same payment twice, and the transaction itself must
// contain a USDC Transfer to the MolTrust wallet of at least the asking price.
//
// viem and the Base RPC are already used by services/chain.ts; no new package.

import { createPublicClient, http, decodeEventLog, verifyTypedData, type Address, type Hash } from 'viem';
import { base, baseSepolia } from 'viem/chains';
import { CONFIG } from '../config.js';
import { query } from './db.js';
import {
  buildPaymentRequirements,
  buildResourceInfo,
  checkAuthorization,
  isAuthorizationPayload,
  type AuthorizationCheck,
  normalizePaymentPayload,
} from './x402-authorization.js';
import { settle } from './x402-facilitator.js';
import { buildExtensions } from './x402-bazaar.js';
import { logInternal } from '../lib/internal-error.js';

const USDC_DECIMALS = 6;

const ERC20_TRANSFER_ABI = [
  {
    type: 'event',
    name: 'Transfer',
    inputs: [
      { indexed: true, name: 'from', type: 'address' },
      { indexed: true, name: 'to', type: 'address' },
      { indexed: false, name: 'value', type: 'uint256' },
    ],
  },
] as const;

export type VerifyOutcome =
  // `block` is the block the paying transaction landed in, read from the same
  // receipt that proves the transfer. Null only where a stubbed chain client
  // returns a receipt without one. `reopen` is there on an authorization only:
  // the caller runs it when the connection closed before any of the answer was
  // written, and the payer can then collect with the same authorization.
  | {
      ok: true; txHash: string; paid: bigint; payer: string | null; block: number | null;
      reopen?: () => Promise<void>;
    }
  // `txHash` is set when money has already moved for this request (a settlement
  // whose receipt the RPC node has not shown us yet). The caller repeats the
  // same request with the same payment header and gets the answer.
  | { ok: false; reason: string; detail: string; txHash?: string };

/**
 * How long a facilitator settlement is given to show up at our RPC node.
 *
 * The facilitator answers as soon as its own node has the block; ours can be a
 * block or two behind. Reading once turned a paid call into a 402
 * tx_not_settled (agent/score, 2026-12-14, block 70499771). Base produces a
 * block every two seconds, so 15 s covers several blocks of lag while keeping
 * the request well inside any proxy timeout. Mutable for tests only.
 */
const RECEIPT_WAIT = { timeoutMs: 15_000, intervalMs: 750 };

/**
 * Prefix on x402_receipts.path while a settled transaction has not been served.
 * The row blocks the direct-transfer rail from reusing the hash in the
 * meantime; the prefix is dropped by the one request that serves it.
 */
const PENDING_PREFIX = 'pending:';

/**
 * How old a direct transfer may be when it is presented, by the timestamp of
 * the block it landed in. A transfer pays for a request made now, not for one
 * made with any USDC transfer to our wallet from the past.
 */
export const TRANSFER_MAX_AGE_SECONDS = 600;

// Same construction as services/chain.ts.
const chain = CONFIG.isTestnet ? baseSepolia : base;
const client = createPublicClient({ chain, transport: http(CONFIG.baseRpcUrl) });

/**
 * Reserve a transaction hash. Returns false if it was already spent.
 * Claiming before the chain lookup keeps two concurrent requests from both
 * passing on the same payment.
 */
async function claimTxHash(txHash: string, path: string, amount: number): Promise<boolean> {
  const result = await query(
    `INSERT INTO x402_receipts (tx_hash, path, amount_usdc)
     VALUES ($1, $2, $3)
     ON CONFLICT (tx_hash) DO NOTHING`,
    [txHash.toLowerCase(), path, amount],
  );
  return (result.rowCount ?? 0) > 0;
}

/** Give the claim back when the payment turns out not to cover the request. */
async function releaseTxHash(txHash: string): Promise<void> {
  try {
    await query('DELETE FROM x402_receipts WHERE tx_hash = $1', [txHash.toLowerCase()]);
  } catch {
    // A stuck row costs one unusable transaction hash; failing the request is worse.
  }
}

/**
 * Decode a PAYMENT-SIGNATURE (v2) or X-PAYMENT (v1) header.
 *
 * Both specs define the value as bare base64 of the JSON PaymentPayload, and
 * that is what @x402/fetch, @x402/axios and every other standard client send.
 * This parser used to accept only a non-standard "x402 " prefix, which our own
 * self-payment script happened to send, so our tests passed while every real
 * buyer got a 402 with `malformed_receipt` and was never charged (2026-11-06,
 * X402-1106). The prefix is still accepted so existing callers keep working.
 */
function parseReceiptHeader(header: string): Record<string, unknown> | null {
  let encoded = header.trim();
  if (/^x402 /i.test(encoded)) encoded = encoded.slice(5).trim();
  if (!encoded || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(encoded)) return null;
  try {
    // Buffer's base64 decoder also reads the base64url alphabet.
    const decoded = Buffer.from(encoded, 'base64').toString('utf-8');
    const parsed = JSON.parse(decoded);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? normalizePaymentPayload(parsed)
      : null;
  } catch {
    return null;
  }
}

/**
 * Sum the USDC transferred to `recipient` by the given transaction.
 * Returns null when the transaction is missing, reverted, or on another chain.
 */
async function usdcPaidTo(
  txHash: Hash,
  recipient: string,
): Promise<{ total: bigint; payer: string | null; block: number | null } | null> {
  const receipt = await client.getTransactionReceipt({ hash: txHash });
  if (!receipt || receipt.status !== 'success') return null;
  const block = typeof receipt.blockNumber === 'bigint' ? Number(receipt.blockNumber) : null;

  let total = 0n;
  let payer: string | null = null;
  for (const log of receipt.logs) {
    if (log.address.toLowerCase() !== CONFIG.usdc.address.toLowerCase()) continue;
    try {
      const event = decodeEventLog({
        abi: ERC20_TRANSFER_ABI,
        data: log.data,
        topics: log.topics,
      });
      if (event.eventName !== 'Transfer') continue;
      const to = (event.args as { to: Address }).to;
      if (to.toLowerCase() !== recipient.toLowerCase()) continue;
      total += (event.args as { value: bigint }).value;
      // First transfer that actually credits the recipient names the payer.
      if (payer === null) payer = (event.args as { from: Address }).from;
    } catch {
      // Not a Transfer log we can decode — ignore it.
    }
  }
  return { total, payer, block };
}

type SettlementRead =
  | { found: true; settlement: { total: bigint; payer: string | null; block: number | null } | null }
  | { found: false; lastError: string };

/**
 * usdcPaidTo(), repeated until the receipt is there or RECEIPT_WAIT.timeoutMs
 * has passed. Only for a hash a facilitator has just settled: that transaction
 * exists, so "not found" and RPC errors mean "not yet", not "never".
 */
async function waitForSettlement(txHash: Hash, recipient: string): Promise<SettlementRead> {
  const deadline = Date.now() + RECEIPT_WAIT.timeoutMs;
  let lastError = 'unknown error';
  for (;;) {
    try {
      return { found: true, settlement: await usdcPaidTo(txHash, recipient) };
    } catch (err: any) {
      lastError = err?.name === 'TransactionReceiptNotFoundError'
        ? 'receipt not yet available'
        : String(err?.name ?? 'unknown error');
    }
    if (Date.now() + RECEIPT_WAIT.intervalMs > deadline) return { found: false, lastError };
    await new Promise((resolve) => setTimeout(resolve, RECEIPT_WAIT.intervalMs));
  }
}

/**
 * Record a settled x402 payment so the revenue rail has a row, not just a
 * spent-receipt marker. Never fails the request: the caller has already paid
 * and verification succeeded, so a bookkeeping error must not cost them the
 * response. `tx_hash` carries a UNIQUE constraint, which makes this idempotent.
 */
/** Which rail settled a payment. x402_receipts.path already holds the endpoint. */
export type PaymentRail = 'transfer' | 'eip3009';

let paymentEventsHasPath: boolean | null = null;

async function recordPaymentEvent(
  txHash: string,
  payer: string | null,
  recipient: string,
  paid: bigint,
  rail: PaymentRail,
): Promise<void> {
  // Keep the exact base-unit value out of float arithmetic.
  const amount = `${paid / 1_000_000n}.${(paid % 1_000_000n).toString().padStart(6, '0')}`;
  const base = [txHash.toLowerCase(), payer ? payer.toLowerCase() : null, recipient.toLowerCase(), amount];

  // `path` records which rail settled the payment, not the endpoint — the
  // endpoint is already in x402_receipts.path, and what payment_events could
  // not answer was whether the money arrived by a transfer the payer broadcast
  // or by an authorization a facilitator submitted.
  //
  // payment_events is owned by the postgres role and this one may not ALTER it,
  // so the column arrives through a migration applied by hand. Until that lands
  // it is simply absent, and dropping the row entirely would lose a real
  // payment over a reporting field. Probed once, then remembered.
  if (paymentEventsHasPath !== false) {
    try {
      await query(
        `INSERT INTO payment_events (tx_hash, from_address, to_address, amount_usdc, token, path)
         VALUES ($1, $2, $3, $4, 'USDC', $5)
         ON CONFLICT (tx_hash) DO NOTHING`,
        [...base, rail],
      );
      paymentEventsHasPath = true;
      return;
    } catch (err: any) {
      if (err?.code !== '42703') {
        console.error('[x402] payment_events insert failed:', err?.message ?? err);
        return;
      }
      paymentEventsHasPath = false;
      console.warn('[x402] payment_events has no path column yet — run the migration');
    }
  }

  try {
    await query(
      `INSERT INTO payment_events (tx_hash, from_address, to_address, amount_usdc, token)
       VALUES ($1, $2, $3, $4, 'USDC')
       ON CONFLICT (tx_hash) DO NOTHING`,
      base,
    );
  } catch (err: any) {
    console.error('[x402] payment_events insert failed:', err?.message ?? err);
  }
}

/** Reserve an authorization nonce. False if it was already used. */
async function claimNonce(nonce: string, path: string, amount: number): Promise<boolean> {
  const result = await query(
    `INSERT INTO x402_authorizations (nonce, path, amount_usdc)
     VALUES ($1, $2, $3)
     ON CONFLICT (nonce) DO NOTHING`,
    [nonce, path, amount],
  );
  return (result.rowCount ?? 0) > 0;
}

/**
 * Free a nonce that has not been settled. A row that already names a
 * transaction stays: money has moved for it, and the row is what lets the
 * payer collect the answer with the same authorization.
 */
async function releaseNonce(nonce: string): Promise<void> {
  try {
    await query('DELETE FROM x402_authorizations WHERE nonce = $1 AND tx_hash IS NULL', [nonce]);
  } catch {
    // A stuck row costs one unusable nonce; failing the request is worse.
  }
}

/**
 * Free a nonce whose settlement the chain has refused (reverted, or moved less
 * than the price), together with the hold on its transaction hash.
 */
async function dropSettlement(nonce: string, txHash: string): Promise<void> {
  try {
    await query('DELETE FROM x402_authorizations WHERE nonce = $1', [nonce]);
  } catch {
    // As in releaseNonce.
  }
  await releaseTxHash(txHash);
}

/**
 * Prefix on x402_receipts.path of a payment whose answer was lost: served, but
 * the connection had closed before a byte of it was written. The full form is
 * `undelivered:<repeats used>:<path>`. See docs/invariants/paid-answer-lost.md.
 */
const UNDELIVERED_PREFIX = 'undelivered:';

/**
 * How long after settlement, and how often, a lost answer can be asked for
 * again. The count is there because every repeat runs the handler, and a caller
 * who keeps hanging up would otherwise get that work for one payment.
 */
export const REDELIVERY = { windowSeconds: 600, maxRepeats: 5 } as const;

/**
 * How long a claimed nonce without a transaction counts as being settled right
 * now. Handler and facilitator call (15 s) fit in it; an older row is a request
 * that died in between.
 */
const IN_FLIGHT_SECONDS = 120;

type ClaimedNonce =
  // Settled and not served, or served and lost. `repeats` counts the times a
  // lost answer has been asked for; `lostAs` is the row value of a lost one.
  | { state: 'open'; txHash: string; repeats: number; lostAs?: string }
  // Another request holds this authorization and has not settled it yet.
  | { state: 'in_flight' }
  | { state: 'used' };

/**
 * A nonce that is already claimed: has it been settled and not yet served,
 * for this payer and this path? Then the transaction it names is returned and
 * the request resumes at the receipt read, with no second settlement.
 */
async function claimedNonce(nonce: string, payer: string, path: string): Promise<ClaimedNonce> {
  const used: ClaimedNonce = { state: 'used' };
  let row: {
    tx_hash: string | null; payer: string | null; path: string; receipt_path: string | null; in_flight?: boolean;
  } | undefined;
  try {
    const result = await query(
      `SELECT a.tx_hash, a.payer, a.path, r.path AS receipt_path,
              a.seen_at > NOW() - INTERVAL '${IN_FLIGHT_SECONDS} seconds' AS in_flight
         FROM x402_authorizations a
         LEFT JOIN x402_receipts r ON r.tx_hash = lower(a.tx_hash)
        WHERE a.nonce = $1`,
      [nonce],
    );
    row = result?.rows?.[0];
  } catch {
    return used;
  }
  if (!row || row.path !== path) return used;
  if (!row.tx_hash) return row.in_flight === true ? { state: 'in_flight' } : used;
  // The nonce is public once the transaction is mined, and EIP-3009 nonces are
  // per signer: someone else can sign their own authorization with this nonce.
  // Only the payer who settled it may collect.
  if (!row.payer || row.payer.toLowerCase() !== payer.toLowerCase()) return used;
  // Held and not served, or the hold row was never written.
  if (row.receipt_path === null || row.receipt_path.startsWith(PENDING_PREFIX)) {
    return { state: 'open', txHash: row.tx_hash, repeats: 0 };
  }
  const lost = /^undelivered:(\d+):/.exec(row.receipt_path);
  if (lost && Number(lost[1]) < REDELIVERY.maxRepeats) {
    return { state: 'open', txHash: row.tx_hash, repeats: Number(lost[1]), lostAs: row.receipt_path };
  }
  // Served: the row carries the bare path.
  return used;
}

/**
 * Use up one repeat of a lost answer. False when the window has closed or
 * another request took this repeat first. Counted before the handler runs, so
 * the limit holds for parallel requests too. Call it only after the signature
 * has been checked, or a stranger could use the repeats up.
 */
async function claimRepeat(txHash: string, path: string, repeats: number, lostAs: string): Promise<boolean> {
  const result = await query(
    `UPDATE x402_receipts SET path = $3
      WHERE tx_hash = $1 AND path = $2
        AND seen_at > NOW() - INTERVAL '${REDELIVERY.windowSeconds} seconds'`,
    [txHash.toLowerCase(), lostAs, `${UNDELIVERED_PREFIX}${repeats + 1}:${path}`],
  );
  return (result.rowCount ?? 0) > 0;
}

/**
 * Take "served" back: the connection closed before any of the answer was
 * written. Changes nothing on a row that is not marked served.
 */
async function reopenSettlement(txHash: string, path: string, repeats: number): Promise<void> {
  try {
    await query('UPDATE x402_receipts SET path = $3 WHERE tx_hash = $1 AND path = $2', [
      txHash.toLowerCase(),
      path,
      `${UNDELIVERED_PREFIX}${repeats}:${path}`,
    ]);
    console.warn(`[x402] answer for ${txHash} not delivered, connection closed; the payer can repeat the request`);
  } catch (err: any) {
    console.error('[x402] could not reopen undelivered payment', txHash, err?.message ?? err);
  }
}

/**
 * Mark a settled transaction as served. Exactly one request wins: the insert
 * if no hold row exists, the update if it is still held or its answer was lost.
 */
async function serveSettlement(txHash: string, path: string, amount: number): Promise<boolean> {
  const result = await query(
    `INSERT INTO x402_receipts (tx_hash, path, amount_usdc)
     VALUES ($1, $2, $3)
     ON CONFLICT (tx_hash) DO UPDATE SET path = EXCLUDED.path
       WHERE x402_receipts.path LIKE '${PENDING_PREFIX}%'
          OR x402_receipts.path LIKE '${UNDELIVERED_PREFIX}%'`,
    [txHash.toLowerCase(), path, amount],
  );
  return (result.rowCount ?? 0) > 0;
}

/** The EIP-712 type USDC (FiatToken v2) signs for transferWithAuthorization. */
const TRANSFER_WITH_AUTHORIZATION_TYPES = {
  TransferWithAuthorization: [
    { name: 'from', type: 'address' },
    { name: 'to', type: 'address' },
    { name: 'value', type: 'uint256' },
    { name: 'validAfter', type: 'uint256' },
    { name: 'validBefore', type: 'uint256' },
    { name: 'nonce', type: 'bytes32' },
  ],
} as const;

/**
 * Does the signature over this authorization recover to its `from`?
 *
 * The facilitator checks this too, but only when it is asked to settle. On the
 * settle-after-answer routes the handler runs on the strength of the pre-check
 * alone, so a forged signature has to be caught here, or anyone could have the
 * handler's work done and the upstream called for a payment that never existed.
 *
 * The domain is the one the challenge advertises in `extra` (name, version),
 * on the configured network against its USDC contract, built by the same
 * function the 402 uses. checkAuthorization() only admits 65-byte signatures, so this is a
 * plain ECDSA recovery; a smart-wallet (ERC-1271/6492) signature never gets
 * this far, today or before this change.
 */
async function authorizationSignatureValid(
  checked: Extract<AuthorizationCheck, { ok: true }>,
  path: string,
  expectedPrice: number,
  recipient: string,
): Promise<boolean> {
  const { extra, asset } = buildPaymentRequirements(path, expectedPrice, CONFIG.network, recipient);
  const auth = checked.payload.payload.authorization;
  try {
    // Addresses lowercased: EIP-712 encodes an address as 20 bytes, so case
    // carries no meaning in the hash, but viem rejects a mixed-case address
    // whose checksum is wrong, and a client is free to send either.
    return await verifyTypedData({
      address: auth.from.toLowerCase() as Address,
      domain: {
        name: extra.name,
        version: extra.version,
        chainId: CONFIG.chainId,
        verifyingContract: asset.toLowerCase() as Address,
      },
      types: TRANSFER_WITH_AUTHORIZATION_TYPES,
      primaryType: 'TransferWithAuthorization',
      message: {
        from: auth.from.toLowerCase() as Address,
        to: auth.to.toLowerCase() as Address,
        value: BigInt(auth.value),
        validAfter: BigInt(auth.validAfter),
        validBefore: BigInt(auth.validBefore),
        nonce: auth.nonce as Hash,
      },
      signature: checked.payload.payload.signature as Hash,
    });
  } catch {
    return false;
  }
}

/** The 402 reason while another request is settling the same authorization. */
export const SETTLEMENT_IN_PROGRESS = 'settlement_in_progress';

type PrecheckedAuthorization =
  // `pendingTx`: this authorization was settled by an earlier request that ran
  // out of time reading the receipt or lost its connection; commit resumes
  // there. `repeats`: how often a lost answer has been asked for, this time
  // included.
  | { ok: true; checked: Extract<AuthorizationCheck, { ok: true }>; pendingTx?: string; repeats?: number }
  | { ok: false; reason: string; detail: string };

/**
 * Everything about an EIP-3009 authorization that can be decided without
 * moving money: the terms (checkAuthorization), optionally the signature, and
 * the nonce claim. A claimed nonce is either committed or released by the
 * caller; nothing here settles.
 */
async function precheckAuthorization(
  decoded: unknown,
  expectedPrice: number,
  path: string,
  recipient: string,
  verifySignature: boolean,
): Promise<PrecheckedAuthorization> {
  const checked = checkAuthorization(decoded, expectedPrice, recipient, CONFIG.network);
  if (!checked.ok) {
    return { ok: false, reason: checked.reason, detail: checked.detail };
  }

  if (verifySignature && !(await authorizationSignatureValid(checked, path, expectedPrice, recipient))) {
    return {
      ok: false,
      reason: 'invalid_signature',
      detail: 'The signature does not recover to authorization.from under the USDC EIP-712 domain '
        + `(name and version as in accepts[0].extra, chainId ${CONFIG.chainId}).`,
    };
  }

  const claimed = await claimNonce(checked.nonce, path, expectedPrice);
  if (!claimed) {
    const earlier = await claimedNonce(checked.nonce, checked.payer, path);
    if (earlier.state === 'open') {
      // Resuming hands out a paid answer, so the signature is checked here
      // even where the facilitator would otherwise have done it: it will not
      // be asked again.
      if (!verifySignature && !(await authorizationSignatureValid(checked, path, expectedPrice, recipient))) {
        return {
          ok: false,
          reason: 'invalid_signature',
          detail: 'The signature does not recover to authorization.from under the USDC EIP-712 domain.',
        };
      }
      const { txHash, repeats, lostAs } = earlier;
      if (lostAs === undefined) return { ok: true, checked, pendingTx: txHash };
      if (await claimRepeat(txHash, path, repeats, lostAs)) {
        return { ok: true, checked, pendingTx: txHash, repeats: repeats + 1 };
      }
    }
    if (earlier.state === 'in_flight') {
      return {
        ok: false,
        reason: SETTLEMENT_IN_PROGRESS,
        detail: 'An earlier request with this authorization is still being settled. Do not pay again; '
          + 'repeat the same request with the same payment header in a few seconds.',
      };
    }
    return {
      ok: false,
      reason: 'authorization_replayed',
      detail: 'This authorization nonce has already been used.',
    };
  }
  return { ok: true, checked };
}

/**
 * Settle a prechecked authorization through the facilitator, then confirm the
 * result on-chain before anything is served.
 *
 * The facilitator says a transaction exists. That is a claim, and it is checked
 * with the same usdcPaidTo() the direct-transfer path uses — no 200 is issued
 * on the strength of a signature or a /verify answer.
 *
 * Before settlement, every failure releases the nonce, so the same
 * authorization can be presented again. After settlement the money has moved:
 * the nonce is bound to the transaction at once, and the receipt is read with
 * waitForSettlement(). If it is still not there when RECEIPT_WAIT runs out,
 * the binding stays, the answer names the transaction (`settlement_pending`),
 * and the same request with the same authorization resumes here via
 * `pendingTx`, without a second settlement.
 */
async function commitAuthorization(
  checked: Extract<AuthorizationCheck, { ok: true }>,
  expectedPrice: number,
  path: string,
  recipient: string,
  method: string,
  pendingTx?: string,
  repeats = 0,
): Promise<VerifyOutcome> {
  let txHash: string;
  if (pendingTx) {
    txHash = pendingTx;
  } else {
    const requirements = buildPaymentRequirements(path, expectedPrice, CONFIG.network, recipient);
    // Hand the facilitator a PaymentPayload in the shape @x402/core defines:
    // resource and accepted at the top, the scheme's own payload underneath.
    // What the caller sent is normalised rather than forwarded, so a client that
    // echoes a stale or edited offer cannot smuggle it past us into settlement.
    // The catalogue entry is written from this payload, not from the challenge.
    // The extension is rebuilt here rather than taken from what the caller
    // echoed, for the same reason `accepted` is: a payer must not get to write
    // our listing. A client that ignored the extension entirely still registers
    // the endpoint by paying for it.
    const extensions = buildExtensions(method, path);
    const settled = await settle(
      {
        x402Version: 2,
        resource: buildResourceInfo(method, path),
        accepted: requirements,
        payload: checked.payload.payload,
        ...(extensions ? { extensions } : {}),
      },
      requirements,
    );
    if (!settled.ok) {
      await releaseNonce(checked.nonce);
      return { ok: false, reason: settled.reason, detail: settled.detail };
    }

    if (!/^0x[a-fA-F0-9]{64}$/.test(settled.txHash)) {
      await releaseNonce(checked.nonce);
      return {
        ok: false,
        reason: 'settlement_rejected',
        detail: `Facilitator returned "${settled.txHash}", which is not a transaction hash.`,
      };
    }
    txHash = settled.txHash;

    // The nonce is spent: bind it to the transaction before the chain is read,
    // so a receipt that is late cannot cost the payer the answer. The hold row
    // in x402_receipts keeps the direct-transfer rail from reusing the hash
    // while it is not yet served.
    try {
      await query('UPDATE x402_authorizations SET nonce = nonce, payer = $2, tx_hash = $3 WHERE nonce = $1', [
        checked.nonce,
        checked.payer,
        txHash,
      ]);
    } catch (err: any) {
      console.error('[x402] could not bind nonce to settlement', txHash, err?.message ?? err);
    }
    try {
      await claimTxHash(txHash, PENDING_PREFIX + path, expectedPrice);
    } catch (err: any) {
      console.error('[x402] could not hold settled tx', txHash, err?.message ?? err);
    }
  }

  const read = await waitForSettlement(txHash as Hash, recipient);
  if (!read.found) {
    console.warn(
      `[x402] settlement ${txHash} not readable after ${RECEIPT_WAIT.timeoutMs} ms (${read.lastError}); nonce kept`,
    );
    return {
      ok: false,
      reason: 'settlement_pending',
      detail: `Payment settled in ${txHash}, but the receipt was not readable from Base within `
        + `${RECEIPT_WAIT.timeoutMs / 1000} s. Repeat the same request with the same payment header; `
        + 'it will not be charged again.',
      txHash,
    };
  }

  const settlement = read.settlement;
  const required = BigInt(Math.round(expectedPrice * 10 ** USDC_DECIMALS));
  if (settlement === null || settlement.total < required) {
    await dropSettlement(checked.nonce, txHash);
    return {
      ok: false,
      reason: 'insufficient_payment',
      detail: `Settlement moved ${settlement?.total ?? 0n} of ${required} required (USDC base units).`,
    };
  }

  // One answer per payment: of an original request still waiting and a retry
  // that resumed, only the first to get here serves.
  if (!(await serveSettlement(txHash, path, expectedPrice))) {
    return {
      ok: false,
      reason: 'authorization_replayed',
      detail: `The payment in ${txHash} has already been used for a request.`,
    };
  }

  await recordPaymentEvent(
    txHash,
    settlement.payer ?? checked.payer,
    recipient,
    settlement.total,
    'eip3009',
  );

  return {
    ok: true,
    txHash,
    paid: settlement.total,
    payer: settlement.payer ?? checked.payer,
    block: settlement.block,
    reopen: () => reopenSettlement(txHash, path, repeats),
  };
}

/**
 * Settle-before-handler, as every priced route except the settle-after-answer
 * ones does it: precheck and commit back to back. The signature is left to the
 * facilitator here, exactly as before — it verifies it in the same call that
 * settles, and nothing is served before that call has returned.
 */
async function settleAuthorization(
  decoded: unknown,
  expectedPrice: number,
  path: string,
  recipient: string,
  method: string,
): Promise<VerifyOutcome> {
  const pre = await precheckAuthorization(decoded, expectedPrice, path, recipient, false);
  if (!pre.ok) return pre;
  return commitAuthorization(pre.checked, expectedPrice, path, recipient, method, pre.pendingTx, pre.repeats);
}

/**
 * Verify that the caller has paid at least `expectedPrice` USDC to `recipient`
 * for this request, and that the payment has not been used before.
 */
export async function verifyPayment(
  header: string,
  expectedPrice: number,
  path: string,
  recipient: string,
  // Only the bazaar extension needs this, and only on the settlement path. It
  // defaults so the existing callers and tests keep their four arguments.
  method: string = 'GET',
  // The one wallet a direct transfer may come from. A transfer from another one
  // is refused and its hash released, so its sender can still use it. The payer
  // of an authorization is checked before this call, see authorizationPayer().
  expectedPayer?: string,
): Promise<VerifyOutcome> {
  const receipt = parseReceiptHeader(header);
  if (!receipt) {
    return {
      ok: false,
      reason: 'malformed_receipt',
      detail: 'Expected base64-encoded JSON (an x402 PaymentPayload) in PAYMENT-SIGNATURE or X-PAYMENT.',
    };
  }

  // An EIP-3009 authorization and a transaction hash are both valid receipts.
  // They are told apart by shape, so a caller never has to declare which path
  // it is using.
  if (isAuthorizationPayload(receipt)) {
    return settleAuthorization(receipt, expectedPrice, path, recipient, method);
  }

  return verifyTransfer(receipt, expectedPrice, path, recipient, expectedPayer);
}

/**
 * The wallet an EIP-3009 authorization in this header takes the money from, or
 * null for a direct transfer or an unreadable header. Unverified: a false value
 * fails the signature check at settlement.
 */
export function authorizationPayer(header: string): string | null {
  const receipt = parseReceiptHeader(header);
  if (!receipt || !isAuthorizationPayload(receipt)) return null;
  const { authorization } = receipt.payload as { authorization?: { from?: unknown } | null };
  return typeof authorization?.from === 'string' ? authorization.from : null;
}

/**
 * The direct-transfer rail: the caller broadcast a USDC transfer and names it
 * by hash. Claims the hash, then reads the transfer from Base.
 */
async function verifyTransfer(
  receipt: Record<string, unknown>,
  expectedPrice: number,
  path: string,
  recipient: string,
  expectedPayer?: string,
): Promise<VerifyOutcome> {
  const rawHash = String(receipt.txHash ?? receipt.transactionHash ?? '');
  if (!/^0x[a-fA-F0-9]{64}$/.test(rawHash)) {
    return {
      ok: false,
      reason: 'missing_tx_hash',
      detail:
        'Receipt must reference a settled Base transaction: { "txHash": "0x…" }. ' +
        'Field-only receipts are no longer accepted.',
    };
  }

  const declaredNetwork = Number(receipt.network ?? receipt.chainId ?? CONFIG.chainId);
  if (declaredNetwork !== CONFIG.chainId) {
    return { ok: false, reason: 'wrong_network', detail: `Payments settle on ${CONFIG.networkLabel} (${CONFIG.chainId}).` };
  }

  const required = BigInt(Math.round(expectedPrice * 10 ** USDC_DECIMALS));

  // Claim first: a losing racer must not also pass.
  const claimed = await claimTxHash(rawHash, path, expectedPrice);
  if (!claimed) {
    return {
      ok: false,
      reason: 'receipt_replayed',
      detail: 'This transaction has already been used for a request.',
    };
  }

  let settlement: { total: bigint; payer: string | null; block: number | null } | null;
  try {
    settlement = await usdcPaidTo(rawHash as Hash, recipient);
  } catch (err: any) {
    await releaseTxHash(rawHash);
    // viem throws instead of returning null when the hash is simply unknown to
    // the chain. That is a client-supplied bad receipt, not an outage on our
    // side, and reporting it as 'chain_unavailable' sends operators hunting for
    // an RPC problem that does not exist.
    if (err?.name === 'TransactionReceiptNotFoundError') {
      return { ok: false, reason: 'tx_not_settled', detail: 'Transaction not found or reverted.' };
    }
    return {
      ok: false,
      reason: 'chain_unavailable',
      detail: `Could not read the transaction from Base. Reference: ${logInternal('x402 receipt read', err)}`,
    };
  }

  if (settlement === null) {
    await releaseTxHash(rawHash);
    return { ok: false, reason: 'tx_not_settled', detail: 'Transaction not found or reverted.' };
  }
  const paid = settlement.total;
  if (paid < required) {
    await releaseTxHash(rawHash);
    return {
      ok: false,
      reason: 'insufficient_payment',
      detail: `Transaction paid ${paid} of ${required} required (USDC base units).`,
    };
  }

  // A payer the receipt names must be the one the transfer came from.
  const declaredPayer = receipt.payer ?? receipt.from;
  if (declaredPayer !== undefined && declaredPayer !== null) {
    if (
      typeof declaredPayer !== 'string' ||
      settlement.payer === null ||
      declaredPayer.toLowerCase() !== settlement.payer.toLowerCase()
    ) {
      await releaseTxHash(rawHash);
      return {
        ok: false,
        reason: 'payer_mismatch',
        detail: 'The transfer was not sent by the payer the receipt names.',
      };
    }
  }

  if (expectedPayer !== undefined && settlement.payer?.toLowerCase() !== expectedPayer.toLowerCase()) {
    await releaseTxHash(rawHash);
    return {
      ok: false,
      reason: 'payer_mismatch',
      detail: 'The transfer must come from the address in the request body. It was not used: '
        + 'repeat the request with the address that sent it.',
    };
  }

  // The transfer must be recent: its block time within TRANSFER_MAX_AGE_SECONDS.
  if (settlement.block === null) {
    await releaseTxHash(rawHash);
    return { ok: false, reason: 'tx_not_settled', detail: 'Transaction has no block yet.' };
  }
  let blockTime: number;
  try {
    const block = await client.getBlock({ blockNumber: BigInt(settlement.block) });
    blockTime = Number(block.timestamp);
  } catch (err: any) {
    await releaseTxHash(rawHash);
    return {
      ok: false,
      reason: 'chain_unavailable',
      detail: `Could not read the block of the transaction from Base. Reference: ${logInternal('x402 block read', err)}`,
    };
  }
  const age = Math.floor(Date.now() / 1000) - blockTime;
  if (!Number.isFinite(age) || age > TRANSFER_MAX_AGE_SECONDS) {
    await releaseTxHash(rawHash);
    return {
      ok: false,
      reason: 'transfer_too_old',
      detail: `A direct transfer pays for a request within ${TRANSFER_MAX_AGE_SECONDS} s of its block.`,
    };
  }

  await recordPaymentEvent(rawHash, settlement.payer, recipient, paid, 'transfer');

  return { ok: true, txHash: rawHash, paid, payer: settlement.payer, block: settlement.block };
}

export type PreparedPayment =
  | {
      ok: true;
      rail: PaymentRail;
      /** Settle (EIP-3009) or confirm (transfer). Releases its own claim on failure. */
      commit: () => Promise<VerifyOutcome>;
      /** Give the claim back: the answer was not worth charging for. */
      release: () => Promise<void>;
    }
  | { ok: false; reason: string; detail: string };

/**
 * Settle-after-answer: everything that can be decided before the handler runs,
 * with the money left where it is.
 *
 * EIP-3009: the authorization's terms, its signature (checked locally, since
 * the handler now runs before the facilitator ever sees it) and the nonce
 * claim. commit() settles through the facilitator and confirms on-chain;
 * release() frees the nonce so the payer can present the same authorization
 * again. Nothing has moved until commit() runs.
 *
 * Direct transfer: the money is already on-chain when the request arrives, and
 * nothing we do can un-send it. So the transfer is verified in full here, and
 * what release() gives back is the claim on the transaction hash: a request
 * whose answer was not worth charging for (an error status, an empty hit) does
 * not use the payment up, and the same transaction pays for the retry.
 * commit() only hands over the verified outcome.
 */
export async function preparePayment(
  header: string,
  expectedPrice: number,
  path: string,
  recipient: string,
  method: string = 'GET',
): Promise<PreparedPayment> {
  const receipt = parseReceiptHeader(header);
  if (!receipt) {
    return {
      ok: false,
      reason: 'malformed_receipt',
      detail: 'Expected base64-encoded JSON (an x402 PaymentPayload) in PAYMENT-SIGNATURE or X-PAYMENT.',
    };
  }

  if (isAuthorizationPayload(receipt)) {
    const pre = await precheckAuthorization(receipt, expectedPrice, path, recipient, true);
    if (!pre.ok) return pre;
    const { checked, pendingTx, repeats } = pre;
    return {
      ok: true,
      rail: 'eip3009',
      commit: () => commitAuthorization(checked, expectedPrice, path, recipient, method, pendingTx, repeats),
      release: () => releaseNonce(checked.nonce),
    };
  }

  const outcome = await verifyTransfer(receipt, expectedPrice, path, recipient);
  if (!outcome.ok) return outcome;
  return {
    ok: true,
    rail: 'transfer',
    commit: async () => outcome,
    release: () => releaseTxHash(outcome.txHash),
  };
}

export const __testing = {
  parseReceiptHeader,
  usdcPaidTo,
  RECEIPT_WAIT,
  /** Shorten the receipt wait so a test does not sit out 15 s. */
  setReceiptWait(timeoutMs: number, intervalMs: number) {
    RECEIPT_WAIT.timeoutMs = timeoutMs;
    RECEIPT_WAIT.intervalMs = intervalMs;
  },
};
