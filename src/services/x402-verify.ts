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
  CLOCK_SKEW_SECONDS,
  isAuthorizationPayload,
  type AuthorizationCheck,
  normalizePaymentPayload,
} from './x402-authorization.js';
import { authorizationUsed, settlementOf } from './x402-chain-state.js';
import { settle } from './x402-facilitator.js';
import { buildExtensions } from './x402-bazaar.js';
import {
  bindSettlement, claimOrder, findOrder, forgetAnswers, freeLease, keepAnswer, markSubmitted, releaseOrder, startRun,
  takeLease, type KeptAnswer, type Lease, type Order,
} from './x402-orders.js';
import { describeRequest, HOLDER_PROOF_ROUTES, paymentIdentifier, type PaidRequest } from './x402-request.js';
import { matchPriceKey } from '../middleware/x402-prices.js';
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

/**
 * What happens to the answer of a payment by authorization
 * (docs/invariants/paid-answer-lost.md). The caller ends with keep() or giveUp().
 */
export interface Delivery {
  /** Before a handler runs on a settled payment. False when its runs are used up. */
  begin: () => Promise<boolean>;
  /** Store the finished answer. From here on a repeat gets this one. */
  keep: (answer: KeptAnswer) => Promise<void>;
  /** There is no answer. The next repeat may try at once. */
  giveUp: () => Promise<void>;
}

export type VerifyOutcome =
  // `block` is the block the paying transaction landed in, read from the same
  // receipt that proves the transfer. Null only where a stubbed chain client
  // returns a receipt without one. `delivery` is there on an authorization only.
  | {
      ok: true; txHash: string; paid: bigint; payer: string | null; block: number | null;
      delivery?: Delivery;
    }
  // `txHash` is set when money has already moved for this request (a settlement
  // whose receipt the RPC node has not shown us yet). The caller repeats the
  // same request with the same payment header and gets the answer, up to
  // `collectUntil`.
  | { ok: false; reason: string; detail: string; txHash?: string; collectUntil?: string };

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
 * Prefix on x402_receipts.path while a settled transaction has not been answered.
 * The row keeps the direct-transfer rail and the deposits of moltrust-api from
 * using the hash as well; the prefix is dropped when the answer is stored.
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

/**
 * Forget a payment whose settlement the chain has refused (reverted, or moved less
 * than the price), together with the hold on its transaction hash.
 */
async function dropSettlement(nonce: string, txHash: string): Promise<void> {
  try {
    await query('DELETE FROM x402_authorizations WHERE nonce = $1', [nonce]);
  } catch {
    // As in releaseOrder.
  }
  await releaseTxHash(txHash);
}

/**
 * Take the hash of a settled authorization, so that neither the direct-transfer
 * rail nor a deposit (moltrust-api, app/usdc.py) can use the transfer as well.
 * False if one of them has it already.
 */
async function holdTxHash(txHash: string, path: string, amount: number): Promise<boolean> {
  const result = await query(
    `INSERT INTO x402_receipts (tx_hash, path, amount_usdc)
     VALUES ($1, $2, $3)
     ON CONFLICT (tx_hash) DO UPDATE SET path = EXCLUDED.path
       WHERE x402_receipts.path LIKE '${PENDING_PREFIX}%'`,
    [txHash.toLowerCase(), PENDING_PREFIX + path, amount],
  );
  return (result.rowCount ?? 0) > 0;
}

/** Mark a settled transaction as answered: the path loses its prefix. */
async function serveSettlement(txHash: string, path: string, amount: number): Promise<void> {
  await query(
    `INSERT INTO x402_receipts (tx_hash, path, amount_usdc)
     VALUES ($1, $2, $3)
     ON CONFLICT (tx_hash) DO UPDATE SET path = EXCLUDED.path
       WHERE x402_receipts.path LIKE '${PENDING_PREFIX}%'`,
    [txHash.toLowerCase(), path, amount],
  );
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

/** The 402 reason while another request is working on the same payment. */
export const SETTLEMENT_IN_PROGRESS = 'settlement_in_progress';

/** The reason while nobody can say whether the money moved. Answered without an offer. */
export const SETTLEMENT_UNKNOWN = 'settlement_unknown';

type Refusal = Extract<VerifyOutcome, { ok: false }>;

const IN_PROGRESS: Refusal = {
  ok: false,
  reason: SETTLEMENT_IN_PROGRESS,
  detail: 'An earlier request with this payment is still being worked on. Do not pay again; '
    + 'repeat the same request with the same payment header in a few seconds.',
};
const REPLAYED: Refusal = {
  ok: false,
  reason: 'authorization_replayed',
  detail: 'This authorization nonce has already been used.',
};
const INVALID_SIGNATURE: Refusal = {
  ok: false,
  reason: 'invalid_signature',
  detail: 'The signature does not recover to authorization.from under the USDC EIP-712 domain '
    + `(name and version as in accepts[0].extra, chainId ${CONFIG.chainId}).`,
};
const unresolved = (what: string): Refusal => ({
  ok: false,
  reason: SETTLEMENT_UNKNOWN,
  detail: `${what} It is not known yet whether the payment went through. Do not sign another one: repeat the same `
    + 'request with the same payment header. If the payment went through you get the answer, and if it did not it is '
    + 'submitted again; an authorization can move money only once.',
});

type CheckedAuthorization = Extract<AuthorizationCheck, { ok: true }>;

/** A signed payment this request works on. It holds the lease of the row. */
type OpenPayment = {
  ok: true;
  checked: CheckedAuthorization;
  request: PaidRequest;
  amount: number;
  /** Differs from checked.nonce when the payer signed anew under the same payment id. */
  nonce: string;
  lease: Lease;
  /** Set when an earlier request has already submitted this payment. */
  earlier: boolean;
  txHash: string | null;
  collectUntil: string | null;
};

/**
 * Whether this request may work on a signed payment: the terms, the signature
 * where nobody else checks it, and the claim on the nonce and the payment id.
 * Nothing here settles.
 */
async function openPayment(
  decoded: unknown,
  expectedPrice: number,
  request: PaidRequest,
  recipient: string,
  verifySignature: boolean,
): Promise<OpenPayment | Refusal> {
  // Price and expiry decide whether a new payment is taken. One that is already
  // here was taken under them, so it is looked up first.
  const form = checkAuthorization(decoded, 0, recipient, CONFIG.network, undefined, true);
  if (!form.ok) return form;
  const earlier = await findOrder(form.nonce, form.payer, request);
  // Where the facilitator settles before anything is handed out it also checks the
  // signature. An earlier payment is not settled again, and a payment id is
  // claimed for the payer before the facilitator is asked.
  if ((verifySignature || earlier || request.paymentId)
      && !(await authorizationSignatureValid(form, request.path, expectedPrice, recipient))) {
    return INVALID_SIGNATURE;
  }
  if (earlier) {
    const reopened = await reopenPayment(earlier, form, request);
    if (reopened !== 'free') return reopened;
  }

  const checked = checkAuthorization(decoded, expectedPrice, recipient, CONFIG.network);
  if (!checked.ok) return checked;
  // Frees the payment ids whose hour is over.
  await forgetAnswers();
  const claim = await claimOrder({
    nonce: checked.nonce, payer: checked.payer, amount: expectedPrice,
    validBefore: checked.payload.payload.authorization.validBefore,
  }, request);
  if (!claim) return (await findOrder(checked.nonce, checked.payer, request))?.leased ? IN_PROGRESS : REPLAYED;
  return {
    ok: true, checked, request, amount: expectedPrice, nonce: checked.nonce, lease: claim.lease,
    earlier: false, txHash: null, collectUntil: null,
  };
}

/**
 * A payment that is already here. 'free' when it does not stand in the way of the
 * one presented now: the chain shows that it never went through and no longer
 * can, or it only shares the payment id and its hour is over.
 */
async function reopenPayment(
  order: Order, checked: CheckedAuthorization, request: PaidRequest,
): Promise<OpenPayment | Refusal | 'free'> {
  // The nonce is public once the transaction is mined, and EIP-3009 nonces are per
  // signer: someone else can sign their own authorization with this nonce.
  if (order.payer !== checked.payer) return order.leased && !order.payer ? IN_PROGRESS : REPLAYED;
  const samePayment = order.nonce === checked.nonce;
  if (order.txHash && !order.collectable) return samePayment ? REPLAYED : 'free';
  // What differs in content has had its 409 (findRepeat).
  if (order.fingerprint !== request.fingerprint) return REPLAYED;
  // An answer that is there now was not there when findRepeat looked.
  if (order.leased || order.answer) return IN_PROGRESS;

  const taken = await takeLease(order.nonce);
  if (!taken) return IN_PROGRESS;
  const open: OpenPayment = {
    ok: true, checked, request, amount: order.amount, nonce: order.nonce, lease: taken.lease,
    earlier: order.submittedAt !== null, txHash: order.txHash, collectUntil: order.collectUntil,
  };
  if (order.txHash) return open;

  const now = Math.floor(Date.now() / 1000);
  const submittable = samePayment && order.validBefore > now + CLOCK_SKEW_SECONDS;
  if (order.submittedAt === null) {
    // The request died before it called the facilitator.
    if (submittable) return open;
    await releaseOrder(order.nonce);
    return 'free';
  }
  const used = await authorizationUsed(client, checked.payer, order.nonce);
  if (used) {
    const txHash = await settlementOf(client, checked.payer, order.nonce, order.submittedAt);
    if (txHash) {
      open.txHash = await bind(open, txHash);
      return open;
    }
  } else if (used === false) {
    if (submittable) return open;
    // Past its end by more than the clocks can differ: it cannot go through any more.
    if (now > order.validBefore + CLOCK_SKEW_SECONDS) {
      await releaseOrder(order.nonce);
      return 'free';
    }
  }
  await freeLease(order.nonce, taken.lease);
  return unresolved(samePayment
    ? 'An earlier request submitted this payment and got no clear answer.'
    : 'An earlier payment under this payment identifier was submitted and got no clear answer.');
}

/**
 * Tie the payment to its transaction, before the chain is read any further: a
 * receipt that is late, or a crash, cannot cost the payer the answer from here on.
 * Returns the hash, or '' if the transfer already pays for something else.
 */
async function bind(payment: OpenPayment, txHash: string): Promise<string> {
  try {
    if (!(await holdTxHash(txHash, payment.request.path, payment.amount))) return '';
  } catch (err: any) {
    console.error('[x402] could not hold settled tx', txHash, err?.message ?? err);
  }
  try {
    payment.collectUntil = await bindSettlement(payment.nonce, payment.checked.payer, txHash);
  } catch (err: any) {
    // The row still says "submitted", so the next request finds the transaction on the chain.
    console.error('[x402] could not bind nonce to settlement', txHash, err?.message ?? err);
  }
  return txHash;
}

/**
 * Hand the payment to the facilitator. Where its answer leaves open whether the
 * money moved, the chain decides, and until it can, the payment is kept
 * (docs/invariants/settlement-outcome-unknown.md).
 */
async function submit(payment: OpenPayment, recipient: string): Promise<{ txHash: string } | Refusal> {
  const { checked, request, nonce, lease, amount } = payment;
  try {
    await markSubmitted(nonce);
  } catch (err) {
    // Not submitted without the note that says so.
    if (payment.earlier) await freeLease(nonce, lease);
    else await releaseOrder(nonce);
    return {
      ok: false,
      reason: 'settlement_failed',
      detail: `The payment could not be recorded and was not submitted. Reference: ${logInternal('x402 submission', err)}`,
    };
  }
  const submittedAt = Math.floor(Date.now() / 1000);
  const requirements = buildPaymentRequirements(request.path, amount, CONFIG.network, recipient);
  // Hand the facilitator a PaymentPayload in the shape @x402/core defines:
  // resource and accepted at the top, the scheme's own payload underneath.
  // What the caller sent is normalised rather than forwarded, so a client that
  // echoes a stale or edited offer cannot smuggle it past us into settlement.
  // The catalogue entry is written from this payload, not from the challenge.
  // The extension is rebuilt here rather than taken from what the caller
  // echoed, for the same reason `accepted` is: a payer must not get to write
  // our listing. A client that ignored the extension entirely still registers
  // the endpoint by paying for it.
  const extensions = buildExtensions(request.method, request.path);
  const settled = await settle(
    {
      x402Version: 2,
      resource: buildResourceInfo(request.method, request.path),
      accepted: requirements,
      payload: checked.payload.payload,
      ...(extensions ? { extensions } : {}),
    },
    requirements,
  );
  const named = settled.ok && /^0x[a-fA-F0-9]{64}$/.test(settled.txHash);
  if (settled.ok && named) return { txHash: await bind(payment, settled.txHash) };

  const failure = settled.ok
    ? { reason: 'settlement_rejected', detail: `Facilitator returned "${settled.txHash}", which is not a transaction hash.`, unknown: true }
    : settled;
  const said = `${failure.reason}: ${failure.detail}`.replace(/\s+/g, ' ').slice(0, 300);
  // Asked before every release: the facilitator can be wrong about its own failure.
  const used = await authorizationUsed(client, checked.payer, nonce);
  const txHash = used ? await settlementOf(client, checked.payer, nonce, submittedAt) : null;
  if (txHash) {
    console.warn(`[x402] settlement of ${nonce} found on chain in ${txHash}; the facilitator had said ${said}`);
    return { txHash: await bind(payment, txHash) };
  }
  // "Already used", and our node does not know it yet: it lags behind.
  const saysUsed = /already[ _-]?used|nonce[ _-]?used/i.test(failure.detail);
  if (used !== false || failure.unknown || payment.earlier || saysUsed) {
    console.warn(`[x402] settlement outcome unknown for ${nonce} on ${request.route} (${said}); payment kept`);
    await freeLease(nonce, lease);
    return unresolved(failure.detail);
  }
  await releaseOrder(nonce);
  return { ok: false, reason: failure.reason, detail: failure.detail };
}

/**
 * Settle an open payment, unless that has happened, then confirm the result
 * on-chain before anything is served.
 *
 * The facilitator says a transaction exists. That is a claim, and it is checked
 * with the same usdcPaidTo() the direct-transfer path uses — no 200 is issued
 * on the strength of a signature or a /verify answer. If the receipt is still not
 * there when RECEIPT_WAIT runs out, the answer names the transaction
 * (`settlement_pending`), and the same request with the same payment resumes here
 * without a second settlement.
 */
async function commitPayment(payment: OpenPayment, recipient: string): Promise<VerifyOutcome> {
  const { checked, request, nonce, lease, amount } = payment;
  let { txHash } = payment;
  if (txHash === null) {
    const submitted = await submit(payment, recipient);
    if ('ok' in submitted) return submitted;
    txHash = submitted.txHash;
  }
  if (!txHash) {
    await freeLease(nonce, lease);
    return { ok: false, reason: 'authorization_replayed', detail: 'The transfer of this authorization has already paid for something else.' };
  }

  const read = await waitForSettlement(txHash as Hash, recipient);
  if (!read.found) {
    console.warn(
      `[x402] settlement ${txHash} not readable after ${RECEIPT_WAIT.timeoutMs} ms (${read.lastError}); nonce kept`,
    );
    await freeLease(nonce, lease);
    const until = payment.collectUntil;
    return {
      ok: false,
      reason: 'settlement_pending',
      detail: `Payment settled in ${txHash}, but the receipt was not readable from Base within `
        + `${RECEIPT_WAIT.timeoutMs / 1000} s. Repeat the same request with the same payment header`
        + `${until ? ` until ${until}` : ''}, also after the authorization has expired; it will not be charged again.`,
      txHash,
      ...(until ? { collectUntil: until } : {}),
    };
  }

  const settlement = read.settlement;
  const required = BigInt(Math.round(amount * 10 ** USDC_DECIMALS));
  if (settlement === null || settlement.total < required) {
    await dropSettlement(nonce, txHash);
    return {
      ok: false,
      reason: 'insufficient_payment',
      detail: `Settlement moved ${settlement?.total ?? 0n} of ${required} required (USDC base units).`,
    };
  }

  await recordPaymentEvent(txHash, settlement.payer ?? checked.payer, recipient, settlement.total, 'eip3009');

  const paidBy = txHash;
  return {
    ok: true,
    txHash,
    paid: settlement.total,
    payer: settlement.payer ?? checked.payer,
    block: settlement.block,
    delivery: {
      begin: async () => {
        if (await startRun(nonce)) return true;
        await freeLease(nonce, lease);
        return false;
      },
      keep: async (answer) => {
        await keepAnswer(nonce, answer, request.proofDigest);
        await serveSettlement(paidBy, request.path, amount);
      },
      giveUp: () => freeLease(nonce, lease),
    },
  };
}

export type Repeat =
  /** Not a repeat, or one that has to go through verifyPayment(). */
  | { kind: 'none' }
  | { kind: 'refused'; status: 400 | 409; error: string; message: string }
  | { kind: 'answered'; answer: KeptAnswer };

/**
 * What an earlier request with the same payment, or with the same payment
 * identifier from the same payer, has already decided: its answer, or that this
 * request is a different one. Asked before anything else looks at the request, so
 * that a repeat does not fail on a holder proof the first request used up.
 */
export async function findRepeat(
  header: string, method: string, path: string, route: string, body: string, recipient: string,
): Promise<Repeat> {
  const receipt = parseReceiptHeader(header);
  if (!receipt || !isAuthorizationPayload(receipt)) return { kind: 'none' };
  const id = paymentIdentifier(receipt);
  if (id === undefined) {
    return {
      kind: 'refused', status: 400, error: 'invalid_payment_identifier',
      message: 'The payment-identifier must be 16 to 128 letters, digits, hyphens or underscores.',
    };
  }
  const checked = checkAuthorization(receipt, 0, recipient, CONFIG.network, undefined, true);
  if (!checked.ok) return { kind: 'none' };
  const request = describeRequest(method, path, route, body, id);
  const order = await findOrder(checked.nonce, checked.payer, request);
  if (!order || order.payer !== checked.payer || order.fingerprint === null) return { kind: 'none' };
  // A payment id is free again when its hour is over.
  const samePayment = order.nonce === checked.nonce;
  if (!samePayment && order.txHash && !order.collectable) return { kind: 'none' };
  if (!(await authorizationSignatureValid(checked, path, order.amount, recipient))) return { kind: 'none' };

  if (order.fingerprint !== request.fingerprint) {
    return {
      kind: 'refused', status: 409,
      ...(samePayment
        ? { error: 'payment_conflict', message: 'This payment belongs to a request with other content.' }
        : { error: 'payment_identifier_conflict', message: 'This payment-identifier belongs to a request with other content. Use a new one for a new request.' }),
    };
  }
  if (!order.answer || !order.collectable) return { kind: 'none' };
  // For a credential the caller also shows something only the first request
  // carried: its holder proof or its payment identifier.
  if (HOLDER_PROOF_ROUTES.has(route) && order.proofDigest !== request.proofDigest
      && !(id !== null && id === order.paymentId)) {
    return {
      kind: 'refused', status: 409, error: 'payment_proof_mismatch',
      message: 'This payment has been answered. The answer goes to a request with the same holder proof as the first '
        + 'one, or with its payment-identifier.',
    };
  }
  return { kind: 'answered', answer: order.answer };
}

/**
 * Settle-before-handler, as every priced route except the settle-after-answer
 * ones does it. The signature of a new payment is left to the facilitator here —
 * it verifies it in the same call that settles, and nothing is served before that
 * call has returned.
 */
async function settleAuthorization(
  decoded: Record<string, unknown>,
  expectedPrice: number,
  request: PaidRequest,
  recipient: string,
): Promise<VerifyOutcome> {
  const payment = await openPayment(decoded, expectedPrice, request, recipient, false);
  return payment.ok ? commitPayment(payment, recipient) : payment;
}

const requestOf = (receipt: Record<string, unknown>, method: string, path: string, body: string) =>
  describeRequest(method, path, matchPriceKey(method, path) ?? `${method} ${path}`, body, paymentIdentifier(receipt) ?? null);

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
  // The request body: a signed payment is tied to the request it was made for.
  body: string = '',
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
    return settleAuthorization(receipt, expectedPrice, requestOf(receipt, method, path, body), recipient);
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
      /**
       * An earlier request has submitted this payment, so the money has moved or
       * may have. Then commit() comes first and the handler after it, as on every
       * other route: an answer we would not charge for no longer helps the payer.
       */
      submitted: boolean;
      /** Settle (EIP-3009) or confirm (transfer). Decides itself what becomes of its claim. */
      commit: () => Promise<VerifyOutcome>;
      /** Give the claim back: the answer was not worth charging for. */
      release: () => Promise<void>;
    }
  | Refusal;

/**
 * Settle-after-answer: everything that can be decided before the handler runs,
 * with the money left where it is.
 *
 * EIP-3009: the authorization's terms, its signature (checked locally, since
 * the handler now runs before the facilitator ever sees it) and the nonce
 * claim. commit() settles through the facilitator and confirms on-chain;
 * release() frees the nonce so the payer can present the same authorization
 * again. Nothing has moved until commit() runs, so release() asks no chain; do not
 * call it on a payment that is `submitted`, or after commit().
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
  body: string = '',
  /** As in verifyPayment(). */
  expectedPayer?: string,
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
    const payment = await openPayment(receipt, expectedPrice, requestOf(receipt, method, path, body), recipient, true);
    if (!payment.ok) return payment;
    return {
      ok: true,
      rail: 'eip3009',
      submitted: payment.earlier || payment.txHash !== null,
      commit: () => commitPayment(payment, recipient),
      release: () => releaseOrder(payment.nonce),
    };
  }

  const outcome = await verifyTransfer(receipt, expectedPrice, path, recipient, expectedPayer);
  if (!outcome.ok) return outcome;
  return {
    ok: true,
    rail: 'transfer',
    submitted: false,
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
