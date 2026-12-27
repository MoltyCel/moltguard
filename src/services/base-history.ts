// What an address did and holds on Base, read by moltrust-api on this host
// (app/base_history.py there; the source is Ankr, whose key this process does not
// have). Replaces base.blockscout.com, which answers scripts with a browser check.
//
// Every function here throws WalletUnavailable when the read fails. An empty list
// is an answer: the source was asked and knows of nothing.
import { INTERNAL_API } from '../lib/internal-api.js';
import { pathSegment } from '../lib/outbound-url.js';
import { reading } from '../lib/wallet-unavailable.js';

/** The API reads up to ten pages with 8 s each; most answers take one. */
const TIMEOUT_MS = 25_000;

export interface BaseTransaction {
  hash: string;
  /** Lower case. */
  from: string;
  /** Lower case. Null where the transaction created a contract. */
  to: string | null;
  /** Wei, decimal. */
  value: string;
  /** Unix seconds. */
  timestamp: number;
}

async function ask(what: string, url: string): Promise<any> {
  return reading(what, async () => {
    const res = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS) });
    const body: any = await res.json().catch(() => null);
    if (res.status !== 200) throw new Error(`HTTP ${res.status} ${body?.reason ?? ''}`.trim());
    if (typeof body?.complete !== 'boolean') throw new Error('answer without `complete`');
    return body;
  });
}

const isTransaction = (t: any): t is BaseTransaction =>
  typeof t?.hash === 'string' && typeof t.from === 'string' && (t.to === null || typeof t.to === 'string')
  && /^\d+$/.test(t.value) && Number.isInteger(t.timestamp);

/**
 * The newest (`desc`) or oldest (`asc`) transactions from or to an address, at most
 * `limit`. `complete` is false when there are more.
 */
export async function readTransactions(
  address: string, order: 'asc' | 'desc', limit: number,
): Promise<{ complete: boolean; transactions: BaseTransaction[] }> {
  const what = 'transactions';
  const body = await ask(what,
    `${INTERNAL_API}/internal/base/transactions/${pathSegment(address)}?order=${order}&limit=${encodeURIComponent(limit)}`);
  return reading(what, async () => {
    const { complete, transactions } = body;
    if (!Array.isArray(transactions) || !transactions.every(isTransaction)) throw new Error('unexpected answer');
    return { complete, transactions };
  });
}

/** The ids of the ERC-721 tokens of `contract` that an address holds. */
export async function readTokenIds(address: string, contract: string): Promise<string[]> {
  const what = 'tokens';
  const body = await ask(what,
    `${INTERNAL_API}/internal/base/tokens/${pathSegment(address)}?contract=${encodeURIComponent(contract)}`);
  return reading(what, async () => {
    const ids = body.token_ids;
    if (!Array.isArray(ids) || !ids.every((id) => typeof id === 'string' && /^\d+$/.test(id))) {
      throw new Error('unexpected answer');
    }
    return ids;
  });
}
