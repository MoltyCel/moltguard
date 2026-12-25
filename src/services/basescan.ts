import { createPublicClient, http, type Address } from 'viem';
import { base, baseSepolia } from 'viem/chains';
import { CONFIG } from '../config.js';
import { reading } from '../lib/wallet-unavailable.js';
import { readTransactions } from './base-history.js';

const client = createPublicClient({
  chain: CONFIG.isTestnet ? baseSepolia : base, transport: http(CONFIG.baseRpcUrl),
});

// In-memory cache with TTL (5 minutes). Holds what was read, never a failed read.
const cache = new Map<string, { data: any; expiresAt: number }>();
const CACHE_TTL = 5 * 60 * 1000;

function getCached<T>(key: string): T | null {
  const entry = cache.get(key);
  if (!entry || entry.expiresAt < Date.now()) {
    cache.delete(key);
    return null;
  }
  return entry.data as T;
}

function setCache(key: string, data: any): void {
  cache.set(key, { data, expiresAt: Date.now() + CACHE_TTL });
}

// Cleanup stale entries every 10 minutes
setInterval(() => {
  const now = Date.now();
  for (const [key, val] of cache) {
    if (val.expiresAt < now) cache.delete(key);
  }
}, 10 * 60 * 1000);

export interface WalletHistory {
  firstTxTimestamp: number | null;   // unix seconds
  firstTxHash: string | null;
  ageSeconds: number | null;
  totalTxCount: number;              // exact up to COUNT_LIMIT, a lower bound above
  uniqueCounterparties: number;
  fundingSource: string | null;      // address that first funded this wallet
  fundingTxHash: string | null;
  fundingAmountEth: string | null;
  recentTxCount30d: number;          // txs in last 30 days
}

/** How far transactions are counted. The score is full at 500. */
const COUNT_LIMIT = 1000;
/** Age, funding source and counterparties come from these. */
const OLDEST = 100;
const NEWEST = 200;

/**
 * Get full wallet history. Throws WalletUnavailable when it cannot be read
 * (docs/invariants/wallet-history-read.md).
 */
export async function getWalletHistory(address: string): Promise<WalletHistory> {
  const cacheKey = `history:${address.toLowerCase()}`;
  const cached = getCached<WalletHistory>(cacheKey);
  if (cached) return cached;

  const addrLower = address.toLowerCase();
  const [newest, nonce] = await Promise.all([
    readTransactions(address, 'desc', COUNT_LIMIT),
    reading('nonce', () => client.getTransactionCount({ address: address as Address })),
  ]);
  const { complete, transactions: all } = newest;

  // The chain counts what an address sent. Where it has sent something and the
  // index knows of nothing, the index is missing the history. A contract, and an
  // account that delegates to one (EIP-7702), has a nonce without having sent
  // anything, so only a plain account is judged by it.
  if (complete && nonce > 0 && !all.some((tx) => tx.from === addrLower)) {
    await reading('transactions', async () => {
      const code = await client.getCode({ address: address as Address });
      if (!code || code === '0x') throw new Error(`the index has none, the nonce is ${nonce}`);
    });
  }

  const firstTxs = complete
    ? all.slice(-OLDEST).reverse()
    : (await readTransactions(address, 'asc', OLDEST)).transactions;
  const recentTxs = all.slice(0, NEWEST);

  const first = firstTxs[0];
  // Funding source: first incoming ETH transfer
  const funding = firstTxs.find((tx) => tx.to === addrLower && BigInt(tx.value) > 0n);

  // Count unique counterparties and recent txs over both sets
  const counterparties = new Set<string>();
  const thirtyDaysAgo = Math.floor(Date.now() / 1000) - 30 * 86400;
  let recent30d = 0;
  for (const tx of new Map([...firstTxs, ...recentTxs].map((t) => [t.hash, t])).values()) {
    if (tx.from !== addrLower) counterparties.add(tx.from);
    if (tx.to && tx.to !== addrLower) counterparties.add(tx.to);
    if (tx.timestamp >= thirtyDaysAgo) recent30d++;
  }

  const result: WalletHistory = {
    firstTxTimestamp: first?.timestamp ?? null,
    firstTxHash: first?.hash ?? null,
    ageSeconds: first ? Math.floor(Date.now() / 1000) - first.timestamp : null,
    totalTxCount: complete ? all.length : Math.max(all.length, nonce),
    uniqueCounterparties: counterparties.size,
    fundingSource: funding?.from ?? null,
    fundingTxHash: funding?.hash ?? null,
    fundingAmountEth: funding ? (Number(BigInt(funding.value)) / 1e18).toFixed(6) : null,
    recentTxCount30d: recent30d,
  };
  setCache(cacheKey, result);
  return result;
}

/**
 * Check if a wallet was funded by a known Sybil source.
 * Returns wallets that funded multiple new wallets recently.
 * Throws WalletUnavailable when the wallet or its funder cannot be read.
 */
export async function traceFundingCluster(address: string): Promise<{
  funderAddress: string | null;
  funderTxCount: number;
  siblingWallets: number;
}> {
  const cacheKey = `cluster:${address.toLowerCase()}`;
  const cached = getCached<{ funderAddress: string | null; funderTxCount: number; siblingWallets: number }>(cacheKey);
  if (cached) return cached;

  const { fundingSource } = await getWalletHistory(address);
  // The funder's outgoing transactions
  const funderTxs = fundingSource ? (await readTransactions(fundingSource, 'desc', NEWEST)).transactions : [];

  // Count unique wallets this funder sent ETH to
  const fundedWallets = new Set<string>();
  for (const tx of funderTxs) {
    if (tx.from === fundingSource && tx.to && BigInt(tx.value) > 0n) fundedWallets.add(tx.to);
  }

  const result = {
    funderAddress: fundingSource,
    funderTxCount: funderTxs.length,
    siblingWallets: fundedWallets.size,
  };
  setCache(cacheKey, result);
  return result;
}
