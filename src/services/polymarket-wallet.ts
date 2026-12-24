// What a wallet did on Polymarket, read from the Polymarket data API v2
// (https://data-api.polymarket.com/v2/openapi.json; v1 answers 410 since
// 2026-11-02). Rule: docs/invariants/prediction-sync.md.
//
// An answer without the expected fields counts as no answer. Reading a missing
// number as 0 would store a record nobody measured, and an outage would look
// like a wallet that never traded.

/** The trades of a wallet on one market, added up. */
export interface MarketTrades {
  /** Condition id, 0x and 64 hex characters. */
  marketId: string;
  /** Null when Polymarket has no title for the market. */
  question: string | null;
  /** Label of the side the trades back, e.g. "Yes". Null when no trade names it. */
  outcome: string | null;
  /** The same side by its index: 0 is `yes`, 1 is `no`. */
  position: 'yes' | 'no';
  /** USDC spent on this market; 0 when the trades read here only sold. */
  amountIn: number;
  lastTradeAt: string;
}

export interface WalletRecord {
  /** Trades, USDC volume and result of the whole history, not of the trades read here. */
  totalBets: number;
  totalVolume: number;
  netPnl: number;
  lastTradeAt: string;
  /** Newest market first, from the last 1000 trades, the most v2 serves per page. */
  markets: MarketTrades[];
}

export type WalletActivity =
  | { status: 'ok'; record: WalletRecord }
  | { status: 'no_activity' }
  /** Polymarket adds up several wallets of one account; the result is not this wallet's alone. */
  | { status: 'shared_account' }
  | { status: 'source_unavailable'; reason: string };

const TIMEOUT_MS = 10_000;
/** Shorter, because a paid request waits for it. */
const FIRST_TRADE_TIMEOUT_MS = 5_000;

const cache = new Map<string, { data: WalletActivity; ts: number }>();
const CACHE_TTL = 5 * 60 * 1000; // 5 minutes

export function clearWalletActivityCache(): void {
  cache.clear();
}

class UnexpectedAnswer extends Error {}

type Fields = Record<string, unknown>;

function object(value: unknown, name: string): Fields {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new UnexpectedAnswer(`${name} is not an object`);
  return value as Fields;
}
function number(row: Fields, name: string): number {
  const value = row[name];
  if (typeof value !== 'number' || !Number.isFinite(value)) throw new UnexpectedAnswer(`${name} is not a number`);
  return value;
}
function text(row: Fields, name: string): string {
  const value = row[name];
  if (typeof value !== 'string') throw new UnexpectedAnswer(`${name} is not a string`);
  return value;
}

async function dataOf(response: Response, name: string): Promise<unknown> {
  if (!response.ok) throw new UnexpectedAnswer(`${name} answered ${response.status}`);
  const body = object(await response.json(), name);
  if (!('data' in body)) throw new UnexpectedAnswer(`${name} has no data`);
  return body.data;
}

interface Trade {
  wallet: string;
  marketId: string | null;
  question: string;
  outcome: string;
  /** 0 or 1; anything else has no side. */
  index: number;
  buy: boolean;
  shares: number;
  usdc: number;
  at: number;
}

function readTrade(value: unknown): Trade {
  const row = object(value, 'trade');
  const side = text(row, 'side');
  if (side !== 'BUY' && side !== 'SELL') throw new UnexpectedAnswer('side is neither BUY nor SELL');
  const at = number(row, 'timestamp'); // seconds since 1970
  if (!Number.isInteger(at) || at < 1_500_000_000 || at > Date.now() / 1000 + 86_400) {
    throw new UnexpectedAnswer('timestamp is not a time in seconds');
  }
  // A combo trade covers several markets and has a condition id of its own.
  const marketId = row.is_combo === true ? null : text(row, 'condition_id').toLowerCase();
  if (marketId !== null && !/^0x[0-9a-f]{64}$/.test(marketId)) throw new UnexpectedAnswer('condition_id is not a condition id');
  return {
    wallet: text(row, 'proxy_wallet').toLowerCase(),
    marketId,
    question: text(row, 'title').trim(), // some titles end in a space
    outcome: text(row, 'outcome').trim(),
    index: number(row, 'outcome_index'),
    buy: side === 'BUY',
    shares: number(row, 'size'),
    usdc: number(row, 'usdc_size'),
    at,
  };
}

const usdc = (value: number) => Math.round(value * 1e6) / 1e6;
const iso = (seconds: number) => new Date(seconds * 1000).toISOString();

/** One entry per market. `trades` come newest first and keep that order. */
function byMarket(trades: Trade[]): MarketTrades[] {
  const markets = new Map<string, Trade[]>();
  for (const t of trades) {
    if (t.marketId === null || (t.index !== 0 && t.index !== 1)) continue;
    const list = markets.get(t.marketId);
    if (list) list.push(t); else markets.set(t.marketId, [t]);
  }
  return [...markets].map(([marketId, list]) => {
    // Shares bought minus shares sold, side 0 against side 1. Even means the
    // wallet traded its way out; then the newest trade decides.
    const net = list.reduce((sum, t) => sum + (t.buy === (t.index === 0) ? t.shares : -t.shares), 0);
    const newest = list[0];
    const backsFirst = Math.abs(net) < 1e-6 ? newest.buy === (newest.index === 0) : net > 0;
    return {
      marketId,
      question: list.find((t) => t.question)?.question ?? null,
      outcome: list.find((t) => t.index === (backsFirst ? 0 : 1) && t.outcome)?.outcome ?? null,
      position: backsFirst ? 'yes' : 'no',
      amountIn: usdc(list.reduce((sum, t) => sum + (t.buy ? t.usdc : 0), 0)),
      lastTradeAt: iso(newest.at),
    };
  });
}

async function readWallet(address: string): Promise<WalletActivity> {
  const signal = AbortSignal.timeout(TIMEOUT_MS);
  // start=1: without it v2 leaves out everything older than three years.
  const [activity, volume, stats] = await Promise.all([
    fetch(`https://data-api.polymarket.com/v2/activity?user=${encodeURIComponent(address)}&type=TRADE&start=1&limit=1000`, { signal }),
    fetch(`https://data-api.polymarket.com/v2/user-volume?user=${encodeURIComponent(address)}`, { signal }),
    fetch(`https://data-api.polymarket.com/v2/user-stats?user=${encodeURIComponent(address)}`, { signal }),
  ]);

  const rows = await dataOf(activity, 'activity');
  if (!Array.isArray(rows)) throw new UnexpectedAnswer('activity is not a list');
  const trades = rows.map(readTrade);
  if (trades.length === 0) return { status: 'no_activity' };

  const own = object(await dataOf(volume, 'user-volume'), 'user-volume');
  const result = object(object(await dataOf(stats, 'user-stats'), 'user-stats').all_time_pnl, 'all_time_pnl');
  const totalBets = number(own, 'trade_count');

  // For the active wallet of an account, trades and result cover every wallet
  // of that account, while user-volume covers the one asked for.
  if (trades.some((t) => t.wallet !== address) || number(result, 'trade_count') > totalBets) {
    return { status: 'shared_account' };
  }

  return {
    status: 'ok',
    record: {
      totalBets,
      totalVolume: number(own, 'volume_usdc'),
      netPnl: number(result, 'trade_pnl'),
      lastTradeAt: iso(trades[0].at),
      markets: byMarket(trades),
    },
  };
}

/** Logs why an answer could not be used, and returns it. */
function unusable(what: string, err: unknown): string {
  const reason = err instanceof UnexpectedAnswer ? err.message : `no answer (${(err as Error).name})`;
  console.error(`Polymarket ${what}: ${reason}`);
  return reason;
}

/**
 * When the wallet traded first: the start of the history its figures cover.
 * Null without a usable answer. The caller then names no start.
 */
export async function fetchFirstTradeAt(walletAddress: string): Promise<string | null> {
  const address = walletAddress.toLowerCase();
  try {
    const rows = await dataOf(await fetch(
      `https://data-api.polymarket.com/v2/activity?user=${encodeURIComponent(address)}&type=TRADE&start=1&sort_direction=ASC&limit=1`,
      { signal: AbortSignal.timeout(FIRST_TRADE_TIMEOUT_MS) },
    ), 'activity');
    if (!Array.isArray(rows) || rows.length !== 1) throw new UnexpectedAnswer('activity is not a list of one trade');
    const trade = readTrade(rows[0]);
    if (trade.wallet !== address) throw new UnexpectedAnswer('the first trade is of another wallet of the account');
    return iso(trade.at);
  } catch (err) {
    unusable('first trade', err);
    return null;
  }
}

export async function fetchWalletActivity(walletAddress: string): Promise<WalletActivity> {
  const address = walletAddress.toLowerCase();
  const cached = cache.get(address);
  if (cached && Date.now() - cached.ts < CACHE_TTL) return cached.data;

  let data: WalletActivity;
  try {
    data = await readWallet(address);
  } catch (err) {
    data = { status: 'source_unavailable', reason: unusable('sync', err) };
  }
  cache.set(address, { data, ts: Date.now() });
  return data;
}
