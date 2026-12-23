// Does the market behind a well-formed id exist? Asked by the x402 middleware
// before it quotes or settles (X402-FIX, 2026-12-01). A well-formed id the
// handler cannot serve would otherwise be paid for and answered with 404
// (/radar/market) or with "Market data unavailable" (/api/market/check).
import { readFile, stat } from 'node:fs/promises';
import { pathSegment } from '../lib/outbound-url.js';

// The path radar.ts reads; one environment variable, one default.
const STORE_PATH = process.env.RADAR_STORE ?? './data/radar_store.json';

interface RadarMarket { endDate?: string; identifiedWallets?: number }
let cached: { mtimeMs: number; markets: Map<string, RadarMarket> } | null = null;

/** The markets of radar_store.json by condition id. Throws when the store cannot be read. */
async function radarMarkets(): Promise<Map<string, RadarMarket>> {
  const { mtimeMs } = await stat(STORE_PATH);
  if (cached?.mtimeMs !== mtimeMs) {
    const store = JSON.parse(await readFile(STORE_PATH, 'utf-8'));
    cached = { mtimeMs, markets: new Map(Object.entries(store?.markets ?? {})) };
  }
  return cached.markets;
}

/**
 * True if radar_store.json lists the condition id. A store that cannot be read
 * answers false: no market can be served from it, so none is sold.
 */
export async function radarMarketExists(id: string): Promise<boolean> {
  try {
    return (await radarMarkets()).has(id);
  } catch {
    return false;
  }
}

const EXAMPLE_OPEN_DAYS = 30;

/**
 * A condition id /radar/market answers now, for the OpenAPI document. Null when
 * the store lists none. Readers keep the document for a while, so a market that
 * stays open for another month goes first, then the one most wallets hold.
 */
export async function radarExampleId(): Promise<string | null> {
  try {
    const until = new Date(Date.now() + EXAMPLE_OPEN_DAYS * 86_400_000).toISOString().slice(0, 10);
    const lasts = (m: RadarMarket) => Number(!m.endDate || m.endDate >= until);
    const [first] = [...await radarMarkets()].sort(([a, x], [b, y]) =>
      lasts(y) - lasts(x) || (y.identifiedWallets ?? 0) - (x.identifiedWallets ?? 0) || (a < b ? -1 : 1));
    return first?.[0] ?? null;
  } catch {
    return null;
  }
}

const GAMMA = 'https://gamma-api.polymarket.com/markets/';
const LOOKUP_TIMEOUT_MS = 5000;

/**
 * true: Gamma knows the market. false: Gamma answers 404 or 422 for it.
 * null: Gamma could not be asked (network, timeout, 5xx). The caller decides
 * what null means; for a paid request it means "do not settle".
 */
export async function polymarketMarketExists(id: string, fetchImpl: typeof fetch = fetch): Promise<boolean | null> {
  try {
    const res = await fetchImpl(GAMMA + pathSegment(id), { signal: AbortSignal.timeout(LOOKUP_TIMEOUT_MS) });
    if (res.ok) return true;
    if (res.status === 404 || res.status === 422) return false;
    return null;
  } catch {
    return null;
  }
}
