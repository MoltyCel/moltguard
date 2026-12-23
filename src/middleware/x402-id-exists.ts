// Does the market behind a well-formed id exist? Asked by the x402 middleware
// before it quotes or settles (X402-FIX, 2026-12-01). A well-formed id the
// handler cannot serve would otherwise be paid for and answered with 404
// (/radar/market) or with "Market data unavailable" (/api/market/check).
import { readFile, stat } from 'node:fs/promises';
import { pathSegment } from '../lib/outbound-url.js';

// The path radar.ts reads; one environment variable, one default.
const STORE_PATH = process.env.RADAR_STORE ?? './data/radar_store.json';

let cached: { mtimeMs: number; ids: Set<string> } | null = null;

/**
 * True if radar_store.json lists the condition id. A store that cannot be read
 * answers false: no market can be served from it, so none is sold.
 */
export async function radarMarketExists(id: string): Promise<boolean> {
  try {
    const st = await stat(STORE_PATH);
    if (!cached || cached.mtimeMs !== st.mtimeMs) {
      const store = JSON.parse(await readFile(STORE_PATH, 'utf-8'));
      cached = { mtimeMs: st.mtimeMs, ids: new Set(Object.keys(store?.markets ?? {})) };
    }
    return cached.ids.has(id);
  } catch {
    return false;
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
