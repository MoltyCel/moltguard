// The markets /radar/market sells: those in radar_store.json. Asked before a
// price is quoted (x402-id-exists.ts) and for the example the OpenAPI document
// and the 402 show (docs/invariants/market-id-schema.md).
//
// Synchronous, because the bazaar extension is built synchronously. The file is
// parsed again only when its modification time changes, every six hours.
import { readFileSync, statSync } from 'node:fs';

// The path radar.ts reads; one environment variable, one default.
const STORE_PATH = process.env.RADAR_STORE ?? './data/radar_store.json';

interface RadarMarket { endDate?: string; identifiedWallets?: number }
let cached: { mtimeMs: number; markets: Map<string, RadarMarket> } | null = null;

/** The markets of radar_store.json by condition id. Throws when the store cannot be read. */
export function radarMarkets(): Map<string, RadarMarket> {
  const { mtimeMs } = statSync(STORE_PATH);
  if (cached?.mtimeMs !== mtimeMs) {
    const store = JSON.parse(readFileSync(STORE_PATH, 'utf-8'));
    cached = { mtimeMs, markets: new Map(Object.entries(store?.markets ?? {})) };
  }
  return cached.markets;
}

const EXAMPLE_OPEN_DAYS = 30;

/**
 * A condition id /radar/market answers now, for the OpenAPI document and the
 * 402. Null when the store lists none. Readers keep both for a while, so a
 * market that stays open for another month goes first, then the one most
 * wallets hold.
 */
export function radarExampleId(): string | null {
  try {
    const until = new Date(Date.now() + EXAMPLE_OPEN_DAYS * 86_400_000).toISOString().slice(0, 10);
    const lasts = (m: RadarMarket) => Number(!m.endDate || m.endDate >= until);
    const [first] = [...radarMarkets()].sort(([a, x], [b, y]) =>
      lasts(y) - lasts(x) || (y.identifiedWallets ?? 0) - (x.identifiedWallets ?? 0) || (a < b ? -1 : 1));
    return first?.[0] ?? null;
  } catch {
    return null;
  }
}
