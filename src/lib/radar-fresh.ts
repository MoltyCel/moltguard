// The age limit of the MoltRadar store: docs/invariants/radar-data-fresh.md.
// Asked by the radar routes and, before anything is quoted, by the x402
// middleware. The refresh runs every six hours, so one run may be missed.
import { readFile, stat } from 'node:fs/promises';

export const RADAR_MAX_AGE_HOURS = 12;

// The path radar.ts reads; one environment variable, one default.
const STORE_PATH = process.env.RADAR_STORE ?? './data/radar_store.json';

export interface StaleRadar { error: 'radar_data_stale'; message: string; generated: string | null; max_age_hours: number }

/** The refusal for a store older than the limit or without a readable date, null while it may be served. */
export function staleRadar(generated: unknown, now = Date.now()): StaleRadar | null {
  const at = typeof generated === 'string' ? Date.parse(generated) : NaN;
  if (now - at <= RADAR_MAX_AGE_HOURS * 3_600_000) return null;
  return {
    error: 'radar_data_stale',
    message: `The MoltRadar data is older than ${RADAR_MAX_AGE_HOURS} hours and is not served. `
      + 'No payment was requested or taken.',
    generated: Number.isNaN(at) ? null : (generated as string),
    max_age_hours: RADAR_MAX_AGE_HOURS,
  };
}

let cached: { mtimeMs: number; generated: unknown } | null = null;

/** staleRadar() for the store on disk. A store that cannot be read answers null: radarMarketExists() refuses it. */
export async function staleRadarStore(): Promise<StaleRadar | null> {
  try {
    const { mtimeMs } = await stat(STORE_PATH);
    if (cached?.mtimeMs !== mtimeMs) {
      cached = { mtimeMs, generated: JSON.parse(await readFile(STORE_PATH, 'utf-8'))?.generated };
    }
  } catch {
    return null;
  }
  return staleRadar(cached.generated);
}
