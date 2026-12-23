import { query } from "./db.js";
import { ScoreResult } from "./prediction-scoring.js";

export interface PredictionWallet {
  id: number;
  address: string;
  platform: string;
  linked_did: string | null;
  total_bets: number;
  wins: number;
  losses: number;
  total_volume: number;
  net_pnl: number;
  prediction_score: number;
  score_breakdown: any;
  last_synced: string | null;
  created_at: string;
}

export interface MarketEvent {
  wallet_address: string;
  market_id: string;
  platform: string;
  amount_in?: number;
  position?: string;
  event_timestamp?: string;
}

/** What getWalletEvents returns; numeric columns arrive as strings. */
export interface StoredMarketEvent {
  market_id: string;
  position: string | null;
  amount_in: string | null;
  event_timestamp: Date | null;
}

/**
 * Register a wallet for tracking. Never touches linked_did.
 *
 * Until 2026-12-16 this also took the DID from the request body and wrote it
 * with COALESCE, so any caller could bind any wallet to any DID and replace an
 * existing binding. Binding is now setLinkedDid(), called only after the route
 * has checked a wallet signature and proof of possession of the DID.
 */
export async function upsertWallet(address: string, platform: string): Promise<PredictionWallet> {
  const addr = address.toLowerCase();
  const result = await query(
    `INSERT INTO prediction_wallets (address, platform)
     VALUES ($1, $2)
     ON CONFLICT (address) DO UPDATE SET updated_at = NOW()
     RETURNING *`,
    [addr, platform]
  );
  return result.rows[0];
}

/** Bind a wallet to a DID. Callers must have verified both proofs first. */
export async function setLinkedDid(address: string, did: string): Promise<PredictionWallet | null> {
  const result = await query(
    `UPDATE prediction_wallets SET linked_did = $2, linked_at = NOW(), updated_at = NOW()
     WHERE address = $1
     RETURNING *`,
    [address.toLowerCase(), did]
  );
  return result.rows[0] || null;
}

export async function getWallet(address: string): Promise<PredictionWallet | null> {
  const result = await query("SELECT * FROM prediction_wallets WHERE address = $1", [address.toLowerCase()]);
  return result.rows[0] || null;
}

export async function updateWalletStats(
  address: string,
  // wins/losses are no longer written: nothing computes them honestly. The two
  // columns still hold the quota-derived values written before 2026-10-05 and
  // need a migration to null them; nothing in this service reads them now.
  stats: { totalBets: number; totalVolume: number; netPnl: number },
  scoreResult: ScoreResult
): Promise<void> {
  await query(
    `UPDATE prediction_wallets SET
       total_bets = $2, total_volume = $3::numeric, net_pnl = $4::numeric,
       prediction_score = $5, score_breakdown = $6::jsonb, last_synced = NOW(), updated_at = NOW()
     WHERE address = $1`,
    [address.toLowerCase(), stats.totalBets, stats.totalVolume, stats.netPnl,
     scoreResult.score, JSON.stringify(scoreResult.breakdown)]
  );
}

// The table also has market_question, outcome and amount_out. Nothing fills them.
export async function insertMarketEvents(events: MarketEvent[]): Promise<void> {
  if (events.length === 0) return;
  for (const e of events) {
    await query(
      `INSERT INTO prediction_market_events (wallet_address, market_id, platform, amount_in, position, event_timestamp)
       VALUES ($1, $2, $3, $4::numeric, $5, $6::timestamptz)
       ON CONFLICT DO NOTHING`,
      [e.wallet_address.toLowerCase(), e.market_id, e.platform,
       e.amount_in || null, e.position || null, e.event_timestamp || null]
    );
  }
}

export async function getLeaderboard(limit: number = 20, offset: number = 0): Promise<PredictionWallet[]> {
  const result = await query(
    `SELECT * FROM prediction_wallets WHERE total_bets > 0 ORDER BY prediction_score DESC LIMIT $1 OFFSET $2`,
    [Math.min(limit, 100), offset]
  );
  return result.rows;
}

export async function getWalletEvents(address: string, limit: number = 50): Promise<StoredMarketEvent[]> {
  const result = await query(
    `SELECT market_id, position, amount_in, event_timestamp FROM prediction_market_events WHERE wallet_address = $1 ORDER BY event_timestamp DESC NULLS LAST LIMIT $2`,
    [address.toLowerCase(), limit]
  );
  return result.rows;
}
