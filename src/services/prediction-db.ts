import { query } from "./db.js";
import { provenBinding } from "./prediction-binding.js";
import { PLATFORM } from "./prediction-platform.js";
import { ScoreResult, currentScore } from "./prediction-scoring.js";

/**
 * A stored row as it leaves this file. The score is the one by today's parts
 * (docs/invariants/prediction-score-parts.md): rows last synced before
 * 2026-11-11 store one that counts an invented win rate. The DID is there only
 * with a proven binding (docs/invariants/leaderboard-proven-binding.md).
 */
const served = <W extends Parameters<typeof currentScore>[0] & Parameters<typeof provenBinding>[0]>(row: W): W =>
  provenBinding(currentScore(row));

/**
 * The number currentScore() computes, in SQL, to sort by. Written out because
 * invariants/sql-statements.ts reads every statement from the source and cannot
 * follow an import; prediction-score-parts.test.ts holds it to the weights.
 */
export const CURRENT_SCORE_SQL = `COALESCE(ROUND((
  (score_breakdown->>'roi')::numeric * 25 + (score_breakdown->>'volume')::numeric * 15
  + (score_breakdown->>'sampleSize')::numeric * 20 + (score_breakdown->>'recency')::numeric * 10
) / 70), prediction_score)`;

/**
 * A row of prediction_wallets without its column platform: until 2026-12-24
 * that took any text the caller sent (docs/invariants/prediction-credential-source.md).
 */
export interface PredictionWallet {
  id: number;
  address: string;
  linked_did: string | null;
  linked_at: Date | null;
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

/** The trades of a wallet on one market. */
export interface MarketEvent {
  market_id: string;
  market_question: string | null;
  outcome: string | null;
  position: string;
  amount_in: number;
  event_timestamp: string;
}

/** What getWalletEvents returns; numeric columns arrive as strings. */
export interface StoredMarketEvent {
  market_id: string;
  market_question: string | null;
  outcome: string | null;
  position: string | null;
  amount_in: string | null;
  event_timestamp: Date | null;
}

/** What getMarketWallets returns; numeric columns arrive as strings. */
export type MarketWallet = Pick<PredictionWallet, 'address' | 'prediction_score' | 'score_breakdown' | 'linked_did' | 'linked_at' | 'total_bets'>
  & Pick<StoredMarketEvent, 'position' | 'amount_in'>;

/**
 * Register a wallet for tracking. Never touches linked_did.
 *
 * Until 2026-12-16 this also took the DID from the request body and wrote it
 * with COALESCE, so any caller could bind any wallet to any DID and replace an
 * existing binding. Binding is now setLinkedDid(), called only after the route
 * has checked a wallet signature and proof of possession of the DID.
 */
export async function upsertWallet(address: string): Promise<PredictionWallet> {
  const addr = address.toLowerCase();
  const result = await query(
    `INSERT INTO prediction_wallets (address, platform)
     VALUES ($1, $2)
     ON CONFLICT (address) DO UPDATE SET updated_at = NOW()
     RETURNING *`,
    [addr, PLATFORM]
  );
  return served(result.rows[0]);
}

/** Bind a wallet to a DID. Callers must have verified both proofs first. */
export async function setLinkedDid(address: string, did: string): Promise<PredictionWallet | null> {
  const result = await query(
    `UPDATE prediction_wallets SET linked_did = $2, linked_at = NOW(), updated_at = NOW()
     WHERE address = $1
     RETURNING *`,
    [address.toLowerCase(), did]
  );
  return result.rows[0] ? served(result.rows[0]) : null;
}

export async function getWallet(address: string): Promise<PredictionWallet | null> {
  const result = await query("SELECT * FROM prediction_wallets WHERE address = $1", [address.toLowerCase()]);
  return result.rows[0] ? served(result.rows[0]) : null;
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

/**
 * Store one row per wallet and market: update the row of a market the wallet
 * already has, add the others. One statement, so either all are stored or none.
 * The integrity routes count rows as wallets, and the table has no unique key
 * on wallet and market, so two syncs of one wallet must not run at once
 * (syncWallet in routes/prediction.ts). Nothing fills the column amount_out.
 */
export async function saveMarketEvents(address: string, events: MarketEvent[]): Promise<void> {
  if (events.length === 0) return;
  await query(
    `WITH input AS (
       SELECT * FROM unnest($3::text[], $4::text[], $5::text[], $6::text[], $7::numeric[], $8::timestamptz[])
         AS t(market_id, market_question, outcome, position, amount_in, event_timestamp)
     ), updated AS (
       UPDATE prediction_market_events e
          SET market_question = i.market_question, outcome = i.outcome, position = i.position,
              amount_in = i.amount_in, event_timestamp = i.event_timestamp
         FROM input i
        WHERE e.wallet_address = $1 AND e.market_id = i.market_id
       RETURNING e.market_id
     )
     INSERT INTO prediction_market_events
       (wallet_address, platform, market_id, market_question, outcome, position, amount_in, event_timestamp)
     SELECT $1, $2, i.market_id, i.market_question, i.outcome, i.position, i.amount_in, i.event_timestamp
       FROM input i
      WHERE i.market_id NOT IN (SELECT market_id FROM updated)`,
    [address.toLowerCase(), PLATFORM,
     events.map((e) => e.market_id), events.map((e) => e.market_question), events.map((e) => e.outcome),
     events.map((e) => e.position), events.map((e) => e.amount_in), events.map((e) => e.event_timestamp)]
  );
}

/**
 * True for a wallet without a DID, and for one whose binding was proven. Before
 * 2026-12-16 wallet-link stored any DID for any wallet; setLinkedDid() writes
 * linked_at with every binding (docs/invariants/leaderboard-proven-binding.md).
 * The same day as in provenBinding(), written out: invariants/sql-statements.ts
 * cannot follow an import.
 */
const PROVEN_OR_UNBOUND_SQL = `(linked_did IS NULL OR linked_at >= '2026-12-17T00:00:00Z')`;

export async function getLeaderboard(limit: number = 20, offset: number = 0): Promise<PredictionWallet[]> {
  const result = await query(
    `SELECT * FROM prediction_wallets WHERE total_bets > 0 AND ${PROVEN_OR_UNBOUND_SQL}
     ORDER BY ${CURRENT_SCORE_SQL} DESC LIMIT $1 OFFSET $2`,
    [Math.min(limit, 100), offset]
  );
  return result.rows.map(served);
}

/** The tracked wallets with an event on one market, highest score first. */
export async function getMarketWallets(marketId: string): Promise<MarketWallet[]> {
  const result = await query(
    `SELECT pw.address, pw.prediction_score, pw.score_breakdown, pw.linked_did, pw.linked_at, pw.total_bets,
            pme.position, pme.amount_in
     FROM prediction_market_events pme
     JOIN prediction_wallets pw ON pw.address = pme.wallet_address
     WHERE pme.market_id = $1
     ORDER BY ${CURRENT_SCORE_SQL} DESC
     LIMIT 20`,
    [marketId]
  );
  return result.rows.map(served);
}

/** Rows without a market id come from the sync before 2026-12-23, which never read one. */
export async function getWalletEvents(address: string, limit: number = 50): Promise<StoredMarketEvent[]> {
  const result = await query(
    `SELECT market_id, market_question, outcome, position, amount_in, event_timestamp FROM prediction_market_events WHERE wallet_address = $1 AND market_id <> '' ORDER BY event_timestamp DESC NULLS LAST LIMIT $2`,
    [address.toLowerCase(), limit]
  );
  return result.rows;
}
