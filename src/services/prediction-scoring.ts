// `winRate` was a component here and is gone. It was 30 % of the score and it
// was built on `wins`/`losses`, which routes/prediction.ts derived from a fixed
// 55/40 quota — the Polymarket query returns no trade outcome and stores
// `outcome: undefined` explicitly, so no source for a win or a loss exists on
// this server. The four surviving components keep their original weights and are
// divided by the 70 they sum to. Rows stored before that still carry the old
// part and a score that counts it; currentScore() below is what reads them.
// Rule: docs/invariants/prediction-score-parts.md.
export interface ScoreBreakdown {
  roi: number;
  volume: number;
  sampleSize: number;
  recency: number;
}

export interface ScoreResult {
  score: number;
  breakdown: ScoreBreakdown;
}

/** Weight of each part, in percent of the original weighting. */
const WEIGHTS: Record<keyof ScoreBreakdown, number> = { roi: 25, volume: 15, sampleSize: 20, recency: 10 };
const PARTS = Object.keys(WEIGHTS) as (keyof ScoreBreakdown)[];
const WEIGHT_SUM = PARTS.reduce((sum, part) => sum + WEIGHTS[part], 0);

function scoreOf(breakdown: ScoreBreakdown): number {
  return Math.round(PARTS.reduce((sum, part) => sum + breakdown[part] * WEIGHTS[part], 0) / WEIGHT_SUM);
}

/**
 * The score of a stored row by the parts above; any other stored part is left
 * out of it and of the breakdown. A row without these parts was never synced
 * and is returned as stored.
 */
export function currentScore<W extends { prediction_score: number; score_breakdown?: any }>(row: W): W {
  const stored = row.score_breakdown;
  if (!stored || PARTS.some((part) => typeof stored[part] !== 'number')) return row;
  const breakdown = Object.fromEntries(PARTS.map((part) => [part, stored[part]])) as unknown as ScoreBreakdown;
  return { ...row, prediction_score: scoreOf(breakdown), score_breakdown: breakdown };
}

/** The same number in SQL, to sort by: built from the same weights. */
export const CURRENT_SCORE_SQL = `COALESCE(ROUND((${
  PARTS.map((part) => `(score_breakdown->>'${part}')::numeric * ${WEIGHTS[part]}`).join(' + ')
}) / ${WEIGHT_SUM}), prediction_score)`;

export function calculatePredictionScore(stats: {
  totalBets: number;
  totalVolume: number;
  netPnl: number;
  lastTradeDate?: string | null;
}): ScoreResult {
  if (stats.totalBets === 0) return { score: 0, breakdown: { roi: 0, volume: 0, sampleSize: 0, recency: 0 } };

  // ROI (25% of the original weighting) — capped [-100%, +200%], mapped 0-100
  const roi = stats.totalVolume > 0 ? stats.netPnl / stats.totalVolume : 0;
  const roiClamped = Math.max(-1, Math.min(2, roi));
  const roiScore = Math.round(((roiClamped + 1) / 3) * 100);

  // Volume (15%) — log scale, $100k+ = 100
  const volScore = stats.totalVolume <= 0 ? 0 : Math.min(100, Math.round((Math.log10(stats.totalVolume + 1) / Math.log10(100001)) * 100));

  // Sample Size (20%) — linear 0-50 bets = 0-100
  const sampleScore = Math.min(100, Math.round((stats.totalBets / 50) * 100));

  // Recency (10%) — based on last trade date
  let recencyScore = 10;
  if (stats.lastTradeDate) {
    const daysSince = (Date.now() - new Date(stats.lastTradeDate).getTime()) / (1000 * 60 * 60 * 24);
    if (daysSince < 7) recencyScore = 100;
    else if (daysSince < 30) recencyScore = 70;
    else if (daysSince < 90) recencyScore = 40;
    else recencyScore = 10;
  }

  const breakdown = { roi: roiScore, volume: volScore, sampleSize: sampleScore, recency: recencyScore };
  return { score: scoreOf(breakdown), breakdown };
}
