// Does the wallet sync still get a record from Polymarket?
//
//   node dist/scripts/check_prediction_sync.js
//
// Rule: docs/invariants/prediction-sync.md. Runs the reader that
// POST /prediction/wallet-link uses, for one wallet whose trades date from 2024
// and do not change. Reads only: no database, no secrets. The daily selftest on
// the server calls it (c-prediction-sync-delivers in moltrust-api).
//
// One line per finding, then the number of findings. Exit 0 with none, 1 with some.
import { pathToFileURL } from 'node:url';
import { clearWalletActivityCache, fetchFirstTradeAt, fetchWalletActivity, type WalletActivity } from '../services/polymarket-wallet.js';

const REFERENCE_WALLET = '0x56687bf447db6ffa42ffe2204a05edaa20f55839';
/** 16002 trades on 2026-12-23. They lie in the past, so the number cannot fall. */
const MIN_BETS = 16_000;
/** Its first trade, the start of the period in a credential. */
const FIRST_TRADE_AT = '2024-10-14T15:15:52.000Z';

/** What is missing in the answer for the reference wallet. */
export function findings(activity: WalletActivity): string[] {
  if (activity.status !== 'ok') {
    return [`the sync delivers nothing: ${activity.status}${'reason' in activity ? ` (${activity.reason})` : ''}`];
  }
  const { totalBets, totalVolume, netPnl, markets } = activity.record;
  const out: string[] = [];
  if (totalBets < MIN_BETS) out.push(`totalBets is ${totalBets}, expected at least ${MIN_BETS}`);
  if (!(totalVolume > 0)) out.push('totalVolume is 0');
  if (netPnl === 0) out.push('netPnl is 0');
  if (markets.length === 0) out.push('no market among the trades');
  for (const field of ['question', 'outcome', 'amountIn'] as const) {
    if (markets.length > 0 && !markets.some((m) => m[field])) out.push(`${field} is empty for every market`);
  }
  return out;
}

/** Three tries, a minute apart: one dropped connection is no finding. */
export async function check(pauseMs = 60_000): Promise<string[]> {
  let found: string[] = [];
  for (let attempt = 0; attempt < 3; attempt += 1) {
    if (attempt > 0) await new Promise((done) => setTimeout(done, pauseMs));
    clearWalletActivityCache();
    found = findings(await fetchWalletActivity(REFERENCE_WALLET));
    const first = await fetchFirstTradeAt(REFERENCE_WALLET);
    if (first !== FIRST_TRADE_AT) found.push(`the first trade is ${first}, expected ${FIRST_TRADE_AT}`);
    if (found.length === 0) break;
  }
  return found;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const found = await check();
  for (const f of found) console.log(f);
  console.log(found.length);
  process.exitCode = found.length ? 1 : 0;
}
