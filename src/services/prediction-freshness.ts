// How old a track record may be when it is signed. Rule:
// docs/invariants/prediction-sync.md.

/** Seven days: the first step at which calculatePredictionScore lowers `recency`. */
export const MAX_RECORD_AGE_DAYS = 7;

export type RecordCheck<W> =
  | { ok: true; wallet: W; syncedAt: string }
  | { ok: false; error: 'prediction_data_missing' | 'prediction_data_stale'; status: 404 | 409; detail: string };

/** Whether the stored record of a wallet may go into a credential now. */
export function checkTrackRecord<W extends { prediction_score: number; last_synced?: string | Date | null }>(
  wallet: W | null | undefined,
): RecordCheck<W> {
  if (!wallet || wallet.prediction_score === 0) {
    return {
      ok: false, error: 'prediction_data_missing', status: 404,
      detail: 'Wallet not found or has no prediction data. Link first via POST /prediction/wallet-link.',
    };
  }
  const syncedAt = wallet.last_synced ? new Date(wallet.last_synced).getTime() : NaN;
  // Written so that a date that cannot be read counts as too old.
  if (!(Date.now() - syncedAt <= MAX_RECORD_AGE_DAYS * 86_400_000)) {
    return {
      ok: false, error: 'prediction_data_stale', status: 409,
      detail: `The last sync with the platform ${Number.isNaN(syncedAt) ? 'never happened' : `was on ${new Date(syncedAt).toISOString()}`}. `
        + `A credential needs one from the last ${MAX_RECORD_AGE_DAYS} days: call POST /prediction/wallet-link with the address, then issue again.`,
    };
  }
  return { ok: true, wallet, syncedAt: new Date(syncedAt).toISOString() };
}
