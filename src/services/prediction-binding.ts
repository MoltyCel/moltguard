// Which bindings of a wallet to a DID count (docs/invariants/leaderboard-proven-binding.md).
// No import of the database here: moltrust-api scripts/check_prediction_score.py
// loads the built file to compare the rule with that of its own route.

/** The first full day on which wallet-link asked for both proofs. */
const PROVEN_SINCE = Date.parse('2026-12-17T00:00:00Z');

/** The row, without its DID when the binding was made before both proofs were asked for. */
export function provenBinding<W extends { linked_did: string | null; linked_at?: Date | string | null }>(row: W): W {
  const proven = row.linked_at != null && new Date(row.linked_at).getTime() >= PROVEN_SINCE;
  return proven ? row : { ...row, linked_did: null };
}
