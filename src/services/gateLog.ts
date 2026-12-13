/**
 * One row per gate decision, written beside the request rather than inside it.
 *
 * The counters in `gateStats` say how many callers earned the discount and the
 * samples in `gate_measurement` keep those sums across restarts. Neither says
 * *which* agent, and that is the question a bounty payout and an outreach claim
 * both turn on — "a hundred agents could have earned it" is a weaker sentence
 * than "a hundred agents did".
 *
 * Nothing here is awaited by the request path. A logging failure must not turn
 * a served request into an error, and a slow database must not become latency
 * on an endpoint whose whole design goal is to make no network call while a
 * request is in flight. So the insert is fired and forgotten, and a failure is
 * counted and reported once a minute instead of per row.
 */

import { query } from "./db.js";

const RETENTION_DAYS = 90;
const PRUNE_EVERY_MS = 60 * 60 * 1000;
const COMPLAIN_EVERY_MS = 60 * 1000;

let lastPrune = 0;
let lastComplaint = 0;
let dropped = 0;

/** Visible to /health, so a silently broken log is visible as a number. */
export const gateLogStats = {
  written: 0,
  get droppedSinceStart(): number {
    return dropped;
  },
};

function complain(err: unknown): void {
  dropped += 1;
  const now = Date.now();
  if (now - lastComplaint < COMPLAIN_EVERY_MS) return;
  lastComplaint = now;
  console.warn(`[gate-log] ${dropped} decision(s) not written: ${(err as Error).message}`);
}

/**
 * Delete what has aged out. Run from the writer rather than from cron: a cron
 * entry is server infrastructure, not repo-managed, and drifts out of sight;
 * a timer inside the process dies with the process. Here the thing that fills
 * the table is the thing that empties it, at most once an hour.
 */
function pruneOccasionally(): void {
  const now = Date.now();
  if (now - lastPrune < PRUNE_EVERY_MS) return;
  lastPrune = now;
  query(`DELETE FROM gate_decisions WHERE ts < now() - interval '${RETENTION_DAYS} days'`)
    .catch((err) => console.warn(`[gate-log] prune failed: ${(err as Error).message}`));
  if (sourcesReady) {
    query(`DELETE FROM gate_sources WHERE ts < now() - interval '${RETENTION_DAYS} days'`)
      .catch((err) => console.warn(`[gate-log] prune failed: ${(err as Error).message}`));
  }
}

export interface GateDecisionRow {
  did?: string | null;
  path: string;
  /** USDC base units the caller was quoted. */
  amount: number | null;
  reason: string;
  /**
   * The verifier's own sentence behind `reason`. `reason` collapses malformed,
   * wrong algorithm, unknown kid, bad signature, wrong version and expired into
   * the one value `attestation_invalid`, so without this the row cannot say
   * which of them happened — and a governance-shaped payload, which the gate
   * names exactly, can only be counted inside the lump.
   */
  detail?: string | null;
  via?: "score" | "track_record" | null;
  /** The 402 that answered this request carried a registration invite. */
  invited?: boolean;
  /**
   * The caller's network (/24, IPv6 /48), as the free tier counts it. Written
   * to gate_sources, not gate_decisions: `attestation_missing` carries no DID,
   * so the network is the only thing that links a turned-away request to a
   * later one that brought an attestation (ops ADOPT-6-NUDGE, measurement).
   */
  net?: string | null;
}

let sourcesReady: Promise<void> | null = null;

/**
 * Created on first use, like x402_free_calls: no manual migration step that a
 * deploy could miss. Pruned with gate_decisions.
 */
function ensureSources(): Promise<void> {
  if (!sourcesReady) {
    sourcesReady = query(`
      CREATE TABLE IF NOT EXISTS gate_sources (
        ts     TIMESTAMPTZ NOT NULL DEFAULT now(),
        net    TEXT NOT NULL,
        reason TEXT NOT NULL,
        did    TEXT
      );
      CREATE INDEX IF NOT EXISTS gate_sources_net_ts ON gate_sources (net, ts);
      COMMENT ON TABLE gate_sources IS
        'One row per gate decision with the caller network (ops ADOPT-6-NUDGE). Written by moltguard src/services/gateLog.ts.';
    `).then(() => undefined, (err) => {
      sourcesReady = null;
      throw err;
    });
  }
  return sourcesReady;
}

function recordSource(row: GateDecisionRow): void {
  if (!row.net) return;
  ensureSources()
    .then(() => query(
      `INSERT INTO gate_sources (net, reason, did) VALUES ($1, $2, $3)`,
      [row.net, row.reason, row.did ?? null],
    ))
    .catch(complain);
}

/**
 * Hard cap, not a formatting nicety. Two values inside these messages come
 * from the caller -- `payload.v` and `payload.valid_until` are interpolated by
 * moltrust-gate.ts -- so the length of what lands in the column is the
 * caller's to choose unless we bound it here.
 *
 * 400 rather than 200 since 2026-10-06: the proof failure now names the
 * binding recipe and both candidate paths, and at 200 the truncation ate the
 * paths, which are the only part a caller can act on. A wallet path alone is
 * 59 characters.
 */
const DETAIL_MAX = 400;

export function detailFor(row: GateDecisionRow): string | null {
  const d = row.detail;
  if (typeof d !== "string") return null;
  const t = d.trim();
  if (!t) return null;                      // allows carry detail: ''
  return t.length > DETAIL_MAX ? `${t.slice(0, DETAIL_MAX - 1)}…` : t;
}

/**
 * Whether gate_decisions has the `invited` column. Unknown until the first
 * insert says otherwise; migrations/2026-10-16_gate_decisions_invited.sql adds
 * it. Without the column the row is written in the older shape, because losing
 * the decision over a reporting field is the worse outcome.
 */
let hasInvited: boolean | null = null;

function insertBase(row: GateDecisionRow) {
  return query(
    `INSERT INTO gate_decisions (did, path, amount, reason, via, detail)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [row.did ?? null, row.path, row.amount, row.reason, row.via ?? null, detailFor(row)],
  );
}

/** Record one decision. Never throws, never awaited. */
export function recordGateDecision(row: GateDecisionRow): void {
  pruneOccasionally();
  recordSource(row);
  const written = () => { gateLogStats.written += 1; };
  if (hasInvited === false) {
    insertBase(row).then(written).catch(complain);
    return;
  }
  query(
    `INSERT INTO gate_decisions (did, path, amount, reason, via, detail, invited)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [row.did ?? null, row.path, row.amount, row.reason, row.via ?? null, detailFor(row),
      row.invited === true],
  )
    .then(() => { hasInvited = true; written(); })
    .catch((err) => {
      if (err?.code !== "42703") return complain(err);
      hasInvited = false;
      console.warn("[gate-log] gate_decisions has no invited column yet — run the migration");
      insertBase(row).then(written).catch(complain);
    });
}
