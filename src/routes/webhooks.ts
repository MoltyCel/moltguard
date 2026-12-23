import { createHash } from 'node:crypto';
import { Hono } from 'hono';
import { verifyAeoessSignature } from '../services/aeoess-verify.js';
import pool, { query } from '../services/db.js';

const app = new Hono();

// Grade → Score mapping (L1=275, L2=550, L3=750, L4=900)
const GRADE_SCORES: Record<number, number> = { 1: 275, 2: 550, 3: 750, 4: 900 };

// K6-10 (ops KLASSEN-SWEEP-1219, 2026-12-19): the signature alone let a captured
// event be posted again later. A signed event is applied once, and only while
// its signed timestamp is within this window of our clock.
const MAX_SKEW_MS = 300_000;

/** Signed timestamp in ms: ISO 8601, or epoch seconds / milliseconds (number or digit string). */
function eventTimeMs(ts: unknown): number | null {
  let n: number;
  if (typeof ts === 'number') n = ts;
  else if (typeof ts === 'string' && /^\d+(\.\d+)?$/.test(ts)) n = Number(ts);
  else if (typeof ts === 'string' && ts.trim() !== '') {
    const ms = Date.parse(ts);
    return Number.isFinite(ms) ? ms : null;
  } else return null;
  if (!Number.isFinite(n) || n <= 0) return null;
  return n < 1e12 ? n * 1000 : n;
}

let seenReady: Promise<void> | null = null;

function ensureSeenTable(): Promise<void> {
  if (!seenReady) {
    seenReady = query(`
      CREATE TABLE IF NOT EXISTS aeoess_webhook_seen (
        payload_sha256 TEXT PRIMARY KEY,
        event_at       TIMESTAMPTZ NOT NULL,
        seen_at        TIMESTAMPTZ NOT NULL DEFAULT now()
      );
      COMMENT ON TABLE aeoess_webhook_seen IS
        'One row per applied aeoess webhook event (K6-10, ops KLASSEN-SWEEP-1219). Written by moltguard src/routes/webhooks.ts.';
    `).then(() => undefined, (err) => {
      seenReady = null;
      throw err;
    });
  }
  return seenReady;
}

// POST /api/webhooks/aeoess — Grade changes + Revocation events
app.post('/api/webhooks/aeoess', async (c) => {
  const body = await c.req.json();
  const { event, agent_id, timestamp, signature } = body;

  if (!event || !agent_id || !signature) {
    return c.json({ error: 'event, agent_id, signature required' }, 400);
  }

  // Verify Ed25519 signature via AEOESS JWKS
  const { signature: sig, ...payloadToVerify } = body;
  const valid = await verifyAeoessSignature(payloadToVerify, sig);
  if (!valid) {
    console.log('[aeoess] Signature verification FAILED for', agent_id);
    return c.json({ error: 'Invalid signature' }, 401);
  }

  const eventAt = eventTimeMs(timestamp);
  if (eventAt === null) {
    return c.json({ error: 'timestamp required (ISO 8601 or epoch seconds/milliseconds)' }, 400);
  }
  if (Math.abs(Date.now() - eventAt) > MAX_SKEW_MS) {
    console.log('[aeoess] Stale event refused for', agent_id);
    return c.json({ error: 'timestamp outside the accepted window' }, 401);
  }
  // Key on the signed bytes, not on the signature encoding.
  const payloadHash = createHash('sha256').update(JSON.stringify(payloadToVerify), 'utf8').digest('hex');

  await ensureSeenTable();
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const fresh = await client.query(
      `INSERT INTO aeoess_webhook_seen (payload_sha256, event_at)
       VALUES ($1, to_timestamp($2 / 1000.0))
       ON CONFLICT (payload_sha256) DO NOTHING
       RETURNING 1 AS ok`,
      [payloadHash, eventAt]
    );
    if ((fresh.rowCount ?? 0) === 0) {
      await client.query('ROLLBACK');
      console.log('[aeoess] Replayed event refused for', agent_id);
      return c.json({ error: 'event already applied' }, 409);
    }

    // Store raw event
    await client.query(
      `INSERT INTO webhook_events (event, agent_id, payload, received_at)
       VALUES ($1, $2, $3, NOW())`,
      [event, agent_id, JSON.stringify(body)]
    );

    if (event === 'grade_change') {
      const { new_tier, effective_score } = body;
      console.log(`[aeoess] Grade change: ${agent_id} → tier ${new_tier?.level || '?'}`);

      // Bridge lookup: agent_id → did:moltrust:
      const bridgeResult = await client.query(
        `SELECT moltrust_did FROM did_bridges
         WHERE wallet_address = $1 AND chain = 'aeoess'`,
        [agent_id]
      );

      if (bridgeResult.rows.length > 0) {
        const did = bridgeResult.rows[0].moltrust_did;
        const tierLevel = new_tier?.level || 1;
        const newScore = GRADE_SCORES[tierLevel] || 275;
        const mappedWeight = Math.min(newScore / 1000, 1.0);

        // Update the external import endorsement
        await client.query(
          `UPDATE endorsements
           SET weight = $1, evidence_timestamp = NOW()
           WHERE endorsed_did = $2
             AND endorser_did = 'did:moltrust:external_import'
             AND skill = 'general'`,
          [mappedWeight, did]
        );

        // Invalidate trust score cache
        await client.query(
          `DELETE FROM trust_score_cache WHERE did = $1`, [did]
        );

        console.log(`[aeoess] Updated ${did}: tier ${tierLevel}, weight ${mappedWeight}, cache cleared`);

        // MoltGraph: record grade_change as graph edge
        await client.query(
          `INSERT INTO graph_edges (from_did, to_did, context, outcome_score, source, interaction_at)
           VALUES ($1, $2, 'grade_change', $3, 'aeoess_webhook', NOW())`,
          [agent_id, did, mappedWeight]
        );
      } else {
        console.log(`[aeoess] No bridge found for agent_id ${agent_id}`);
      }

    } else if (event === 'revocation') {
      console.log(`[aeoess] Revocation: ${agent_id} cascade: ${body.cascade_count || 0}`);

      // Find the bridged DID
      const bridgeResult = await client.query(
        `SELECT moltrust_did FROM did_bridges
         WHERE wallet_address = $1 AND chain = 'aeoess'`,
        [agent_id]
      );

      if (bridgeResult.rows.length > 0) {
        const did = bridgeResult.rows[0].moltrust_did;

        // Remove the external endorsement
        await client.query(
          `DELETE FROM endorsements
           WHERE endorsed_did = $1
             AND endorser_did = 'did:moltrust:external_import'`,
          [did]
        );

        // Invalidate cache
        await client.query(
          `DELETE FROM trust_score_cache WHERE did = $1`, [did]
        );

        console.log(`[aeoess] Revoked endorsement for ${did}, cache cleared`);

        // MoltGraph: record revocation as graph edge (score 0.0)
        await client.query(
          `INSERT INTO graph_edges (from_did, to_did, context, outcome_score, source, interaction_at)
           VALUES ($1, $2, 'revocation', 0.0, 'aeoess_webhook', NOW())`,
          [agent_id, did]
        );

        // Cascade: invalidate cache for all agents endorsed by revoked agent
        if (body.cascade) {
          const cascadeResult = await client.query(
            `SELECT DISTINCT endorsed_did FROM endorsements WHERE endorser_did = $1`,
            [did]
          );
          for (const row of cascadeResult.rows) {
            await client.query(
              `DELETE FROM trust_score_cache WHERE did = $1`, [row.endorsed_did]
            );
          }
          console.log(`[aeoess] Cascade: cleared cache for ${cascadeResult.rows.length} downstream agents`);
        }
      }
    }

    await client.query('COMMIT');
    return c.json({ received: true, event, agent_id });
  } catch (e: any) {
    // Undo the seen-record too, so the sender's retry is applied.
    await client.query('ROLLBACK').catch(() => undefined);
    console.error('[aeoess] Webhook error:', e.message);
    return c.json({ error: 'Webhook processing failed' }, 500);
  } finally {
    client.release();
  }
});

export default app;
