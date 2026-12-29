import { pageLimit, pageNumber } from '../lib/paging.js';
import { internalError } from '../lib/internal-error.js';
import { Hono } from 'hono';
import pool from '../services/db.js';
import { authMiddleware } from '../middleware/auth.js';
import { ID_PARAM_ROUTES } from '../middleware/x402-prices.js';

const app = new Hono();

/** A market id of the Polymarket Gamma API, as GET /api/market/check takes it. */
const MARKET_ID = ID_PARAM_ROUTES['GET /api/market/check'];

// The rows these routes show (docs/invariants/flag-rows-public.md): the market
// id has the form of MARKET_ID, and the flag id starts with "flag-". Rows whose
// id starts with "flag_" were written while POST /api/flags/record took anything
// from anyone. Every statement that reads flag_records or outcome_records
// carries this condition.
const PUBLIC_FLAG = "f.market_id ~ '^[1-9][0-9]{0,11}$' AND f.flag_id LIKE 'flag-%'";

// GET /api/flags — paginated list of all flags
app.get('/api/flags', async (c) => {
  const page = pageNumber(c.req.query('page'));
  const limit = pageLimit(c.req.query('limit'));
  const offset = (page - 1) * limit;
  const status = c.req.query('status');

  const client = await pool.connect();
  try {
    const where = status ? 'AND f.status = $3' : '';
    const params: any[] = [limit, offset];
    if (status) params.push(status);

    const { rows } = await client.query(`
      SELECT f.flag_id, f.market_id, f.market_question,
             f.anomaly_type, f.anomaly_score, f.price_at_flag,
             f.status, f.created_at,
             o.settlement_outcome, o.settled_at
      FROM flag_records f
      LEFT JOIN outcome_records o ON f.flag_id = o.flag_id
      WHERE ${PUBLIC_FLAG} ${where}
      ORDER BY f.created_at DESC
      LIMIT $1 OFFSET $2
    `, params);

    const { rows: countRows } = await client.query(
      `SELECT COUNT(*) FROM flag_records f WHERE ${PUBLIC_FLAG} ${status ? 'AND f.status = $1' : ''}`,
      status ? [status] : []
    );

    return c.json({
      flags: rows,
      pagination: { page, limit, total: parseInt(countRows[0].count) }
    });
  } finally {
    client.release();
  }
});

// GET /api/flags/track-record — number of flags whose market has settled.
//
// No hit rate and no verdict (Lars, 24.12.2026, ops DEFEKT-OUTCOME-TRACKER-1223).
// The old formula compared the price at the flag with the final price, which
// says nothing about the flag. A rate comes back with a measure that has a
// comparison group.
app.get('/api/flags/track-record', async (c) => {
  const client = await pool.connect();
  try {
    const { rows } = await client.query(`
      SELECT COUNT(*)::int AS settled FROM outcome_records o
      JOIN flag_records f ON f.flag_id = o.flag_id
      WHERE ${PUBLIC_FLAG}
    `);
    return c.json({ settled_flags: rows[0].settled, computed_at: new Date().toISOString() });
  } finally {
    client.release();
  }
});

// GET /api/flags/:flagId — single flag with outcome
app.get('/api/flags/:flagId', async (c) => {
  const flagId = c.req.param('flagId');
  const client = await pool.connect();
  try {
    const { rows } = await client.query(`
      SELECT f.flag_id, f.created_at, f.market_id, f.market_question, f.polymarket_slug,
             f.anomaly_type, f.anomaly_score, f.price_at_flag, f.volume_24h_usd,
             f.signals, f.status, f.created_tweet_id,
             o.settled_at, o.settlement_outcome, o.price_at_settlement
      FROM flag_records f
      LEFT JOIN outcome_records o ON f.flag_id = o.flag_id
      WHERE f.flag_id = $1 AND ${PUBLIC_FLAG}
    `, [flagId]);

    if (rows.length === 0) {
      return c.json({ error: 'Flag not found' }, 404);
    }

    return c.json(rows[0]);
  } finally {
    client.release();
  }
});

// POST /api/flags/record — internal writer of FlagRecord after an anomaly tweet.
// The rows are served by the public GET /api/flags and settled by the outcome
// tracker, so only an internal caller writes them: the same JWT middleware as
// /internal/* (middleware/auth.ts), applied to this route.
app.post('/api/flags/record', authMiddleware, async (c) => {
  const body = await c.req.json();
  const { market_id, market_question, anomaly_type, anomaly_score,
          price_at_flag, volume_24h_usd, signals, created_tweet_id, polymarket_slug } = body;

  if (!market_id || !anomaly_score) {
    return c.json({ error: 'market_id and anomaly_score required' }, 400);
  }
  // A row with another id would be stored and never shown.
  if (!['string', 'number'].includes(typeof market_id) || !MARKET_ID.pattern.test(String(market_id))) {
    return c.json({ error: 'invalid_market_id', expects: MARKET_ID.expects }, 400);
  }

  const client = await pool.connect();
  try {
    const flag_id = `flag-${market_id}-${Date.now()}`;
    const atype = anomaly_type || 'volume_spike';
    await client.query(`
      INSERT INTO flag_records
        (flag_id, created_at, market_id, market_question, anomaly_type,
         anomaly_score, price_at_flag, volume_24h_usd, signals,
         created_tweet_id, polymarket_slug, status)
      VALUES ($1, NOW(), $2, $3, $4, $5, $6, $7, $8, $9, $10, 'pending')
      ON CONFLICT (flag_id) DO NOTHING
    `, [flag_id, market_id, market_question || null,
        atype, anomaly_score,
        price_at_flag || null, volume_24h_usd || null,
        JSON.stringify(signals || {}),
        created_tweet_id || null, polymarket_slug || null]);

    return c.json({ success: true, flag_id });
  } catch (e) {
    return internalError(c, 'flags/record', e);
  } finally {
    client.release();
  }
});

export default app;
