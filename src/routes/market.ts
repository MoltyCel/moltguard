import { Hono } from 'hono';
import { scoreToTier, tierToAssessment } from '../lib/risk-tiers.js';
import { checkMarketIntegrity, getAnomalyFeed } from '../services/market.js';
import { rateLimit } from '../middleware/rateLimit.js';
import { ID_PARAM_ROUTES } from '../middleware/x402-prices.js';

const app = new Hono();

// The form the source knows: Gamma answers 422 for anything but its numeric id.
const MARKET_ID = ID_PARAM_ROUTES['GET /api/market/check'];
const INVALID_MARKET_ID = { error: 'invalid_market_id', message: `The path must end in ${MARKET_ID.expects}.` };

// Free: sample market integrity response
app.get('/api/market/sample', (c) =>
  c.json({
    marketId: '0x00000000000000000000000000000000',
    marketQuestion: 'Will sample event happen by 2026?',
    anomalyScore: 35,
    riskTier: 'medium',
    signals: {
      volumeSpike: true, volumeChange24h: 125000,
      walletConcentration: null, newWalletInflux: null, priceVolumeDiv: false,
    },
    assessment: tierToAssessment('medium'),
    _meta: {
      service: 'moltguard', version: '1.3.0',
      note: 'Sample data. Use /api/market/check/:id for real results (x402 payment required).',
    },
  }),
);

// Paid (x402 enforced globally): check specific market
app.get('/api/market/check/:marketId', async (c) => {
  const marketId = c.req.param('marketId');
  if (!MARKET_ID.pattern.test(marketId)) return c.json(INVALID_MARKET_ID, 400);

  const result = await checkMarketIntegrity(marketId);
  return c.json(result);
});

// Paid (x402 enforced globally): anomaly feed
app.get('/api/market/feed', async (c) => {
  const result = await getAnomalyFeed();
  return c.json(result);
});

// Free with rate limit: market check (1 per 10 min)
app.get('/api/market/check-free/:marketId', rateLimit, async (c) => {
  const marketId = c.req.param('marketId');
  if (!MARKET_ID.pattern.test(marketId)) return c.json(INVALID_MARKET_ID, 400);

  const result = await checkMarketIntegrity(marketId);
  return c.json({
    marketId: result.marketId,
    anomalyScore: result.anomalyScore,
    assessment: result.assessment,
    _meta: { ...result._meta, pricingTier: 'free-limited' },
  });
});

export default app;
