import { Hono } from 'hono';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CONFIG } from '../config.js';
import { paymentAddress } from '../paymentAddress.js';
import { gateLogStats } from '../services/gateLog.js';
import { gateStats } from '../middleware/x402.js';
import { freeTierStats, FREE_CALLS_PER_MONTH, NET_DAILY_CAP, HOW_TEXT } from '../services/free-tier.js';
import type { ApiInfo } from '../types/index.js';

const app = new Hono();

// Landing page — served at root
let landingHtml: string;
try {
  const __dirname = dirname(fileURLToPath(import.meta.url));
  landingHtml = readFileSync(join(__dirname, '..', '..', 'public', 'index.html'), 'utf-8');
} catch {
  landingHtml = '<h1>MoltGuard</h1><p>Landing page not found. See <a href="/api/info">/api/info</a>.</p>';
}

app.get('/', (c) => c.html(landingHtml));

app.get('/health', (c) =>
  c.json({ status: 'ok', timestamp: new Date().toISOString() }),
);

/**
 * How the MolTrust discount is doing, since this process started.
 *
 * The share is the question the discount was built to answer: is proving an
 * identity worth anything to the agents actually paying us. The denial mix is
 * the other half — mostly `attestation_missing` means agents have not heard of
 * it, mostly `score_withheld` means they have and are too new to qualify.
 *
 * In-process counters, so they reset on restart. Deliberate: this measures a
 * trend, and a number that has to survive a deploy belongs in the database
 * once there is something worth keeping.
 */
app.get('/moltrust/gate-stats', (c) =>
  c.json({
    priced_requests: gateStats.priced,
    discounted_requests: gateStats.discounted,
    discounted_share: gateStats.share,
    discounted_by_path: gateStats.discountedVia,
    denied_by_reason: gateStats.denied,
    invited_402s: gateStats.invited,
    // Free calls by outcome (ops ADOPT-2-FREETIER); the durable count is the
    // x402_free_calls table.
    free_calls: freeTierStats,
    since_process_start: true,
    // The per-decision log is the durable half. A zero here next to a non-zero
    // priced_requests means the log is broken, which is worth seeing.
    decisions_logged: gateLogStats.written,
    decisions_dropped: gateLogStats.droppedSinceStart,
  }),
);

const X402_ENABLED = process.env.X402_ENABLED === 'true';

app.get('/api/info', (c) => {
  const info: ApiInfo = {
    service: 'MoltGuard',
    version: '1.6.0',
    description: 'All-in-One Trust & Integrity Service for the x402 Agent Economy',
    network: CONFIG.network,
    x402_enabled: X402_ENABLED,
    ...(X402_ENABLED
      ? {
          payment: {
            wallet: paymentAddress(),
            network: 'base',
            chain_id: 8453,
            token: 'USDC',
            token_contract: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
          },
        }
      : {}),
    endpoints: {
      free: [
        'GET  /health',
        'GET  /api/info',
        'GET  /api/agent/sample',
        'GET  /api/market/sample',
        'GET  /api/agent/score-free/:address  (1/10min)',
        'GET  /api/market/check-free/:id      (1/10min)',
        'POST /api/credential/verify',
        'GET  /skill/info',
        'GET  /skill/schema',
        'GET  /skill/audit?url=<github-url>   (5/hr)',
        'GET  /skill/verify/:skillHash',
        'GET  /skill/verify/did/:did',
        'GET  /shopping/info',
        'GET  /shopping/schema',
        'GET  /shopping/receipt/:id',
        'POST /shopping/verify',
        'GET  /travel/info',
        'GET  /travel/schema',
        'GET  /travel/receipt/:id',
        'GET  /travel/trip/:tripId',
        'POST /travel/verify',
        'POST /prediction/wallet-link',
        'GET  /prediction/wallet/:address',
        'GET  /prediction/leaderboard',
      ],
      paid: [
        'GET  /api/agent/score/:address    ($0.01)',
        'GET  /api/agent/detail/:address   ($0.01)',
        'GET  /api/sybil/scan/:address     ($0.02)',
        'GET  /api/market/check/:id        ($0.01)',
        'GET  /api/market/feed             ($0.02)',
        'POST /api/credential/issue        ($0.02)',
        'POST /vc/skill/issue              ($5.00)',
        'GET  /prediction/integrity/:id    ($0.02)',
        'POST /vc/prediction/issue         ($5.00)',
        'POST /vc/buyer-agent/issue        ($5.00)',
        'POST /vc/travel-agent/issue       ($5.00)',
      ],
    },
    pricing: {
      currency: 'USDC',
      chain: CONFIG.isTestnet ? 'Base Sepolia' : 'Base',
      protocol: 'x402',
      pricing_url: 'https://moltrust.ch/pricing',
    },
    // ops ADOPT-2-FREETIER; the 402 body carries the caller's own figures.
    free_tier: {
      monthly_free_calls: FREE_CALLS_PER_MONTH,
      network_daily_cap: NET_DAILY_CAP,
      covers: 'the paid read routes above; not credential issuance',
      how: HOW_TEXT,
    },
    signing: {
      algorithm: 'EdDSA (Ed25519)',
      verificationMethod: 'did:web:moltrust.ch#moltguard-key-1',
      publicKeyHex: CONFIG.publicKeyHex || 'not configured',
    },
  };
  return c.json(info);
});

export default app;
