import { serve } from '@hono/node-server';
import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { logger } from 'hono/logger';
import { CONFIG } from './config.js';
import { createX402Middleware } from './middleware/x402.js';
import { issuanceProofPrecheck } from './middleware/issuance-proof.js';
import { walletBeforeSettle } from './middleware/wallet-before-settle.js';
import { statusBeforeSettle } from './middleware/status-before-settle.js';
import healthRoutes from './routes/health.js';
import agentRoutes from './routes/agent.js';
import sybilRoutes from './routes/sybil.js';
import marketRoutes from './routes/market.js';
import credentialRoutes from './routes/credential.js';
import molcheckRoutes from './routes/molcheck.js';
import shoppingRoutes from './routes/shopping.js';
import travelRoutes from './routes/travel.js';
import skillRoutes from './routes/skill.js';
import predictionRoutes, { vcPredictionRoute } from './routes/prediction.js';
import transparencyRoutes from './routes/transparency.js';
import harnessRoutes from './routes/harness.js';
import salesguardRoutes from './routes/salesguard.js';
import aaeRoutes from './routes/aae.js';
import challengeRoutes from './routes/challenge.js';
import flagsRoutes from './routes/flags.js';
import webhooksRoutes from './routes/webhooks.js';
import actionRoutes from './routes/action.js';
import graphRoutes from './routes/graph.js';
import governanceRoutes from './routes/governance.js';
import hackathonRoutes from './routes/hackathon.js';
import walletRoutes from './routes/wallet.js';
import eventsRoutes from './routes/events.js';
import openapiRoutes from './routes/openapi.js';
import radarRoutes from './routes/radar.js';
import { authMiddleware, assertAuthConfig } from './middleware/auth.js';
import { requestLogger } from './middleware/requestLogger.js';
import { logInternal } from './lib/internal-error.js';
import { answerError } from './lib/wallet-unavailable.js';
import { forgetAnswers } from './services/x402-orders.js';
import { LISTEN_HOST } from './lib/internal-api.js';

const app = new Hono();

// Global middleware
app.use('*', cors({
  origin: ['https://moltrust.ch', 'https://api.moltrust.ch'],
  credentials: false,
}));
app.use('*', logger());
app.use('*', requestLogger);

// Holder binding on paid issuance requests, checked before x402 settles them:
// a paid request without valid proof is refused uncharged.
app.use('*', issuanceProofPrecheck());

// A wallet nobody can read is a 503 before the payment is settled.
app.use('*', walletBeforeSettle());

// The position in the status list is reserved before the payment for a credential
// is settled. Last before x402: whatever else can refuse the request comes first.
app.use('*', statusBeforeSettle());

// x402 payment middleware — enforces payment on configured routes
app.use('*', createX402Middleware());

// Mount routes
app.route('/', healthRoutes);
app.route('/', agentRoutes);
app.route('/', sybilRoutes);
app.route('/', marketRoutes);
app.route('/', credentialRoutes);
app.route('/', molcheckRoutes);
app.route('/', shoppingRoutes);
app.route('/', travelRoutes);
app.route('/', skillRoutes);
app.route('/prediction', predictionRoutes);
app.route('/vc/prediction', vcPredictionRoute);
app.route('/radar', radarRoutes);

// Hackathon self-service keys
app.route('/', hackathonRoutes);
app.route('/', walletRoutes);

// Public transparency routes (no auth)
app.route('/', transparencyRoutes);

// Public events feed — Polymarket anomaly + multi_outcome events
app.route('/', eventsRoutes);

// OpenAPI 3.1 discovery surface (hand-curated; see openapi/spec.ts)
app.route('/', openapiRoutes);

// Auth middleware for internal routes
app.use('/internal/*', authMiddleware);

// Internal harness routes (auth required, except login)
app.route('/', harnessRoutes);

// MT Salesguard
app.route('/', salesguardRoutes);
// MoltGuard Outcome Tracker flags
app.route('/', flagsRoutes);
// AeoESS webhook receiver
app.route('/', webhooksRoutes);
// Sequential Action Safety (SAS)
app.route('/', actionRoutes);
// MoltGraph — Interaction History Graph
app.route('/', graphRoutes);
// Governance — capability validation
app.route('/', governanceRoutes);

// AAE evaluation
app.route('/vc/aae', aaeRoutes);

// Challenge-Response Holder Binding
app.route('/vc', challengeRoutes);

// 404 fallback
app.notFound((c) =>
  c.json({ error: 'not_found', message: 'Unknown endpoint. See /api/info for available routes.' }, 404),
);

// Error handler
app.onError(answerError);

console.log(`
╔══════════════════════════════════════════════╗
║           MoltGuard v1.6.0                   ║
║   Trust & Integrity for the Agent Economy    ║
╠══════════════════════════════════════════════╣
║  Port:     ${String(CONFIG.port).padEnd(33)}║
║  Network:  ${CONFIG.network.padEnd(33)}║
║  Testnet:  ${String(CONFIG.isTestnet).padEnd(33)}║
╚══════════════════════════════════════════════╝
`);

// Fail-closed before anything is served: an empty JWT_SECRET would make every
// internal token forgeable rather than rejected.
assertAuthConfig();

// Kept answers go an hour after the settlement, also when no payment comes in
// that would clean up.
setInterval(() => {
  forgetAnswers().catch((err) => logInternal('x402 kept answers', err));
}, 600_000).unref();

serve({ fetch: app.fetch, port: CONFIG.port, hostname: LISTEN_HOST });
