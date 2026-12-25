import { Hono } from 'hono';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CONFIG } from '../config.js';
import { publicKeyHexFor, signingKid } from '../crypto/credential-keys.js';
import { howToSign, MOLTRUST_AUDIENCE } from '../lib/holder-proof.js';
import { paymentAddress } from '../paymentAddress.js';
import { databaseReachable } from '../services/database-reachable.js';
import { gateLogStats } from '../services/gateLog.js';
import { gateStats } from '../middleware/x402.js';
import { freeTierStats, FREE_CALLS_PER_MONTH, NET_DAILY_CAP, HOW_TEXT } from '../services/free-tier.js';
import type { ApiInfo } from '../types/index.js';
import { API_INFO_ENDPOINTS } from './api-info-endpoints.js';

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

// 200 as long as the process answers: the public status page reads the code.
// `database` is for the deploy, which rolls back when it is not "connected"
// (docs/invariants/health-names-database.md).
app.get('/health', async (c) =>
  c.json({
    status: 'ok',
    database: (await databaseReachable()) ? 'connected' : 'unavailable',
    timestamp: new Date().toISOString(),
  }),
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
            network: CONFIG.networkV1Name,
            chain_id: CONFIG.chainId,
            token: 'USDC',
            token_contract: CONFIG.usdc.address,
          },
        }
      : {}),
    endpoints: API_INFO_ENDPOINTS,
    pricing: {
      currency: 'USDC',
      chain: CONFIG.networkLabel,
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
    // Since 2026-12-16 every issuance route signs only for a DID the caller
    // has proven it holds. Paying does not stand in for that proof.
    credential_issuance: {
      holder_binding:
        `Required. GET /vc/challenge?did=<subject DID>, ${howToSign('<path of the route, such as /vc/skill/issue>', MOLTRUST_AUDIENCE)}, `
        + 'send proof: { nonce, signatureB64url }. A signature over the nonce alone is refused. A request without payment '
        + 'gets the 402 with the price first. Send payment and proof together: a paid request without valid '
        + 'proof is refused (401, or 403/404/409/410 for the nonce) before the payment is settled, so nothing '
        + 'is charged.',
      routes: [
        'POST /vc/skill/issue (subject: authorDID)',
        'POST /vc/prediction/issue (subject: did)',
        'POST /vc/buyer-agent/issue (subject: agentDID)',
        'POST /vc/travel-agent/issue (subject: agentDID)',
        'POST /prediction/wallet-link (when did is sent)',
      ],
      prediction_wallet:
        'POST /prediction/wallet-link with did and POST /vc/prediction/issue also need walletSignature: '
        + 'personal_sign (EIP-191) by the wallet over "MolTrust prediction wallet v1\\naction: <link|issue>\\n'
        + 'address: <address lowercase>\\ndid: <did>\\nnonce: <nonce>", same nonce as proof. '
        + 'An existing binding is replaced only with both signatures.',
      skill_author:
        'POST /vc/skill/issue issues only to the DID named as author: in the SKILL.md frontmatter (403 author_mismatch, '
        + '422 author_not_declared).',
    },
    signing: {
      algorithm: 'EdDSA (Ed25519)',
      verificationMethod: signingKid(),
      publicKeyHex: publicKeyHexFor(signingKid()) || 'not configured',
    },
  };
  return c.json(info);
});

export default app;
