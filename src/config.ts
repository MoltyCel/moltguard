import { config } from 'dotenv';
import { configuredNetwork } from './network.js';
config();

// MOLTGUARD_NETWORK, else Base mainnet; see network.ts. A missing BASE_ADDR no
// longer changes the chain: priced routes then have no address to be paid at
// and answer 500.
const network = configuredNetwork();
if (network.isTestnet) {
  console.warn(`[MoltGuard] ⚠️  MOLTGUARD_NETWORK=${network.id} — payments are test money (${network.label})`);
}

export const CONFIG = {
  port: parseInt(process.env.PORT || '3000'),
  baseRpcUrl: process.env.BASE_RPC_URL || network.defaultRpcUrl,
  facilitatorUrl: process.env.FACILITATOR_URL || 'https://x402.org/facilitator',
  // Settlement is synchronous: the caller waits while the facilitator lands the
  // transaction, because a 200 is only honest once the transfer is on-chain.
  facilitatorTimeoutMs: parseInt(process.env.FACILITATOR_TIMEOUT_MS || '15000'),
  // Left facilitator-agnostic on purpose. A self-hosted facilitator behind a
  // bearer token and CDP with a minted JWT both arrive through this variable.
  facilitatorAuthHeader: process.env.FACILITATOR_AUTH_HEADER || null,
  chainId: network.chainId,
  network: network.id,
  networkV1Name: network.v1Name,
  networkLabel: network.label,
  usdc: network.usdc,
  erc8004Registry: process.env.ERC8004_REGISTRY || null,
  polymarketApi: process.env.POLYMARKET_API || 'https://clob.polymarket.com',
  polymarketGammaApi: process.env.POLYMARKET_GAMMA_API || 'https://gamma-api.polymarket.com',
  rateLimitWindowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS || '600000'),
  rateLimitMaxFree: parseInt(process.env.RATE_LIMIT_MAX_FREE || '1'),
  // Keys our credentials are signed with; see crypto/credential-keys.ts.
  publicKey: process.env.MOLTGUARD_PUBLIC_KEY || null,
  publicKey2: process.env.MOLTGUARD_PUBLIC_KEY_2 || null,
  signingKeyName: process.env.MOLTGUARD_SIGNING_KID || null,
  isTestnet: network.isTestnet,
};
