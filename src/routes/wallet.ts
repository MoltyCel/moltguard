import { Hono } from "hono";
import { didFormErrorBody, isDidForm } from "../services/did.js";
import { createPublicClient, http, type Address } from "viem";
import { base } from "viem/chains";
import { polygon } from "viem/chains";
import pool from "../services/db.js";
import { requireHolderBinding } from "../services/challenge.js";
import { verifyPredictionWalletSignature } from "../services/wallet-proof.js";
import { internalError, logInternal } from "../lib/internal-error.js";
import { BASE } from "../network.js";
import { REVOCATION_UNAVAILABLE, revocationOf, type Revocation } from "../services/revocation.js";

const app = new Hono();

const USDC_ABI = [
  {
    name: "balanceOf", type: "function", stateMutability: "view",
    inputs: [{ name: "account", type: "address" }],
    outputs: [{ name: "", type: "uint256" }],
  },
] as const;

// The attestation reads mainnet balances whatever chain MoltGuard is paid on.
const USDC_BASE = BASE.usdc.address;
const USDC_POLYGON = "0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174" as const;

const baseClient = createPublicClient({ chain: base, transport: http("https://1rpc.io/base") });
const polyClient = createPublicClient({ chain: polygon, transport: http("https://1rpc.io/matic") });

/** Throws when the chain cannot be read. */
async function getUsdcBalance(client: any, contract: Address, wallet: Address): Promise<number> {
  const balance = await client.readContract({
    address: contract, abi: USDC_ABI, functionName: "balanceOf", args: [wallet],
  });
  return Number(balance) / 1e6;
}

const BALANCE_UNAVAILABLE = "The USDC balance could not be read on every chain, so no score is given and nothing is stored. "
  + "Try again later. With a did, sign a new challenge: the nonce of this request is used up.";

// POST /api/wallet/attest — Multi-chain wallet attestation
app.post("/api/wallet/attest", async (c) => {
  const body = await c.req.json().catch(() => ({} as any));
  const { wallet, did, proof, walletSignature } = body ?? {};

  if (typeof wallet !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(wallet)) {
    return c.json({ error: "valid wallet address required" }, 400);
  }
  if (did !== undefined && did !== null && typeof did !== "string") {
    return c.json({ error: "invalid_field", message: "did must be a string" }, 400);
  }

  // Without a DID this only reports the balances and stores nothing. With a
  // DID it stores the attestation that the trust score reads, and that takes
  // the same two proofs as /prediction/wallet-link: the wallet signs a message
  // naming the DID and the challenge nonce, and the DID's registered key signs
  // the same nonce. An existing row is replaced only this way.
  if (did) {
    const walletProof = await verifyPredictionWalletSignature("attest", wallet, did, proof?.nonce, walletSignature);
    if (!walletProof.ok) {
      return c.json({ error: walletProof.error, message: walletProof.detail }, walletProof.status as any);
    }
    const pop = await requireHolderBinding(did, proof, "/api/wallet/attest");
    if (!pop.ok) {
      return c.json({ error: pop.error, message: pop.detail }, pop.status as any);
    }
  }

  let baseBalance: number, polyBalance: number;
  try {
    [baseBalance, polyBalance] = await Promise.all([
      getUsdcBalance(baseClient, USDC_BASE, wallet as Address),
      getUsdcBalance(polyClient, USDC_POLYGON, wallet as Address),
    ]);
  } catch (e) {
    // docs/invariants/wallet-balance-read.md: an unreadable chain is not an empty wallet.
    const id = logInternal('wallet/attest balance', e);
    return c.json({ error: "balance_unavailable", message: `${BALANCE_UNAVAILABLE} Reference: ${id}` }, 503);
  }

  try {
    const total = baseBalance + polyBalance;
    const skin_in_the_game = total >= 10;
    const wallet_score = Math.min(20, Math.floor(total / 50) * 2);

    const attestation = {
      wallet,
      did: did || null,
      usdc_base: Math.round(baseBalance * 100) / 100,
      usdc_polygon: Math.round(polyBalance * 100) / 100,
      total_usdc: Math.round(total * 100) / 100,
      skin_in_the_game,
      wallet_score,
      attested_at: new Date().toISOString(),
      ttl_minutes: 30,
    };

    if (did) {
      const client = await pool.connect();
      try {
        await client.query(
          `INSERT INTO wallet_attestations (did, wallet, total_usdc, wallet_score, attested_at)
           VALUES ($1, $2, $3, $4, NOW())
           ON CONFLICT (did) DO UPDATE SET
             wallet = $2, total_usdc = $3, wallet_score = $4, attested_at = NOW()`,
          [did, wallet, total, wallet_score]
        );
      } finally {
        client.release();
      }
    }

    return c.json(attestation);
  } catch (e) {
    return internalError(c, 'wallet/attest', e);
  }
});

// GET /api/wallet/attest/:did — Get cached attestation
app.get("/api/wallet/attest/:did", async (c) => {
  const did = c.req.param("did");

  // 404 used to answer both "this DID has no attestation" and "that is not a
  // DID", which are different problems with different fixes. A malformed
  // identifier is a 400 now, and the 404 below means what it says.
  if (!isDidForm(did)) return c.json(didFormErrorBody("did", did), 400);

  // The attestation outlasts a revocation of the DID it was stored for.
  let didRevoked: Revocation | null;
  try {
    didRevoked = await revocationOf(did);
  } catch {
    return c.json(REVOCATION_UNAVAILABLE, 503);
  }

  const client = await pool.connect();
  try {
    const { rows } = await client.query(
      `SELECT did, wallet, total_usdc, wallet_score, attested_at
       FROM wallet_attestations WHERE did = $1`, [did]
    );
    if (rows.length === 0) return c.json({ error: "No attestation found" }, 404);

    const r = rows[0];
    const age_min = (Date.now() - new Date(r.attested_at).getTime()) / 60000;
    return c.json({ ...r, stale: age_min > 30, did_revoked: didRevoked });
  } finally {
    client.release();
  }
});

export default app;
