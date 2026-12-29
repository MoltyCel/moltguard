import { Hono } from "hono";
import { fetchFirstTradeAt, fetchWalletActivity, type WalletActivity } from "../services/polymarket-wallet.js";
import { PLATFORM, refusePlatform } from "../services/prediction-platform.js";
import { calculatePredictionScore } from "../services/prediction-scoring.js";
import * as db from "../services/prediction-db.js";
import { MAX_RECORD_AGE_DAYS, checkTrackRecord } from "../services/prediction-freshness.js";
import { createJWS } from "../services/credential.js";
import { PredictionTrackCredentialType } from "../schemas/PredictionTrackCredential.js";
import { resolveAAE } from "../lib/aae.js";
import { internalError } from "../lib/internal-error.js";
import { pageLimit, pageOffset } from "../lib/paging.js";
import { requireHolderBinding } from "../services/challenge.js";
import { verifyPredictionWalletSignature } from "../services/wallet-proof.js";
import { REVOCATION_UNAVAILABLE, revocationsAmong, type Revocation } from "../services/revocation.js";
import { reserveStatus, STATUS_CONTEXT } from "../services/credential-status.js";

const prediction = new Hono();

const SYNC_MESSAGE: Record<Exclude<WalletActivity["status"], "ok">, string> = {
  no_activity: "Wallet registered. Polymarket has no trades for this address.",
  shared_account: "Wallet registered. Polymarket reports this wallet together with others of the same account, so its result cannot be told apart.",
  source_unavailable: "Wallet registered. Polymarket did not answer as expected; the stored record is unchanged. Try again later.",
};

// A record outlasts a revocation of the DID its wallet is bound to, so every
// answer that shows both names it (docs/invariants/rating-names-revocation.md).
// Null when the registry could not be asked.
const revokedAmong = (wallets: { linked_did: string | null }[]): Promise<Map<string | null, Revocation> | null> =>
  revocationsAmong(wallets.map((w) => w.linked_did)).catch(() => null);

const running = new Map<string, Promise<WalletActivity["status"]>>();

/**
 * Read the wallet from Polymarket and store the record. Calls for a wallet
 * that is being synced wait for that sync: two at once could both add the
 * same market.
 */
function syncWallet(address: string): Promise<WalletActivity["status"]> {
  const key = address.toLowerCase();
  const current = running.get(key);
  if (current) return current;
  const sync = (async () => {
    const activity = await fetchWalletActivity(key);
    if (activity.status !== "ok") return activity.status;
    const { totalBets, totalVolume, netPnl, lastTradeAt, markets } = activity.record;
    const stats = { totalBets, totalVolume, netPnl };
    // Events first. If they cannot be stored, the figures and the date of the
    // last sync stay as they were.
    await db.saveMarketEvents(key, markets.map((m) => ({
      market_id: m.marketId,
      market_question: m.question,
      outcome: m.outcome,
      position: m.position,
      amount_in: m.amountIn,
      event_timestamp: m.lastTradeAt,
    })));
    await db.updateWalletStats(key, stats, calculatePredictionScore({ ...stats, lastTradeDate: lastTradeAt }));
    return activity.status;
  })().finally(() => running.delete(key));
  running.set(key, sync);
  return sync;
}

// POST /prediction/wallet-link
prediction.post("/wallet-link", async (c) => {
  const body = await c.req.json().catch(() => ({} as any));
  const { address, platform, did, proof, walletSignature } = body;
  if (!address || !/^0x[a-fA-F0-9]{40}$/.test(address)) {
    return c.json({ error: "Invalid wallet address" }, 400);
  }
  const refused = refusePlatform(platform);
  if (refused) return c.json(refused, 400);
  if (did !== undefined && did !== null && (typeof did !== "string" || !did)) {
    return c.json({ error: "invalid_field", message: "did must be a non-empty string" }, 400);
  }

  // Without a DID this only registers the wallet for tracking and leaves any
  // binding as it is. With a DID it binds, and that takes two proofs: the
  // wallet signs a message naming the DID, and the DID's registered key signs
  // the same challenge nonce. An existing binding is replaced only this way.
  if (did) {
    const walletProof = await verifyPredictionWalletSignature("link", address, did, proof?.nonce, walletSignature);
    if (!walletProof.ok) {
      return c.json({ error: walletProof.error, message: walletProof.detail }, walletProof.status as any);
    }
    const pop = await requireHolderBinding(did, proof, "/prediction/wallet-link");
    if (!pop.ok) {
      return c.json({ error: pop.error, message: pop.detail }, pop.status as any);
    }
  }

  let wallet = await db.upsertWallet(address);
  if (did) {
    wallet = (await db.setLinkedDid(address, did)) ?? wallet;
  }
  // A DID bound by this call has just been checked by requireHolderBinding.
  const revoked = did ? new Map<string | null, Revocation>() : await revokedAmong([wallet]);
  if (!revoked) return c.json(REVOCATION_UNAVAILABLE, 503);
  const didRevoked = revoked.get(wallet.linked_did) ?? null;

  // `wins` and `losses` were computed here from a fixed quota — 55 % of trades
  // if PnL was positive, 40 % otherwise. Both fields are gone, and with them the
  // winRate component of predictionScore.
  const syncStatus = await syncWallet(address);
  if (syncStatus === "ok") {
    const updated = await db.getWallet(address);
    return c.json({
      address: updated!.address,
      platform: PLATFORM,
      linked_did: updated!.linked_did,
      didRevoked,
      predictionScore: updated!.prediction_score,
      totalBets: updated!.total_bets,
      totalVolume: parseFloat(String(updated!.total_volume)),
      netPnl: parseFloat(String(updated!.net_pnl)),
      scoreBreakdown: updated!.score_breakdown,
      lastSynced: updated!.last_synced,
      synced: true,
      syncStatus,
    });
  }

  return c.json({
    address: wallet.address,
    platform: PLATFORM,
    linked_did: wallet.linked_did,
    didRevoked,
    predictionScore: wallet.prediction_score,
    totalBets: wallet.total_bets,
    lastSynced: wallet.last_synced,
    synced: false,
    syncStatus,
    message: SYNC_MESSAGE[syncStatus],
  });
});

// GET /prediction/wallet/:address
prediction.get("/wallet/:address", async (c) => {
  const address = c.req.param("address");
  if (!address || !/^0x[a-fA-F0-9]{40}$/i.test(address)) {
    return c.json({ error: "Invalid wallet address" }, 400);
  }

  const wallet = await db.getWallet(address);
  if (!wallet) {
    return c.json({ error: "Wallet not found. Use POST /prediction/wallet-link first." }, 404);
  }

  const revoked = await revokedAmong([wallet]);
  if (!revoked) return c.json(REVOCATION_UNAVAILABLE, 503);

  const events = await db.getWalletEvents(address, 10);

  return c.json({
    address: wallet.address,
    platform: PLATFORM,
    linked_did: wallet.linked_did,
    didRevoked: revoked.get(wallet.linked_did) ?? null,
    predictionScore: wallet.prediction_score,
    scoreBreakdown: wallet.score_breakdown,
    totalBets: wallet.total_bets,
    totalVolume: parseFloat(String(wallet.total_volume)),
    netPnl: parseFloat(String(wallet.net_pnl)),
    lastSynced: wallet.last_synced,
    recentEvents: events.map((e) => ({
      marketId: e.market_id,
      question: e.market_question,
      outcome: e.outcome,
      position: e.position,
      amountIn: e.amount_in ? parseFloat(String(e.amount_in)) : null,
      timestamp: e.event_timestamp,
    })),
  });
});

// GET /prediction/integrity/:market_id
prediction.get("/integrity/:market_id", async (c) => {
  const marketId = c.req.param("market_id");

  let walletData: db.MarketWallet[] = [];
  try {
    walletData = await db.getMarketWallets(marketId);
  } catch {}

  const revoked = await revokedAmong(walletData);
  if (!revoked) return c.json(REVOCATION_UNAVAILABLE, 503);
  const verified = walletData.filter((w) => w.linked_did && !revoked.has(w.linked_did)).length;
  const totalWallets = walletData.length;
  const avgScore = totalWallets > 0
    ? Math.round(walletData.reduce((s, w) => s + w.prediction_score, 0) / totalWallets)
    : 0;

  // Position breakdown
  const yesCount = walletData.filter((w) => w.position === "yes" || w.position === "buy").length;
  const noCount = walletData.filter((w) => w.position === "no" || w.position === "sell").length;

  // Herding indicator: >80% on same side with >5 wallets
  const herding = totalWallets > 5 && (yesCount / totalWallets > 0.8 || noCount / totalWallets > 0.8);

  return c.json({
    marketId,
    trackedWallets: totalWallets,
    verifiedWallets: verified,
    averagePredictionScore: avgScore,
    positionBreakdown: { yes: yesCount, no: noCount },
    herdingDetected: herding,
    topParticipants: walletData.slice(0, 10).map((w) => ({
      address: w.address,
      did: w.linked_did,
      didRevoked: revoked.get(w.linked_did) ?? null,
      predictionScore: w.prediction_score,
      position: w.position,
      amountIn: w.amount_in ? parseFloat(String(w.amount_in)) : null,
    })),
  });
});

// GET /prediction/leaderboard
prediction.get("/leaderboard", async (c) => {
  const limit = pageLimit(c.req.query("limit"));
  const offset = pageOffset(c.req.query("offset"));

  const entries = await db.getLeaderboard(limit, offset);
  const revoked = await revokedAmong(entries);
  if (!revoked) return c.json(REVOCATION_UNAVAILABLE, 503);

  return c.json({
    entries: entries.map((w, i) => ({
      rank: offset + i + 1,
      address: w.address,
      did: w.linked_did,
      didRevoked: revoked.get(w.linked_did) ?? null,
      predictionScore: w.prediction_score,
      totalBets: w.total_bets,
      totalVolume: parseFloat(String(w.total_volume)),
      netPnl: parseFloat(String(w.net_pnl)),
      scoreBreakdown: w.score_breakdown,
      lastSynced: w.last_synced,
    })),
    total: entries.length,
  });
});

// VC issuance route (mounted separately at /vc/prediction/issue in index.ts)
export const vcPredictionRoute = new Hono();

vcPredictionRoute.post("/issue", async (c) => {
  const body = await c.req.json().catch(() => ({} as any));
  const { address, did, authorizationEnvelope, proof, walletSignature } = body;
  if (!address || typeof address !== "string" || !/^0x[a-fA-F0-9]{40}$/.test(address)) {
    return c.json({ error: "address required (0x followed by 40 hex characters)" }, 400);
  }
  if (!did || typeof did !== "string") {
    return c.json({ error: "missing_field", message: "did is required: the credential is issued to this DID and no other" }, 400);
  }
  const refused = refusePlatform(body.platform);
  if (refused) return c.json(refused, 400);

  // The subject is the DID in the body, and only after the caller has shown
  // that it controls both the wallet whose record is signed and that DID. The
  // stored linked_did is not used: bindings made before 2026-12-16 carry no
  // proof of either.
  const walletProof = await verifyPredictionWalletSignature("issue", address, did, proof?.nonce, walletSignature);
  if (!walletProof.ok) {
    return c.json({ error: walletProof.error, message: walletProof.detail }, walletProof.status as any);
  }

  const record = checkTrackRecord(await db.getWallet(address));
  if (!record.ok) {
    return c.json({ error: record.error, message: record.detail, maxAgeDays: MAX_RECORD_AGE_DAYS }, record.status);
  }
  const { wallet } = record;

  const pop = await requireHolderBinding(did, proof, "/vc/prediction/issue");
  if (!pop.ok) {
    return c.json({ error: pop.error, message: pop.detail }, pop.status as any);
  }

  // The figures cover the whole history of the wallet, so the period starts with
  // its first trade. Without a usable answer the credential names no start.
  const firstTradeAt = await fetchFirstTradeAt(address);

  const now = new Date().toISOString();
  const unsigned = {
    "@context": ["https://www.w3.org/2018/credentials/v1", STATUS_CONTEXT],
    type: [...PredictionTrackCredentialType],
    issuer: "did:web:moltrust.ch",
    issuanceDate: now,
    expirationDate: new Date(Date.now() + 90 * 24 * 60 * 60 * 1000).toISOString(),
    credentialSubject: {
      id: did,
      wallet: wallet.address,
      platform: PLATFORM,
      predictionScore: wallet.prediction_score,
      scoreBreakdown: wallet.score_breakdown,
      trackRecord: {
        totalBets: wallet.total_bets,
        totalVolume: parseFloat(String(wallet.total_volume)),
        netPnl: parseFloat(String(wallet.net_pnl)),
      },
      period: {
        ...(firstTradeAt && { from: firstTradeAt }),
        to: record.syncedAt,
      },
      authorizationEnvelope: resolveAAE('did:web:moltrust.ch', did, authorizationEnvelope, 90 * 86400),
    },
  };

  try {
    const credentialStatus = c.var.credential_status
      ?? await reserveStatus(did, "PredictionTrackCredential");
    const credential = { ...unsigned, credentialStatus };
    const jws = await createJWS(credential);
    return c.json({ credential, jws });
  } catch (err) {
    return internalError(c, "vc/prediction/issue", err);
  }
});

export default prediction;
