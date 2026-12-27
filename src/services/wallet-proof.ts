// Wallet signature for routes that tie a wallet to a DID: the wallet owner
// names the DID.
//
// /prediction/wallet-link binds a wallet to a DID, /vc/prediction/issue signs
// that wallet's track record for a DID, and /api/wallet/attest stores the
// wallet's USDC balance as the DID's wallet attestation. All need two proofs from the
// same caller: the wallet signs a message naming the DID and a fresh challenge
// nonce (EIP-191 personal_sign, checked here), and the DID's registered key
// signs a text naming the route and the same nonce (requireHolderBinding). The nonce is single-use, so one
// pair of signatures serves exactly one request.
import { recoverMessageAddress } from 'viem';

export const PREDICTION_WALLET_MESSAGE_VERSION = 'MolTrust prediction wallet v1';

// The action is part of the signed text, so a signature made for one route
// does not pass at another.
export type PredictionWalletAction = 'link' | 'issue' | 'attest';

/** The exact string the wallet signs with personal_sign. */
export function predictionWalletMessage(
  action: PredictionWalletAction,
  address: string,
  did: string,
  nonce: string,
): string {
  return [
    PREDICTION_WALLET_MESSAGE_VERSION,
    `action: ${action}`,
    `address: ${address.toLowerCase()}`,
    `did: ${did}`,
    `nonce: ${nonce}`,
  ].join('\n');
}

export type WalletProofResult =
  | { ok: true }
  | { ok: false; error: string; status: number; detail: string };

const SIGNATURE = /^0x[0-9a-fA-F]{130}$/;

/**
 * Check that `walletSignature` recovers to `address` over
 * predictionWalletMessage(action, address, did, nonce). Offline ECDSA recovery:
 * a contract wallet (ERC-1271) would need a chain call and is not accepted.
 */
export async function verifyPredictionWalletSignature(
  action: PredictionWalletAction,
  address: string,
  did: string,
  nonce: unknown,
  walletSignature: unknown,
): Promise<WalletProofResult> {
  const howTo =
    'GET /vc/challenge?did=<did>, then sign with the wallet (personal_sign) the text: ' +
    `"${PREDICTION_WALLET_MESSAGE_VERSION}\\naction: ${action}\\naddress: <address lowercase>\\ndid: <did>\\nnonce: <nonce>", ` +
    'and send walletSignature next to proof: { nonce, signatureB64url }, signed by the DID as GET /vc/challenge describes.';
  if (typeof walletSignature !== 'string' || typeof nonce !== 'string') {
    return { ok: false, error: 'wallet_signature_required', status: 401, detail: howTo };
  }
  if (!SIGNATURE.test(walletSignature)) {
    return { ok: false, error: 'invalid_wallet_signature', status: 401, detail: 'walletSignature must be a 65-byte 0x hex signature. ' + howTo };
  }
  let recovered: string;
  try {
    recovered = await recoverMessageAddress({
      message: predictionWalletMessage(action, address, did, nonce),
      signature: walletSignature as `0x${string}`,
    });
  } catch {
    return { ok: false, error: 'invalid_wallet_signature', status: 401, detail: 'walletSignature could not be recovered. ' + howTo };
  }
  if (recovered.toLowerCase() !== address.toLowerCase()) {
    return { ok: false, error: 'invalid_wallet_signature', status: 401, detail: 'walletSignature does not recover to the wallet address. ' + howTo };
  }
  return { ok: true };
}
