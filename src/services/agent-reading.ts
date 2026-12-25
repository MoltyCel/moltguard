import type { Address } from 'viem';
import { getUsdcBalance, getWalletData } from './chain.js';
import { getERC8004Data } from './erc8004.js';
import { calculateAgentScore } from './scoring.js';

/**
 * Everything GET /api/agent/detail says about the wallet itself. Throws
 * WalletUnavailable when a part cannot be read (docs/invariants/wallet-history-read.md).
 */
export async function readAgent(address: Address) {
  // The score first: the reads after it take the history from its cache.
  const score = await calculateAgentScore(address);
  const [walletData, usdcBalance, erc8004] = await Promise.all([
    getWalletData(address),
    getUsdcBalance(address),
    getERC8004Data(address),
  ]);
  return { score, walletData, usdcBalance, erc8004 };
}
