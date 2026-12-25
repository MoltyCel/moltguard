import { createPublicClient, http, formatEther, type Address } from 'viem';
import { base, baseSepolia } from 'viem/chains';
import { CONFIG } from '../config.js';
import { reading } from '../lib/wallet-unavailable.js';
import { getWalletHistory } from './basescan.js';

const chain = CONFIG.isTestnet ? baseSepolia : base;
const client = createPublicClient({ chain, transport: http(CONFIG.baseRpcUrl) });

export interface WalletData {
  address: Address;
  balance: string;
  txCount: number;
  firstTxBlock: number | null;
  latestBlock: number;
  ageSeconds: number | null;
  // From the transaction history
  uniqueCounterparties: number;
  fundingSource: string | null;
  fundingAmountEth: string | null;
  recentTxCount30d: number;
  firstTxTimestamp: number | null;
}

/** Throws WalletUnavailable when anything here cannot be read (docs/invariants/wallet-history-read.md). */
export async function getWalletData(address: Address): Promise<WalletData> {
  const [balance, latestBlock, history] = await Promise.all([
    reading('ETH balance', () => client.getBalance({ address })),
    reading('block number', () => client.getBlockNumber()),
    getWalletHistory(address),
  ]);

  return {
    address,
    balance: formatEther(balance),
    txCount: history.totalTxCount,
    firstTxBlock: null, // Not needed with real timestamps
    latestBlock: Number(latestBlock),
    ageSeconds: history.ageSeconds,
    // From the transaction history
    uniqueCounterparties: history.uniqueCounterparties,
    fundingSource: history.fundingSource,
    fundingAmountEth: history.fundingAmountEth,
    recentTxCount30d: history.recentTxCount30d,
    firstTxTimestamp: history.firstTxTimestamp,
  };
}

const USDC_ABI = [
  { name: 'balanceOf', type: 'function', stateMutability: 'view',
    inputs: [{ name: 'account', type: 'address' }],
    outputs: [{ name: '', type: 'uint256' }] },
] as const;

/**
 * Throws WalletUnavailable: a balance nobody could read is not a balance of 0.
 * Asked in lower case, because viem refuses a mixed-case address whose checksum is
 * wrong, and our routes take one.
 */
export async function getUsdcBalance(address: Address): Promise<string> {
  const balance = await reading('USDC balance', () => client.readContract({
    address: CONFIG.usdc.address,
    abi: USDC_ABI,
    functionName: 'balanceOf',
    args: [address.toLowerCase() as Address],
  }));
  return (Number(balance) / 1e6).toFixed(2);
}
