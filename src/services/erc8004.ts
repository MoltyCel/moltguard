import { createPublicClient, http, type Address } from 'viem';
import { base, baseSepolia } from 'viem/chains';
import { CONFIG } from '../config.js';
import { reading } from '../lib/wallet-unavailable.js';
import { readTokenIds } from './base-history.js';

// ERC-721 standard ABI for balanceOf + ERC-8004 extensions
const ERC8004_ABI = [
  { name: 'balanceOf', type: 'function', stateMutability: 'view',
    inputs: [{ name: 'owner', type: 'address' }],
    outputs: [{ name: '', type: 'uint256' }] },
  { name: 'ownerOf', type: 'function', stateMutability: 'view',
    inputs: [{ name: 'tokenId', type: 'uint256' }],
    outputs: [{ name: '', type: 'address' }] },
  { name: 'tokenURI', type: 'function', stateMutability: 'view',
    inputs: [{ name: 'tokenId', type: 'uint256' }],
    outputs: [{ name: '', type: 'string' }] },
] as const;

// Reputation Registry ABI
const REP_REGISTRY_ABI = [
  { name: 'reputationOf', type: 'function', stateMutability: 'view',
    inputs: [{ name: 'agentId', type: 'uint256' }],
    outputs: [{ name: '', type: 'uint256' }] },
] as const;

const REP_REGISTRY = '0x8004BAa17C55a88189AE136b182e5fdA19dE9b63';

// Cache
const cache = new Map<string, { data: any; expiresAt: number }>();
const CACHE_TTL = 5 * 60 * 1000;

function getCached<T>(key: string): T | null {
  const entry = cache.get(key);
  if (!entry || entry.expiresAt < Date.now()) {
    cache.delete(key);
    return null;
  }
  return entry.data as T;
}

function setCache(key: string, data: any): void {
  cache.set(key, { data, expiresAt: Date.now() + CACHE_TTL });
}

export interface ERC8004Data {
  registered: boolean;
  agentId: string | null;
  tokenURI: string | null;
  reputationScore: number | null;
  available: boolean;
}

const chain = CONFIG.isTestnet ? baseSepolia : base;
const client = createPublicClient({ chain, transport: http(CONFIG.baseRpcUrl) });

/**
 * Look up ERC-8004 agent data for a wallet address. The contract has no index
 * from a wallet to its token (no ERC-721 Enumerable), so the agentId comes from
 * services/base-history.ts. Throws WalletUnavailable when a read fails: an agent
 * must not be rated as unregistered because nobody answered.
 */
export async function getERC8004Data(address: Address): Promise<ERC8004Data> {
  const registry = CONFIG.erc8004Registry as Address | null;
  if (!registry) {
    return { registered: false, agentId: null, tokenURI: null, reputationScore: null, available: false };
  }

  const cacheKey = `erc8004:${address.toLowerCase()}`;
  const cached = getCached<ERC8004Data>(cacheKey);
  if (cached) return cached;

  // Step 1: Check balance on-chain (fast)
  const balance = await reading('agent registration', () => client.readContract({
    address: registry, abi: ERC8004_ABI, functionName: 'balanceOf', args: [address.toLowerCase() as Address],
  }));

  if (!balance) {
    const result: ERC8004Data = { registered: false, agentId: null, tokenURI: null, reputationScore: null, available: true };
    setCache(cacheKey, result);
    return result;
  }

  // Step 2: Get the agentId. The index can be behind the chain; then the wallet is
  // registered under an id we do not know yet.
  const agentId = (await readTokenIds(address, registry))[0] ?? null;

  // Step 3: Get tokenURI on-chain if we have agentId
  let tokenURI: string | null = null;
  if (agentId) {
    try {
      tokenURI = await client.readContract({
        address: registry, abi: ERC8004_ABI, functionName: 'tokenURI', args: [BigInt(agentId)],
      });
    } catch {
      // tokenURI might not be set
    }
  }

  // Step 4: Get reputation from ReputationRegistry
  let reputationScore: number | null = null;
  if (agentId) {
    try {
      const rep = await client.readContract({
        address: REP_REGISTRY as Address,
        abi: REP_REGISTRY_ABI,
        functionName: 'reputationOf',
        args: [BigInt(agentId)],
      });
      reputationScore = Number(rep);
    } catch {
      // Reputation might not exist for this agent
    }
  }

  const result: ERC8004Data = {
    registered: true,
    agentId: agentId || 'unknown',
    tokenURI,
    reputationScore,
    available: true,
  };
  // Without the id the answer is incomplete, and the index may know it in a minute.
  if (agentId) setCache(cacheKey, result);
  return result;
}
