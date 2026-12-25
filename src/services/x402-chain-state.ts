// What Base says about an EIP-3009 authorization, asked when the facilitator does
// not say (docs/invariants/settlement-outcome-unknown.md).
import { parseAbi, parseAbiItem, type Address, type Hash, type PublicClient } from 'viem';
import { CONFIG } from '../config.js';
import { logInternal } from '../lib/internal-error.js';

const STATE_ABI = parseAbi(['function authorizationState(address authorizer, bytes32 nonce) view returns (bool)']);
const USED = parseAbiItem('event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce)');

/** Blocks per eth_getLogs call. The payment poller of moltrust-api asks the same node for as many. */
const CHUNK_BLOCKS = 2_000n;
/** Calls per search. At five blocks a second they cover 80 minutes. */
const MAX_CHUNKS = 12;
/**
 * How long before the last submission the search starts. An earlier submission can
 * have gone through while our node lagged behind. As far back as a direct transfer
 * may lie (TRANSFER_MAX_AGE_SECONDS).
 */
const LOOK_BACK_SECONDS = 600;

type Client = Pick<PublicClient, 'readContract' | 'getLogs'> & {
  // Written out: the block type of viem differs from chain to chain.
  getBlock: (which: { blockNumber: bigint } | { blockTag: 'latest' }) => Promise<{ number: bigint | null; timestamp: bigint }>;
};

/** Has this nonce been used on the chain? Null when the chain cannot be read. */
export async function authorizationUsed(client: Client, payer: string, nonce: string): Promise<boolean | null> {
  try {
    return await client.readContract({
      address: CONFIG.usdc.address as Address,
      abi: STATE_ABI,
      functionName: 'authorizationState',
      args: [payer as Address, nonce as Hash],
    });
  } catch (err) {
    logInternal('x402 authorizationState', err);
    return null;
  }
}

/** The first block at or after `time` (unix seconds), by bisection. */
async function blockAt(client: Client, time: number, head: { number: bigint; timestamp: bigint }): Promise<bigint> {
  let high = head.number;
  // Base makes about five blocks a second; twenty leaves room.
  let low = high - BigInt(Math.max(0, Number(head.timestamp) - time)) * 20n;
  if (low < 0n) low = 0n;
  while (low < high) {
    const middle = (low + high) / 2n;
    const block = await client.getBlock({ blockNumber: middle });
    if (Number(block.timestamp) < time) low = middle + 1n;
    else high = middle;
  }
  return low;
}

/**
 * The transaction that used this nonce, searched around the time it was handed to
 * the facilitator. Null when it is not found or the chain cannot be read. An
 * authorization that was used long before we submitted it is not found.
 */
export async function settlementOf(
  client: Client, payer: string, nonce: string, submittedAt: number,
): Promise<string | null> {
  try {
    const head = await client.getBlock({ blockTag: 'latest' });
    let from = await blockAt(client, submittedAt - LOOK_BACK_SECONDS, { number: head.number!, timestamp: head.timestamp });
    for (let i = 0; i < MAX_CHUNKS && from <= head.number!; i += 1) {
      const to = from + CHUNK_BLOCKS - 1n;
      const logs = await client.getLogs({
        address: CONFIG.usdc.address as Address,
        event: USED,
        args: { authorizer: payer as Address, nonce: nonce as Hash },
        fromBlock: from,
        toBlock: to < head.number! ? to : head.number!,
      });
      if (logs.length > 0) return logs[0].transactionHash!.toLowerCase();
      from = to + 1n;
    }
  } catch (err) {
    logInternal('x402 settlement search', err);
  }
  return null;
}
