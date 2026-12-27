// The wallet is read before the payment for it is settled
// (docs/invariants/wallet-history-read.md).
//
// These routes settle before their handler runs. Read in the handler, a wallet that
// nobody can read costs the buyer the price of a 503. So x402 runs the read between
// the check of the payment and its settlement, and the handler answers with what was
// read here. GET /api/agent/score needs none of this: it settles after its answer.
import type { Context, MiddlewareHandler } from 'hono';
import type { Address } from 'viem';
import { assessmentAddress } from '../lib/assessment-request.js';
import { WalletUnavailable, walletUnavailable } from '../lib/wallet-unavailable.js';
import { readAgent } from '../services/agent-reading.js';
import { calculateAgentScore, type AgentScore } from '../services/scoring.js';
import { sybilScan, type SybilReport } from '../services/sybil.js';
import { matchPriceKey, normalizePath } from './x402-prices.js';

type WalletReading = { agent?: Awaited<ReturnType<typeof readAgent>>; sybil?: SybilReport; score?: AgentScore };

declare module 'hono' {
  interface ContextVariableMap {
    /** What a paid request bought, read before its payment was settled. */
    wallet_reading: WalletReading;
  }
}

const inPath = async (_c: Context, path: string) => path.slice(path.lastIndexOf('/') + 1) as Address;

/** Price key of a route that settles first and rates a wallet → which wallet, and how it is read. */
export const WALLET_READS: Readonly<Record<string, {
  address: (c: Context, path: string) => Promise<Address | null>;
  read: (address: Address) => Promise<WalletReading>;
}>> = {
  'GET /api/agent/detail': { address: inPath, read: async (a) => ({ agent: await readAgent(a) }) },
  'GET /api/sybil/scan': { address: inPath, read: async (a) => ({ sybil: await sybilScan(a) }) },
  'POST /api/credential/issue': {
    address: async (c) => assessmentAddress(await c.req.json().catch(() => null)),
    read: async (a) => ({ score: await calculateAgentScore(a) }),
  },
};

/** Runs in front of x402, which has checked the address by the time it calls this back. */
export function walletBeforeSettle(): MiddlewareHandler {
  return async (c, next) => {
    let path: string;
    try {
      path = normalizePath(new URL(c.req.url).pathname);
    } catch {
      return next(); // x402 answers 400
    }
    const wallet = WALLET_READS[matchPriceKey(c.req.method, path) ?? ''];
    if (wallet) {
      c.set('x402_before_settle', async () => {
        const address = await wallet.address(c, path);
        if (!address) return null; // the handler refuses it
        try {
          c.set('wallet_reading', await wallet.read(address));
          return null;
        } catch (err) {
          if (err instanceof WalletUnavailable) return walletUnavailable(c, err, true);
          throw err;
        }
      });
    }
    return next();
  };
}
