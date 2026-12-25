// A wallet that could not be read (docs/invariants/wallet-history-read.md).
//
// A failed read must not become a finding: "no transactions" is a statement about
// the wallet, and a score made from it is one we sold. So the readers throw, and
// the caller gets a 503 instead of a score.
import type { Context } from 'hono';
import { internalError, logInternal } from './internal-error.js';

/** `reference` is the id under which the log has the reason. */
export class WalletUnavailable extends Error {
  constructor(what: string, readonly reference: string) {
    super(`${what} not readable, reference ${reference}`);
    this.name = 'WalletUnavailable';
  }
}

/** Runs one read. Whatever it throws goes to the log and means that the wallet is not known. */
export async function reading<T>(what: string, read: () => Promise<T>): Promise<T> {
  try {
    return await read();
  } catch (err) {
    throw new WalletUnavailable(what, logInternal(`wallet read, ${what}`, err));
  }
}

/** The 503. `charged` only where a payment was presented and refused. */
export function walletUnavailable(c: Context, err: WalletUnavailable, refusedPayment = false) {
  c.header('Retry-After', '60');
  if (refusedPayment) c.header('X-MolTrust-Charged', 'no; reason=wallet_data_unavailable');
  return c.json({
    error: 'wallet_data_unavailable',
    message: 'The history or the balances of this wallet could not be read from Base right now, so there is no score '
      + `and no finding about it.${refusedPayment ? ' Nothing was charged for this request; the same payment can be sent again.' : ''}`
      + ` Try again later. Reference: ${err.reference}`,
    ...(refusedPayment ? { charged: false } : {}),
  }, 503);
}

/** app.onError: the one place where an error of a handler becomes an answer. */
export function answerError(err: Error, c: Context) {
  return err instanceof WalletUnavailable
    ? walletUnavailable(c, err)
    : internalError(c, `${c.req.method} ${c.req.path}`, err);
}
