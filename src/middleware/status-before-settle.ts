// The position in the status list is reserved before the payment is settled
// (docs/invariants/credential-names-status.md).
//
// Without a position no credential is signed. The paid issuance routes settle
// before their handler runs, so a reservation that fails there would cost the
// buyer the price of a 503. x402 runs this between the check of the payment and
// its settlement, after everything else that can still refuse the request.
import type { MiddlewareHandler } from 'hono';
import { assessmentAddress } from '../lib/assessment-request.js';
import { Unavailable } from '../lib/internal-error.js';
import { reserveStatus, type StatusEntry } from '../services/credential-status.js';
import { walletDid } from '../services/credential.js';
import { ISSUANCE_SUBJECT_FIELD } from './issuance-proof.js';
import { matchPriceKey, normalizePath } from './x402-prices.js';

declare module 'hono' {
  interface ContextVariableMap {
    /** The `credentialStatus` of the credential a paid request bought. */
    credential_status: StatusEntry[];
  }
}

type Subject = (body: any) => string | null;
const field = (path: keyof typeof ISSUANCE_SUBJECT_FIELD): Subject => (body) => body?.[ISSUANCE_SUBJECT_FIELD[path]] ?? null;

/** Price key of an issuance route → type of the credential, and whom it is issued to. */
export const RESERVED_BEFORE_SETTLE: Readonly<Record<string, { type: string; subject: Subject }>> = {
  'POST /vc/skill/issue': { type: 'VerifiedSkillCredential', subject: field('/vc/skill/issue') },
  'POST /vc/prediction/issue': { type: 'PredictionTrackCredential', subject: field('/vc/prediction/issue') },
  'POST /vc/buyer-agent/issue': { type: 'BuyerAgentCredential', subject: field('/vc/buyer-agent/issue') },
  'POST /vc/travel-agent/issue': { type: 'TravelAgentCredential', subject: field('/vc/travel-agent/issue') },
  'POST /api/credential/issue': {
    type: 'AgentTrustCredential',
    subject: (body) => {
      const address = assessmentAddress(body);
      return address && walletDid(address);
    },
  },
};

/** Runs directly in front of x402: what the middlewares before it registered comes first. */
export function statusBeforeSettle(): MiddlewareHandler {
  return async (c, next) => {
    let path: string;
    try {
      path = normalizePath(new URL(c.req.url).pathname);
    } catch {
      return next(); // x402 answers 400
    }
    const issued = RESERVED_BEFORE_SETTLE[matchPriceKey(c.req.method, path) ?? ''];
    if (issued) {
      const earlier = c.get('x402_before_settle');
      c.set('x402_before_settle', async () => {
        const refused = await earlier?.();
        if (refused) return refused;
        const subject = issued.subject(await c.req.json().catch(() => null));
        if (!subject) return null; // the handler refuses it
        try {
          c.set('credential_status', await reserveStatus(subject, issued.type));
          return null;
        } catch (err) {
          if (err instanceof Unavailable) {
            c.header('Retry-After', '60');
            c.header('X-MolTrust-Charged', `no; reason=${err.code}`);
            return c.json({
              error: err.code,
              message: `${err.message} Nothing was charged; the same payment can be sent again. Reference: ${err.reference}`,
              charged: false,
            }, 503);
          }
          throw err;
        }
      });
    }
    return next();
  };
}
