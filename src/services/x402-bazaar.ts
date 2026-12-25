// The `bazaar` extension: what a facilitator needs to put an endpoint in a catalogue.
//
// Discovery does not happen at the 402. A facilitator catalogues from the
// PaymentPayload it receives at /settle, so an endpoint nobody has ever paid
// for never appears — and an endpoint whose challenge carries no extension
// cannot appear even after it has been paid for. Both halves are wired: the
// challenge advertises it, the settlement registers it.
//
// The spec expects the *client* to echo the extension from the challenge into
// its payload. MoltGuard does not rely on that. x402-verify normalises the
// payload rather than forwarding what the caller sent, and the extension is
// rebuilt here on the way out — a client cannot decide what our catalogue entry
// says, and a client that never read the extension still registers us.
//
// Spec: https://github.com/x402-foundation/x402/blob/main/specs/extensions/bazaar.md

import { STATUS_CONTEXT } from './credential-status.js';
import { radarExampleId } from '../lib/radar-markets.js';
import { matchPriceKey } from '../middleware/x402-prices.js';

// Example values a catalogue shows and a buyer copies (X402-FIX, 2026-12-01).
// Until then every example read "0x…", and over 150 callers sent that text as
// it stood. Each value below returns a real answer:
// - EXAMPLE_WALLET: the MolTrust test wallet, documented as such in
//   moltrust-api (app/own_addresses.py). Not a productive or legacy address.
// - EXAMPLE_MARKET_ID: Polymarket Gamma id of "Venezuela election scheduled by
//   December 31, 2026?", active, end date 2027-01-01.
// - EXAMPLE_CONDITION_ID: the condition id of the same market. /radar/market
//   sells only the open markets in radar_store.json, so its example is read
//   from there and this id stands in only when the store lists none.
export const EXAMPLE_WALLET = '0xd8f5bB747f7459BF3e1cc1aD041E2cA57B946C38';
export const EXAMPLE_MARKET_ID = '1301552';
export const EXAMPLE_CONDITION_ID = '0xc781e58a292d54eea740c30117a52fc6382d0aa282f286997032e7f4b6862ccd';
// GUARD-EXAMPLE (2026-12-12): the POST bodies and output examples still read
// "0x…", "did:base:0x…", "sha256:…" and "eyJ…", and catalogues copy them as
// they stand. Every address in an example now comes from EXAMPLE_WALLET; a
// value we cannot show for real reads 'string', as elsewhere in this table.
export const EXAMPLE_DID = `did:base:${EXAMPLE_WALLET}`;

/** Prefix the router is mounted behind. `resource.url` and `routeTemplate` both carry it. */
export const GUARD_PREFIX = '/guard';

// Service metadata rides on the top-level `resource` object. The spec caps
// serviceName and each tag at 32 printable-ASCII characters and allows at most
// five tags; these are inside that.
export const SERVICE_NAME = 'MoltGuard';
export const SERVICE_TAGS = ['agent-trust', 'risk-scoring', 'credentials', 'erc-8004'] as const;
export const SERVICE_ICON_URL = 'https://moltrust.ch/favicon-32x32.png';

/**
 * What a priced endpoint says about itself when the table has no sentence for
 * it. The description a facilitator shows must not be built from the request,
 * because the request carries the caller's address and the catalogue is public.
 */
export const SERVICE_DESCRIPTION =
  'Pre-transaction identity and authorization checks for AI agents, paid per call in USDC on Base.';

/**
 * Per-endpoint override of the service metadata on `resource`. An endpoint that
 * is its own product (MolCheck) is named as such in a catalogue instead of
 * under the MoltGuard umbrella. Same spec bounds as the defaults: name and each
 * tag at most 32 printable-ASCII characters, at most five tags.
 */
type ServiceMeta = { serviceName?: string; tags?: readonly string[] };

export const MOLCHECK_SERVICE_NAME = 'MolCheck';
export const MOLCHECK_TAGS = ['authorization', 'mandate-check', 'agent-trust', 'receipts', 'payments'] as const;
export const MOLCHECK_DESCRIPTION =
  'MolCheck checks one proposed agent action, such as a payment, against the mandate its principal '
  + 'granted and returns PERMIT, DENY or PENDING with a MolCheck record: digests of mandate, '
  + 'transaction and action plus a sha256 core_digest that anyone holding the same inputs can '
  + 'recompute offline. Meant for the step before an agent executes an action. Fail-closed: a '
  + 'missing or malformed mandate yields DENY.';

/**
 * Public conformance vector aae-enforce-vector-01 with the payee written as a
 * DID instead of a 20-byte address (a catalogue entry carries no addresses
 * outside asset and payTo). Expected: PERMIT, core_digest as in the output
 * example, measured against the live check on 2026-11-25.
 */
export const MOLCHECK_EXAMPLE_BODY: Record<string, unknown> = {
  mandate: {
    mandate_version: '1.0',
    grants: [
      {
        action_binding: 'sha256:8c2938c57c38e44ed13ce9aef8a741bfc6e636fc60857c05c483078aa26cfb76',
        type_fields: ['verb', 'asset', 'chain'],
        constraints: [
          { field: 'to', type: 'exact', value: 'did:web:merchant.example' },
          { field: 'amount', type: 'range', lo: 0, hi: 1000 },
        ],
        disposition: 'allow',
      },
    ],
  },
  transaction: {
    action: { verb: 'transfer', asset: 'USDC', chain: 'base' },
    to: 'did:web:merchant.example',
    amount: 500,
    region: 'CH',
  },
};

type QueryEndpoint = ServiceMeta & {
  method: 'GET';
  description: string;
  /** `:param` form, including the mount prefix. Absent for a static path. */
  routeTemplate?: string;
  /**
   * What the catalogue shows for the path parameters. Our own example, never
   * the values of the request that happened to settle: those are the caller's
   * own address, and the catalogue is public.
   */
  pathParamExample?: Record<string, string>;
  output?: { type: string; example?: unknown };
};

type BodyEndpoint = ServiceMeta & {
  method: 'POST';
  description: string;
  bodyType: 'json';
  body: Record<string, unknown>;
  output?: { type: string; example?: unknown };
};

export type BazaarEndpoint = QueryEndpoint | BodyEndpoint;

/** The two parts of `proof` nobody can copy, each with where it comes from. */
const EXAMPLE_PROOF = { nonce: 'hex nonce from GET /vc/challenge', signatureB64url: 'base64url Ed25519 signature' };

/**
 * The answer of an issuance route, which is the credential itself. An object
 * left empty is not spelled out: the whole 402 has to fit into its header
 * (x402-header-budget.test.ts). Compared with the handlers in
 * src/invariants/issuance-examples.test.ts.
 */
function issuedCredential(of: { context: string; type: string[]; issuerName?: string; validDays: number }) {
  const issued = '2026-12-25T00:00:00.000Z';
  return {
    '@context': ['https://www.w3.org/2018/credentials/v1', of.context, STATUS_CONTEXT],
    type: ['VerifiableCredential', ...of.type],
    issuer: { id: 'did:web:moltrust.ch', name: of.issuerName ?? 'MolTrust' },
    issuanceDate: issued,
    expirationDate: new Date(Date.parse(issued) + of.validDays * 86_400_000).toISOString(),
    credentialSubject: {},
    credentialStatus: [{}, {}],
    proof: {
      type: 'JsonWebSignature2020', created: issued, verificationMethod: 'string',
      proofPurpose: 'assertionMethod', jws: 'string',
    },
  };
}

/**
 * One entry per priced endpoint, keyed exactly like X402_PRICES.
 *
 * The two tables are asserted 1:1 in the tests. A price without an entry is an
 * endpoint that charges and cannot be found; an entry without a price is a
 * catalogue listing for something we do not sell.
 *
 * Bodies and outputs name the fields the handlers actually read and return, not
 * an idealised contract — a discovery example that does not work is worse than
 * none, because the agent that follows it blames its own request.
 */
export const BAZAAR_ENDPOINTS: Record<string, BazaarEndpoint> = {
  'GET /api/agent/score': {
    method: 'GET',
    description: 'Wallet risk score 0-100 with component breakdown for an EVM address.',
    routeTemplate: `${GUARD_PREFIX}/api/agent/score/:address`,
    pathParamExample: { address: EXAMPLE_WALLET },
    output: {
      type: 'json',
      example: { wallet: EXAMPLE_WALLET, score: 72, breakdown: {}, _meta: {} },
    },
  },
  'GET /api/agent/detail': {
    method: 'GET',
    description:
      'Full agent report: risk score, on-chain wallet history, USDC balance and ERC-8004 registry data.',
    routeTemplate: `${GUARD_PREFIX}/api/agent/detail/:address`,
    pathParamExample: { address: EXAMPLE_WALLET },
    output: {
      type: 'json',
      example: {
        wallet: EXAMPLE_WALLET, score: 72, breakdown: {}, walletData: {},
        usdcBalance: '0', erc8004: {}, moltrust: {}, _meta: {},
      },
    },
  },
  'GET /api/sybil/scan': {
    method: 'GET',
    description: 'Sybil-cluster scan for an EVM address: funding ancestry and co-movement signals.',
    routeTemplate: `${GUARD_PREFIX}/api/sybil/scan/:address`,
    pathParamExample: { address: EXAMPLE_WALLET },
    output: {
      type: 'json',
      example: {
        wallet: EXAMPLE_WALLET, sybilCluster: false, walletAge: 412,
        counterparties: 37, fundingSource: null, _meta: {},
      },
    },
  },
  'GET /api/market/check': {
    method: 'GET',
    description: 'Integrity check for one Polymarket market: wallet concentration and anomaly flags.',
    routeTemplate: `${GUARD_PREFIX}/api/market/check/:marketId`,
    pathParamExample: { marketId: EXAMPLE_MARKET_ID },
    output: {
      type: 'json',
      // This example advertised `integrityScore: 84`, `spreadPct: 1.2` and
      // `oracleVerified: true`. The route returns none of the three. The last
      // one is the reason this is a defect and not a typo: `oracleVerified`
      // claims a check against an oracle, it was published in the x402 manifest
      // where a buyer reads it before paying, and nothing behind the endpoint
      // ever performed one. The shape below is what checkMarketIntegrity()
      // actually returns.
      example: {
        marketId: EXAMPLE_MARKET_ID, marketQuestion: 'string', slug: 'string',
        anomalyScore: 23, riskTier: 'low',
        signals: {
          volumeSpike: false, volumeChange24h: 0,
          walletConcentration: null, newWalletInflux: null, priceVolumeDiv: false,
        },
        assessment: 'string', _meta: {},
      },
    },
  },
  'GET /prediction/integrity': {
    method: 'GET',
    description:
      'Prediction-market integrity for one market: verified-wallet share, average track record and a herding indicator.',
    routeTemplate: `${GUARD_PREFIX}/prediction/integrity/:market_id`,
    pathParamExample: { market_id: EXAMPLE_CONDITION_ID },
    output: {
      type: 'json',
      example: {
        marketId: EXAMPLE_CONDITION_ID, trackedWallets: 20, verifiedWallets: 7, averagePredictionScore: 61,
        positionBreakdown: { yes: 12, no: 8 }, herdingDetected: false, topParticipants: [],
      },
    },
  },
  // Read anew each time: a market leaves the store when it closes, and the
  // route answers 404 for it from then on (docs/invariants/market-id-schema.md).
  get 'GET /radar/market'(): BazaarEndpoint {
    const id = radarExampleId() ?? EXAMPLE_CONDITION_ID;
    return {
      method: 'GET',
      description:
        'MoltRadar operator view of one market: identified wallets, distinct operators and concentration.',
      routeTemplate: `${GUARD_PREFIX}/radar/market/:id`,
      pathParamExample: { id },
      output: {
        type: 'json',
        example: {
          conditionId: id,
          question: 'string',
          identifiedWallets: 0,
          distinctOperators: 0,
          concentration: 0,
          operators: [],
        },
      },
    };
  },
  'POST /api/credential/issue': {
    method: 'POST',
    description: 'Issue a signed MoltGuard trust credential (JWS, EdDSA) for an EVM address.',
    bodyType: 'json',
    body: { address: EXAMPLE_WALLET },
    output: {
      type: 'json',
      example: issuedCredential({
        context: 'https://moltrust.ch/credentials/v1', type: ['AgentTrustCredential'],
        issuerName: 'MoltGuard by MolTrust', validDays: 7,
      }),
    },
  },
  'POST /api/molcheck/check': {
    method: 'POST',
    serviceName: MOLCHECK_SERVICE_NAME,
    tags: [...MOLCHECK_TAGS],
    description: MOLCHECK_DESCRIPTION,
    bodyType: 'json',
    // A complete, working request: the example a catalogue shows is the one a
    // buyer copies, so it has to produce a real verdict. See
    // MOLCHECK_EXAMPLE_BODY for where it comes from and what it returns.
    body: MOLCHECK_EXAMPLE_BODY,
    output: {
      type: 'json',
      example: {
        verdict: 'PERMIT',
        reason: 'grant[0] matched, all constraints hold, disposition=allow',
        grant_index: 0,
        trace: [],
        record: {
          core: {
            enforce_version: '3.0',
            mandate_digest: 'string',
            transaction_digest: 'string',
            action_digest: 'string',
            verdict: 'PERMIT',
            grant_index: 0,
            trace: [],
            prev_core_digest: null,
          },
          core_digest: 'sha256:4ccf0b60c97808d2b2fca2b9d24ab62b9d38882643ed497f82148bd2da6a4be2',
        },
      },
    },
  },
  'POST /vc/skill/issue': {
    method: 'POST',
    description:
      'Audit an agent skill from its repository and issue a W3C Verifiable Credential over the result. Blocked on a hard fail or a score below 70. '
      + 'Requires proof of possession of authorDID (GET /vc/challenge?did=<authorDID>, signed as it says), '
      + 'and authorDID must be the author: in the SKILL.md frontmatter. Otherwise refused before the payment settles.',
    bodyType: 'json',
    body: {
      authorDID: EXAMPLE_DID,
      repositoryUrl: 'https://github.com/owner/repo',
      // Not EXAMPLE_PROOF: the description says where both come from, and this
      // 402 is the one closest to the header budget.
      proof: { nonce: 'string', signatureB64url: 'string' },
    },
    output: {
      type: 'json',
      example: {
        ...issuedCredential({
          context: 'https://moltrust.ch/schemas/skill/v1', type: ['VerifiedSkillCredential'], validDays: 90,
        }),
        anchor: {},
      },
    },
  },
  'POST /vc/prediction/issue': {
    method: 'POST',
    description:
      'Issue a W3C Verifiable Credential over a wallet prediction track record, to the DID in the body. Requires proof of possession of it '
      + '(GET /vc/challenge?did=<did>, signed as it says, proof: { nonce, signatureB64url }) and walletSignature: personal_sign by the wallet '
      + 'over "MolTrust prediction wallet v1\\naction: issue\\naddress: <address lowercase>\\ndid: <did>\\nnonce: <nonce>". Otherwise refused before the payment settles.',
    bodyType: 'json',
    body: {
      address: EXAMPLE_WALLET,
      did: EXAMPLE_DID,
      proof: EXAMPLE_PROOF,
      walletSignature: 'EIP-191 signature by the wallet, 65 bytes hex',
    },
    output: {
      type: 'json',
      example: {
        credential: {
          '@context': ['https://www.w3.org/2018/credentials/v1', STATUS_CONTEXT],
          type: ['VerifiableCredential', 'PredictionTrackCredential'],
          issuer: 'did:web:moltrust.ch',
          issuanceDate: '2026-12-24T00:00:00.000Z',
          expirationDate: '2027-03-24T00:00:00.000Z',
          credentialSubject: {},
          credentialStatus: [{}, {}],
        },
        jws: 'string',
      },
    },
  },
  'POST /vc/buyer-agent/issue': {
    method: 'POST',
    description:
      'Issue a buyer-agent authorization credential: spend limit, validity, merchant and category bounds.',
    bodyType: 'json',
    body: {
      agentDID: EXAMPLE_DID,
      humanDID: 'did:web:example.com',
      spendLimit: 300,
      currency: 'USDC',
      validDays: 7,
      proof: EXAMPLE_PROOF,
    },
    output: {
      type: 'json',
      example: issuedCredential({
        context: 'https://moltrust.ch/schemas/shopping/v1', type: ['BuyerAgentCredential'], validDays: 7,
      }),
    },
  },
  'POST /vc/travel-agent/issue': {
    method: 'POST',
    description:
      'Issue a travel-agent authorization credential: spend limit, cabin and destination bounds, delegation chain.',
    bodyType: 'json',
    body: {
      agentDID: EXAMPLE_DID,
      principalDID: 'did:web:example.com',
      spendLimit: 5000,
      currency: 'USDC',
      validDays: 30,
      travelers: [{ name: 'string', type: 'adult' }],
      proof: EXAMPLE_PROOF,
    },
    output: {
      type: 'json',
      example: {
        ...issuedCredential({
          context: 'https://moltrust.ch/schemas/travel/v1',
          type: ['AuthorizedAgentCredential', 'TravelAgentCredential'], validDays: 30,
        }),
        authorizationEnvelope: {},
      },
    },
  },
};

/**
 * The facilitator validates `info` against this before cataloguing, so it has to
 * be a schema and not a gesture. Draft 2020-12, `input` required, `type` pinned
 * to the literal the discriminator expects, and `method` narrowed to the
 * operation class — a GET entry that claims POST is the exact confusion the
 * discriminator exists to prevent.
 */
function schemaFor(method: 'GET' | 'POST') {
  const input: Record<string, unknown> =
    method === 'GET'
      ? {
          type: 'object',
          properties: {
            type: { type: 'string', const: 'http' },
            method: { type: 'string', enum: ['GET', 'HEAD', 'DELETE'] },
            pathParams: { type: 'object' },
            queryParams: { type: 'object' },
            headers: { type: 'object' },
          },
          required: ['type', 'method'],
        }
      : {
          type: 'object',
          properties: {
            type: { type: 'string', const: 'http' },
            method: { type: 'string', enum: ['POST', 'PUT', 'PATCH'] },
            // No queryParams and headers, which no entry has: the longest of
            // these 402s fill their header (x402-header-budget.test.ts).
            bodyType: { type: 'string', enum: ['json', 'form-data', 'text'] },
            body: {},
          },
          required: ['type', 'method', 'bodyType', 'body'],
        };

  return {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    type: 'object',
    properties: {
      input,
      output: {
        type: 'object',
        properties: {
          type: { type: 'string' },
          example: {},
        },
        required: ['type'],
      },
    },
    required: ['input'],
  };
}

// The rules the facilitator applies before using routeTemplate as a catalogue
// key. Applied here too: a template that would be discarded there should never
// have left this process, and the test that pins these is the only thing
// standing between a renamed route and a silently uncatalogued endpoint.
const ROUTE_TEMPLATE_CHARS = /^\/[a-zA-Z0-9_/:.\-~%]+$/;

export function isValidRouteTemplate(tpl: string): boolean {
  if (typeof tpl !== 'string' || tpl.length === 0) return false;
  if (!tpl.startsWith('/')) return false;
  if (!ROUTE_TEMPLATE_CHARS.test(tpl)) return false;
  // Percent-encoding is decoded before the traversal and scheme checks, or
  // `%2e%2e` walks straight past a literal `..` test.
  let decoded = tpl;
  try {
    decoded = decodeURIComponent(tpl);
  } catch {
    return false;
  }
  if (decoded.includes('..')) return false;
  if (decoded.includes('://')) return false;
  return true;
}

/**
 * Concrete parameter values for this request, read off the path the template
 * describes.
 *
 * Returns null when the path does not fit the template — that means the route
 * table and this table have drifted, and a wrong `pathParams` is worse than
 * none, so the caller omits the field rather than guessing.
 */
export function extractPathParams(
  routeTemplate: string,
  requestPath: string,
): Record<string, string> | null {
  const tplParts = routeTemplate.slice(GUARD_PREFIX.length).split('/').filter(Boolean);
  const pathParts = requestPath.split('/').filter(Boolean);
  if (tplParts.length !== pathParts.length) return null;

  const params: Record<string, string> = {};
  for (let i = 0; i < tplParts.length; i++) {
    const t = tplParts[i];
    if (t.startsWith(':')) {
      params[t.slice(1)] = pathParts[i];
    } else if (t !== pathParts[i]) {
      return null;
    }
  }
  return Object.keys(params).length > 0 ? params : null;
}

export interface BazaarExtension {
  info: {
    input: Record<string, unknown>;
    output?: { type: string; example?: unknown };
  };
  schema: Record<string, unknown>;
  routeTemplate?: string;
}

/**
 * Build the extension for one priced request, or null when the endpoint has no
 * catalogue entry.
 *
 * Null is not a failure the caller has to handle loudly: a free endpoint never
 * reaches a 402 and never settles, so there is nothing to catalogue.
 */
export function bazaarEntryFor(method: string, path: string): BazaarEndpoint | undefined {
  const key = matchPriceKey(method, path);
  return key ? BAZAAR_ENDPOINTS[key] : undefined;
}

/**
 * A path with every 20-byte hex address replaced by a placeholder, for the one
 * case the table cannot answer: a priced path with no catalogue entry. Narrow
 * on purpose — it masks an address, it does not pretty-print a URL.
 */
export function maskAddresses(path: string): string {
  return path.replace(/0x[0-9a-fA-F]{40}/g, '0x…');
}

export function buildBazaarExtension(
  method: string,
  path: string,
): BazaarExtension | null {
  const entry = bazaarEntryFor(method, path);
  if (!entry) return null;

  const input: Record<string, unknown> = { type: 'http', method: entry.method };
  let routeTemplate: string | undefined;

  if (entry.method === 'GET') {
    if (entry.routeTemplate && isValidRouteTemplate(entry.routeTemplate)) {
      routeTemplate = entry.routeTemplate;
      // The request path is still matched against the template, because a
      // mismatch means the two tables have drifted and the field is then
      // omitted rather than guessed. The extracted values are discarded: what
      // goes into the catalogue is the table's example, never the address of
      // whoever happened to pay first. Until 2026-10-05 it was that address,
      // and ours sat in the public entry for twelve days.
      if (extractPathParams(entry.routeTemplate, path) && entry.pathParamExample) {
        input.pathParams = { ...entry.pathParamExample };
      }
    }
  } else {
    input.bodyType = entry.bodyType;
    input.body = entry.body;
  }

  const ext: BazaarExtension = {
    info: { input, ...(entry.output ? { output: entry.output } : {}) },
    schema: schemaFor(entry.method) as Record<string, unknown>,
  };
  if (routeTemplate) ext.routeTemplate = routeTemplate;
  return ext;
}

/** `extensions` for a PaymentRequired / PaymentPayload, or undefined if nothing to say. */
export function buildExtensions(
  method: string,
  path: string,
): { bazaar: BazaarExtension } | undefined {
  const bazaar = buildBazaarExtension(method, path);
  return bazaar ? { bazaar } : undefined;
}
