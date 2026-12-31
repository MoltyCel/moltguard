// MoltGuard OpenAPI 3.1 specification — hand-curated source of truth.
// Discovery surface for /guard/* — consumed by agents, KIs, devs via /openapi.json.
//
// See: MoltyCel/moltrust-api docs/specs/2026-05-20_moltguard-discovery-SPEC.md
// Generator-Choice: Phase 1 §9.1 → Variante III (hand-curated TS module).
// Upgrade-Pfad: MoltGuard Validation Hardening (BACKLOG, post-P2) wechselt
// auf Zod + @hono/zod-openapi, ersetzt diese Datei durch Codegen.

import type { OpenAPIV3_1 } from 'openapi-types';
import { signingKid } from '../crypto/credential-keys.js';
import { AUTHENTICATION, HOLDER_PROOF_FORMAT, howToSign, MOLTRUST_AUDIENCE, NONCE_ONLY_UNTIL } from '../lib/holder-proof.js';
import { AGENT_CREDENTIAL_RANGES } from '../lib/request-values.js';

// Of every route that rates a wallet (docs/invariants/wallet-history-read.md).
const WALLET_UNAVAILABLE = {
  description: 'wallet_data_unavailable: the history or the balances of the wallet could not be read from Base, so there is '
    + 'no score and no finding. Not charged; a payment presented with the request can be sent again',
};

type Schemas = Record<string, OpenAPIV3_1.SchemaObject | OpenAPIV3_1.ReferenceObject>;

// An object of an answer that always has every one of these fields.
const allOfThem = (properties: Schemas): OpenAPIV3_1.SchemaObject =>
  ({ type: 'object', required: Object.keys(properties), properties });

// An issued credential. The routes differ in the subject and in what stands `beside` the credential.
const issuedCredential = (description: string, subject: Schemas, beside: Schemas = {}): OpenAPIV3_1.SchemaObject => ({
  description,
  ...allOfThem({
    '@context': { type: 'array', items: { type: 'string' } },
    type: { type: 'array', items: { type: 'string' } },
    issuer: allOfThem({ id: { type: 'string', enum: ['did:web:moltrust.ch'] }, name: { type: 'string' } }),
    issuanceDate: { type: 'string', format: 'date-time' },
    expirationDate: { type: 'string', format: 'date-time' },
    credentialSubject: allOfThem(subject),
    credentialStatus: { type: 'array', items: { '$ref': '#/components/schemas/CredentialStatusEntry' }, description: 'Place of the credential in the published status lists, one entry per purpose' },
    proof: allOfThem({
      type: { type: 'string', enum: ['JsonWebSignature2020'] },
      created: { type: 'string', format: 'date-time' },
      verificationMethod: { type: 'string', description: 'Key id of the signature' },
      proofPurpose: { type: 'string', enum: ['assertionMethod'] },
      jws: { type: 'string', description: 'JWS (EdDSA). Its payload names the subject DID as sub and holds credentialSubject as vc and credentialStatus' },
    }),
    ...beside,
  }),
});

const ENVELOPE: OpenAPIV3_1.SchemaObject = {
  type: 'object', additionalProperties: true, description: 'Agent Authorization Envelope: mandate, constraints, validity',
};
// In a request: folded into the envelope we sign.
const NARROWING_ENVELOPE: OpenAPIV3_1.SchemaObject = {
  type: 'object', additionalProperties: true,
  description: 'Agent Authorization Envelope that narrows the one MoltGuard signs. One that asks for more is refused with 400 envelope_refused',
};
// What the credential knows about the principal its request names.
const PRINCIPAL_VERIFICATION = allOfThem({
  verified: { type: 'boolean' }, method: { type: ['string', 'null'] }, note: { type: 'string' },
});
const TRUST_LEVEL = { type: 'string' as const, enum: ['basic', 'verified', 'premium'] };
const textsOrNull = (description?: string): OpenAPIV3_1.SchemaObject =>
  ({ type: ['array', 'null'], items: { type: 'string' }, ...(description ? { description } : {}) });

// A whole number of a buyer or travel agent request, with the bounds the route checks.
const counted = (field: string, byDefault: number): OpenAPIV3_1.SchemaObject => ({
  type: 'integer', minimum: AGENT_CREDENTIAL_RANGES[field].min, maximum: AGENT_CREDENTIAL_RANGES[field].max, default: byDefault,
});

// The refusals a buyer or travel agent request gets for its body and its holder proof.
const AGENT_ISSUE_REFUSALS = {
  '400': { description: 'missing_field, invalid_field, or envelope_refused with the field the authorizationEnvelope widens' },
  '401': { description: 'proof_required: no proof; nonce_only_signature or invalid_signature: the signature is not the one the route asks for' },
  '403': { description: 'did_mismatch: nonce issued for another DID; did_revoked: agentDID has been revoked' },
  '404': { description: 'nonce_not_found; did_not_found: agentDID is not registered; no_public_key: it has no key on record' },
  '409': { description: 'nonce_already_used' },
  '410': { description: 'nonce_expired: get a new nonce' },
  '503': { description: 'holder_binding_unavailable: the proof could not be checked right now; nothing was charged' },
};

export const spec: OpenAPIV3_1.Document = {
  openapi: '3.1.0',
  info: {
    title: 'MoltGuard',
    version: '1.6.0',
    description:
      'Trust & Integrity Service for the x402 Agent Economy. ' +
      'Sub-API of MolTrust Trust Registry (api.moltrust.ch). ' +
      'See also: https://api.moltrust.ch/openapi.json (parent service).',
    contact: { name: 'CryptoKRI GmbH', url: 'https://moltrust.ch' },
    license: {
      name: 'Apache-2.0',
      url: 'https://www.apache.org/licenses/LICENSE-2.0',
    },
  },
  servers: [
    { url: 'https://api.moltrust.ch/guard', description: 'Production' },
  ],
  components: {
    securitySchemes: {
      x402: {
        type: 'apiKey',
        in: 'header',
        name: 'PAYMENT-SIGNATURE',
        description:
          'x402 payment header: base64-encoded JSON PaymentPayload, as any standard x402 client sends it. ' +
          'v2 clients use PAYMENT-SIGNATURE, v1 clients X-PAYMENT; both are accepted. A successful payment ' +
          'is answered with PAYMENT-RESPONSE (v1: X-PAYMENT-RESPONSE) carrying the settlement transaction. ' +
          'See https://x402.org/writing/x402-v2-launch.',
      },
    },
    schemas: {
      Error: {
        type: 'object',
        properties: {
          error: { type: 'string', description: 'Short error code' },
          message: { type: 'string', description: 'Human-readable detail' },
        },
        required: ['error'],
      },
      Health: {
        type: 'object',
        properties: {
          status: { type: 'string', enum: ['ok'] },
          database: {
            type: 'string',
            enum: ['connected', 'unavailable'],
            description: 'Whether the database answered a query within two seconds.',
          },
          timestamp: { type: 'string', format: 'date-time' },
        },
        required: ['status', 'database', 'timestamp'],
      },
      ApiInfo: {
        type: 'object',
        description: 'Self-documentation of MoltGuard service capabilities + pricing.',
        properties: {
          service: { type: 'string', enum: ['MoltGuard'] },
          version: { type: 'string', example: '1.6.0' },
          description: { type: 'string' },
          network: { type: 'string', example: 'eip155:8453' },
          x402_enabled: { type: 'boolean' },
          payment: {
            type: 'object',
            description: 'Present only when x402_enabled=true',
            properties: {
              wallet: { type: 'string', description: 'EOA address receiving x402 payments' },
              network: { type: 'string', example: 'base' },
              chain_id: { type: 'integer', example: 8453 },
              token: { type: 'string', example: 'USDC' },
              token_contract: { type: 'string' },
            },
          },
          endpoints: {
            type: 'object',
            properties: {
              free: { type: 'array', items: { type: 'string' } },
              paid: { type: 'array', items: { type: 'string' } },
            },
          },
          pricing: {
            type: 'object',
            properties: {
              currency: { type: 'string', example: 'USDC' },
              chain: { type: 'string', example: 'Base' },
              protocol: { type: 'string', example: 'x402' },
            },
          },
          credential_issuance: {
            type: 'object',
            description: 'Proof of possession of the subject DID required by every issuance route (since 2026-12-16).',
            additionalProperties: true,
          },
        },
        required: ['service', 'version', 'description', 'network', 'x402_enabled', 'endpoints'],
      },
      TrustProofSummary: {
        type: 'object',
        description: 'Sanitized TrustProof — public metadata only. No raw prompts/outputs/test inputs.',
        properties: {
          id: { type: 'string', description: 'sha256 proofHash from credentialSubject' },
          type: { type: 'array', items: { type: 'string' } },
          issuer: { type: 'string', description: 'DID of the issuer' },
          issuanceDate: { type: 'string', format: 'date-time' },
          expirationDate: { type: 'string', format: 'date-time' },
          credential_type: { type: 'string', enum: ['TrustProof'] },
          vertical: { type: 'string', description: 'Vertical the proof applies to' },
          pass_rate: { type: 'number', description: 'Fraction of tests passed (0..1)' },
          avg_integrity_score: { type: 'number' },
          tests_passed: { type: 'integer' },
          tests_run: { type: 'integer' },
          dimensions: { type: 'array', items: { type: 'string' } },
          anchor_tx: { type: 'string', description: 'On-chain anchor transaction hash' },
          network: { type: 'string', example: 'base' },
          proof: {
            type: 'object',
            properties: {
              type: { type: 'string' },
              created: { type: 'string', format: 'date-time' },
            },
          },
        },
      },
      TrustProofHistoryEntry: {
        type: 'object',
        description: 'Abbreviated TrustProof for history list — even more public-only than the latest.',
        properties: {
          id: { type: 'string' },
          issuanceDate: { type: 'string', format: 'date-time' },
          expirationDate: { type: 'string', format: 'date-time' },
          vertical: { type: 'string' },
          pass_rate: { type: 'number' },
          tests_run: { type: 'integer' },
          anchor_tx: { type: 'string' },
        },
      },
      VerifyHashResponseOk: {
        type: 'object',
        properties: {
          verified: { type: 'boolean', enum: [true] },
          issuanceDate: { type: 'string', format: 'date-time' },
          expirationDate: { type: 'string', format: 'date-time' },
          vertical: { type: 'string' },
          anchor_tx: { type: 'string' },
          network: { type: 'string', example: 'base' },
        },
        required: ['verified'],
      },
      VerifyHashResponseNotFound: {
        type: 'object',
        properties: {
          verified: { type: 'boolean', enum: [false] },
          message: { type: 'string' },
        },
        required: ['verified'],
      },
      ScoreBreakdown: {
        type: 'object',
        description: 'Component breakdown of AgentScore. Sum of components clamped to [0,100].',
        properties: {
          walletAge: { type: 'integer' },
          txCount: { type: 'integer' },
          counterparties: { type: 'integer' },
          usdcBalance: { type: 'integer' },
          erc8004Registration: { type: 'integer' },
          erc8004Reputation: { type: 'integer' },
          sybilPenalty: { type: 'integer', description: 'Negative — penalty for sybil-cluster membership' },
          credentialBonus: { type: 'integer', description: 'Positive — bonus for held VCs' },
        },
      },
      ScoreMeta: {
        type: 'object',
        properties: {
          service: { type: 'string', enum: ['moltguard'] },
          version: { type: 'string' },
          chain: { type: 'string', example: 'base-<block-number>' },
          dataSource: { type: 'string', example: 'ankr+rpc+moltrust' },
          timestamp: { type: 'string', format: 'date-time' },
          pricingTier: { type: 'string', enum: ['paid', 'free-limited', 'sample'] },
          note: { type: 'string' },
        },
      },
      AgentScoreSample: {
        type: 'object',
        description: 'Mock response for /api/agent/sample. Fixed wallet 0x000...000.',
        properties: {
          wallet: { type: 'string', example: '0x0000000000000000000000000000000000000000' },
          score: { type: 'integer', minimum: 0, maximum: 100 },
          breakdown: { $ref: '#/components/schemas/ScoreBreakdown' },
          _meta: { $ref: '#/components/schemas/ScoreMeta' },
        },
        required: ['wallet', 'score', 'breakdown', '_meta'],
      },
      AgentScoreFree: {
        type: 'object',
        description: 'Free-tier response — wallet + score only, no breakdown. Rate-limited 1/10min.',
        properties: {
          wallet: { type: 'string' },
          score: { type: 'integer', minimum: 0, maximum: 100 },
          _meta: { $ref: '#/components/schemas/ScoreMeta' },
        },
        required: ['wallet', 'score', '_meta'],
      },
      AgentScoreFull: {
        type: 'object',
        description: 'Paid full-score response — includes breakdown.',
        properties: {
          wallet: { type: 'string' },
          score: { type: 'integer', minimum: 0, maximum: 100 },
          breakdown: { $ref: '#/components/schemas/ScoreBreakdown' },
          _meta: { $ref: '#/components/schemas/ScoreMeta' },
        },
        required: ['wallet', 'score', 'breakdown', '_meta'],
      },
      WalletData: {
        type: 'object',
        properties: {
          balance: { type: 'string', description: 'ETH balance, decimal string' },
          txCount: { type: 'integer', description: 'Exact up to 1000, a lower bound above' },
          uniqueCounterparties: { type: 'integer', description: 'Among the oldest 100 and the newest 200 transactions' },
          ageSeconds: { type: 'integer' },
          firstTxTimestamp: { type: 'integer', description: 'Unix epoch seconds' },
          recentTxCount30d: { type: 'integer' },
          fundingSource: { type: ['string', 'null'] },
          fundingAmountEth: { type: ['string', 'null'] },
          latestBlock: { type: 'integer' },
        },
      },
      ERC8004Data: {
        type: 'object',
        properties: {
          registered: { type: 'boolean' },
          agentId: { type: 'string' },
          tokenURI: { type: ['string', 'null'] },
          reputationScore: { type: ['number', 'null'] },
          available: { type: 'boolean' },
        },
      },
      RevocationNote: {
        type: ['object', 'null'],
        description: 'When and why the DID was revoked. Null when the registry holds no revocation for it',
        required: ['at', 'reason'],
        properties: { at: { type: 'string', format: 'date-time' }, reason: { type: ['string', 'null'] } },
      },
      MolTrustProfile: {
        type: ['object', 'null'],
        properties: {
          did: { type: 'string' },
          displayName: { type: 'string' },
          verified: { type: 'boolean' },
          revoked: { '$ref': '#/components/schemas/RevocationNote' },
          reputationScore: { type: 'number' },
          totalRatings: { type: 'integer' },
          hasCredentials: { type: 'boolean' },
        },
      },
      AgentDetail: {
        type: 'object',
        description: 'Paid full-detail response — score + breakdown + on-chain data + ERC-8004 + MolTrust profile.',
        properties: {
          wallet: { type: 'string' },
          score: { type: 'integer', minimum: 0, maximum: 100 },
          breakdown: { $ref: '#/components/schemas/ScoreBreakdown' },
          _meta: { $ref: '#/components/schemas/ScoreMeta' },
          walletData: { $ref: '#/components/schemas/WalletData' },
          usdcBalance: { type: 'string' },
          erc8004: { $ref: '#/components/schemas/ERC8004Data' },
          moltrust: { $ref: '#/components/schemas/MolTrustProfile' },
        },
      },
      InvalidAddressError: {
        type: 'object',
        properties: {
          error: { type: 'string', enum: ['invalid_address'] },
          message: { type: 'string' },
        },
        required: ['error', 'message'],
      },
      PaymentRequired: {
        type: 'object',
        description: 'x402 v2 challenge body. Returned with HTTP 402 when X-PAYMENT header is missing or invalid.',
        properties: {
          x402: {
            type: 'object',
            properties: {
              version: { type: 'integer', example: 2 },
              accepts: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    scheme: { type: 'string', example: 'exact' },
                    network: { type: 'string', example: 'base' },
                    maxAmountRequired: {
                      type: 'object',
                      properties: {
                        asset: { type: 'string', example: 'USDC' },
                        amount: { type: 'string', description: 'USDC base units (6 decimals)' },
                      },
                    },
                    payTo: { type: 'string' },
                  },
                },
              },
            },
          },
        },
      },
      RateLimitError: {
        type: 'object',
        properties: {
          message: { type: 'string', example: 'Free tier: max 1 request(s) per 10 minutes. Use x402 paid endpoints for unlimited access.' },
        },
      },
      SybilScanResponse: {
        type: 'object',
        description: 'On-chain sybil-cluster detection result.',
        properties: {
          wallet: { type: 'string' },
          sybilCluster: {
            type: 'object',
            properties: {
              detected: { type: 'boolean' },
              clusterId: { type: ['string', 'null'] },
              clusterSize: { type: 'integer' },
              confidence: { type: 'number', minimum: 0, maximum: 1 },
              evidence: { type: 'array', items: { type: 'string' } },
            },
          },
          walletAge: { type: 'integer', description: 'Seconds since first tx' },
          counterparties: { type: 'integer' },
          fundingSource: { type: ['string', 'null'] },
          _meta: { '$ref': '#/components/schemas/ScoreMeta' },
        },
      },
      MarketSample: {
        type: 'object',
        description: 'Mock market integrity sample. No real API call.',
        additionalProperties: true,
        properties: {
          marketId: { type: 'string' },
          integrityScore: { type: 'integer', minimum: 0, maximum: 100 },
          flags: { type: 'array', items: { type: 'string' } },
          _meta: { '$ref': '#/components/schemas/ScoreMeta' },
        },
      },
      MarketCheckResult: {
        type: 'object',
        description: 'Full market integrity check result (Polymarket/Kalshi).',
        additionalProperties: true,
        properties: {
          marketId: { type: 'string' },
          integrityScore: { type: 'integer', minimum: 0, maximum: 100 },
          spreadPct: { type: 'number' },
          oracleVerified: { type: 'boolean' },
          flags: { type: 'array', items: { type: 'string' } },
          _meta: { '$ref': '#/components/schemas/ScoreMeta' },
        },
      },
      MarketFeedResult: {
        type: 'object',
        description: 'Aggregated market integrity feed across tracked markets.',
        additionalProperties: true,
        properties: {
          generatedAt: { type: 'string', format: 'date-time' },
          markets: { type: 'array', items: { type: 'object', additionalProperties: true } },
        },
      },
      EventsFeedResult: {
        type: 'object',
        description: 'Polymarket events feed — anomaly + multi_outcome events from MoltGuard scanner. Refreshed every 6h by cron.',
        properties: {
          last_scan: { type: 'string', format: 'date-time' },
          total_events_scanned: { type: 'integer' },
          anomaly_count: { type: 'integer' },
          multi_outcome_count: { type: 'integer' },
          events: {
            type: 'array',
            items: {
              type: 'object',
              additionalProperties: true,
              properties: {
                slug: { type: 'string' },
                title: { type: 'string' },
                category: { type: 'string' },
                flags: { type: 'array', items: { type: 'string' } },
                volume: { type: 'number' },
                markets_count: { type: 'integer' },
                detected_at: { type: 'string', format: 'date-time' },
                closed_at: { type: 'string', format: 'date-time' },
                is_live: { type: 'boolean' },
              },
            },
          },
        },
      },
      SkillInfo: {
        type: 'object',
        description: 'Skill-verification service info: capabilities, pricing, endpoint pointers.',
        additionalProperties: true,
      },
      SkillSchema: {
        type: 'object',
        description: 'VerifiedSkillCredential JSON-LD schema doc.',
        additionalProperties: true,
      },
      SkillAuditResult: {
        type: 'object',
        description: 'GitHub-repo skill audit result. 8 security/integrity checks, deductive scoring from 100.',
        properties: {
          repositoryUrl: { type: 'string' },
          score: { type: 'integer', minimum: 0, maximum: 100 },
          findings: { type: 'array', items: { '$ref': '#/components/schemas/AuditFinding' } },
          auditorVersion: { type: 'string' },
          passedAt: { type: 'string', format: 'date-time' },
        },
      },
      AuditFinding: {
        type: 'object',
        properties: {
          id: { type: 'string' },
          severity: { type: 'string', enum: ['critical','high','medium','low','info'] },
          category: { type: 'string' },
          description: { type: 'string' },
          deduction: { type: 'integer' },
          line: { type: 'integer' },
        },
      },
      SkillVerifyResult: {
        type: 'object',
        description: 'Verification of an issued VerifiedSkillCredential by skillHash or DID.',
        properties: {
          verified: { type: 'boolean' },
          authorRevoked: { type: ['object', 'null'], description: 'at and reason when the author DID has been revoked. In the answer for a skillHash verified is false then', additionalProperties: true },
          credentialRevoked: { type: ['object', 'null'], description: 'at and reason when this one credential has been revoked; verified is false then. Only in the answer for a skillHash', additionalProperties: true },
          skillHash: { type: 'string' },
          credential: { type: ['object', 'null'], additionalProperties: true },
          issuanceDate: { type: ['string', 'null'], format: 'date-time' },
        },
      },
      SkillAnchorResult: {
        type: 'object',
        description: 'On-chain anchor lookup for a skillHash. The transaction is on Base mainnet, its calldata is "MolTrust/SkillVC/1 SHA256:<64 hex of the skill hash>".',
        properties: {
          skillHash: { type: 'string' },
          anchored: { type: 'boolean', description: 'false as long as no transaction is mined, and for a hash without a credential' },
          anchor_tx: { type: ['string', 'null'], description: 'Transaction hash' },
          anchor_block: { type: ['string', 'null'], description: 'Block number, as a string' },
        },
      },
      AuditChecks: {
        type: 'object',
        description: 'List of audit checks performed by the skill auditor.',
        additionalProperties: true,
      },
      AuditVersion: {
        type: 'object',
        description: 'Auditor version metadata. Used by CONFORMANCE drift-check.',
        properties: {
          version: { type: 'string', example: '1.2.0' },
          rules: { type: 'integer' },
          patterns: { type: 'integer' },
        },
      },
      VerifiedSkillCredential: issuedCredential('Issued VerifiedSkillCredential (W3C VC), valid 90 days.', {
        id: { type: 'string', description: 'authorDID of the request' },
        skillName: { type: 'string' },
        skillVersion: { type: 'string' },
        skillHash: { type: 'string', description: 'sha256:<64 hex characters> of the SKILL.md' },
        repositoryUrl: { type: 'string' },
        audit: allOfThem({
          score: { type: 'integer', minimum: 0, maximum: 100 },
          findings: { type: 'array', items: { type: 'object', additionalProperties: true } },
          passedAt: { type: 'string', format: 'date-time' },
          auditorVersion: { type: 'string' },
        }),
        issuedBy: { type: 'string' },
        authorizationEnvelope: ENVELOPE,
      }, {
        anchor: {
          type: 'object',
          description: 'Next to the credential, not part of what is signed. pending: the credential is stored and its anchor transaction follows, usually within minutes; read it with GET /skill/anchor/{skillHash}. failed: the credential was not stored and will not be anchored.',
          properties: {
            status: { type: 'string', enum: ['pending', 'failed'] },
            tx: { type: 'null', description: 'Always null: at issuance there is no transaction yet' },
            reason: { type: 'string' },
          },
        },
      }),
      HolderProof: {
        type: 'object',
        description: `Proof of possession of the subject DID. Get a nonce from GET /vc/challenge?did=<DID> and ${howToSign('<path of the route>', MOLTRUST_AUDIENCE)}. `
          + 'The path is the one in this document, such as /vc/skill/issue. A signature for another route, for another service or over the nonce alone is refused. '
          + 'Single use, valid 5 minutes.',
        required: ['nonce', 'signatureB64url'],
        properties: {
          nonce: { type: 'string', description: 'hex nonce from GET /vc/challenge' },
          signatureB64url: { type: 'string', description: 'Ed25519 signature over the text, base64url' },
        },
      },
      SkillIssueRequest: {
        type: 'object',
        required: ['authorDID', 'repositoryUrl', 'proof'],
        properties: {
          authorDID: { type: 'string', description: 'Credential subject. Must be the DID named as author: in the SKILL.md frontmatter.' },
          repositoryUrl: { type: 'string', description: 'https URL on github.com (repository) or raw.githubusercontent.com (SKILL.md)' },
          proof: { '$ref': '#/components/schemas/HolderProof' },
          authorizationEnvelope: { type: 'object', additionalProperties: true },
        },
      },
      PredictionWalletProofRequest: {
        type: 'object',
        required: ['address'],
        properties: {
          address: { type: 'string', pattern: '^0x[a-fA-F0-9]{40}$' },
          did: { type: 'string', description: 'DID to bind (wallet-link) or credential subject (issue, required there)' },
          proof: { '$ref': '#/components/schemas/HolderProof' },
          walletSignature: {
            type: 'string',
            description: 'personal_sign (EIP-191) by the wallet over "MolTrust prediction wallet v1\\naction: <link|issue>\\n'
              + 'address: <address lowercase>\\ndid: <did>\\nnonce: <proof.nonce>". EOA only.',
          },
          platform: { type: 'string', enum: ['polymarket'], default: 'polymarket', description: 'Track records are read from Polymarket only; any other value is refused' },
          authorizationEnvelope: { type: 'object', additionalProperties: true },
        },
      },
      AgentTrustIssueRequest: {
        type: 'object',
        description: 'The credential is MoltGuard\'s assessment of a wallet and carries no mandate: a request with an authorizationEnvelope is refused.',
        required: ['address'],
        properties: {
          address: { type: 'string', pattern: '^0x[a-fA-F0-9]{40}$', description: 'Wallet the credential is about. The payment has to come from it' },
        },
        additionalProperties: true,
      },
      CredentialStatusEntry: {
        type: 'object',
        description: 'Entry of the W3C Bitstring Status List: the credential is no longer good when its bit in the named list is 1. revocation is final and about this credential, suspension follows the revocation of the subject DID and can end.',
        required: ['id', 'type', 'statusPurpose', 'statusListIndex', 'statusListCredential'],
        properties: {
          id: { type: 'string', format: 'uri' },
          type: { type: 'string', enum: ['BitstringStatusListEntry'] },
          statusPurpose: { type: 'string', enum: ['revocation', 'suspension'] },
          statusListIndex: { type: 'string', description: 'Position in the list, as a decimal number' },
          statusListCredential: { type: 'string', format: 'uri', description: 'Where the signed list is' },
        },
      },
      CredentialVerifyResult: {
        type: 'object',
        description: 'Verdict on a credential signed by MoltGuard: signature, expiry, revocation of the credential and of the subject DID.',
        properties: {
          valid: { type: 'boolean' },
          reason: { type: 'string', enum: ['expired', 'credential_revoked', 'subject_revoked'], description: 'Present when the signature holds and the credential is still not valid' },
          subject_revoked: { type: ['object', 'null'], description: 'did, at and reason when the subject DID has been revoked; valid is false then. Null when it has not. Absent when the registry was not asked: signature invalid, credential expired, or no subject DID', additionalProperties: true },
          credential_revoked: { allOf: [{ '$ref': '#/components/schemas/RevocationNote' }], description: 'Set when this one credential has been revoked, whatever holds for the DID. Null and absent as for subject_revoked' },
          payload: { type: ['object', 'null'], description: 'The signed payload; null when the signature does not verify', additionalProperties: true },
        },
      },
      CredentialIssueResult: issuedCredential('Issued AgentTrustCredential (W3C VC), valid 7 days.', {
        id: { type: 'string', description: 'did:pkh:eip155:8453:<address>' },
        trustScore: { type: 'integer', minimum: 0, maximum: 100 },
        sybilScore: { type: 'number', minimum: 0, maximum: 1 },
        erc8004Registered: { type: 'boolean' },
        moltrustVerified: { type: 'boolean' },
        assessedAt: { type: 'string', format: 'date-time' },
        chain: { type: 'string', enum: ['base'] },
      }),
      ShoppingReceipt: {
        type: 'object',
        description: 'Issued BuyerAgentCredential receipt — public form (no PII).',
        additionalProperties: true,
        properties: {
          receiptId: { type: 'string' },
          credential_type: { type: 'string', enum: ['BuyerAgentCredential'] },
          issuanceDate: { type: 'string', format: 'date-time' },
        },
      },
      ShoppingVerifyResult: {
        type: 'object',
        description: '10-step buyer-agent VC verification result.',
        additionalProperties: true,
        properties: {
          verified: { type: 'boolean' },
          trustScore: { type: 'integer' },
          decision: { type: 'string', enum: ['approve','review','reject'] },
          reasons: { type: 'array', items: { type: 'string' } },
        },
      },
      BuyerAgentIssueRequest: {
        type: 'object',
        required: ['agentDID', 'humanDID', 'proof'],
        properties: {
          agentDID: { type: 'string', description: 'Credential subject, a DID registered at MolTrust with a public key' },
          humanDID: { type: 'string', description: 'Who the agent buys for. Asserted by the caller, and the credential says so' },
          proof: { '$ref': '#/components/schemas/HolderProof' },
          spendLimit: { type: 'number', exclusiveMinimum: 0, default: 300 },
          currency: { type: 'string', default: 'USDC' },
          validDays: counted('validDays', 7),
          categories: { ...textsOrNull('Null: no limit'), default: null },
          merchants: { ...textsOrNull('Null: no limit'), default: null },
          maxTransactionsPerDay: counted('maxTransactionsPerDay', 5),
          trustLevel: { ...TRUST_LEVEL, default: 'basic' },
          authorizationEnvelope: NARROWING_ENVELOPE,
        },
      },
      BuyerAgentCredential: issuedCredential('Issued BuyerAgentCredential (W3C VC), valid for validDays.', {
        id: { type: 'string', description: 'agentDID of the request' },
        humanDID: { type: 'string' },
        humanDIDVerification: PRINCIPAL_VERIFICATION,
        authorization: allOfThem({
          spendLimit: { type: 'number' },
          currency: { type: 'string' },
          validFrom: { type: 'string', format: 'date-time' },
          validUntil: { type: 'string', format: 'date-time' },
          scope: allOfThem({
            categories: textsOrNull(), merchants: textsOrNull(), maxTransactionsPerDay: { type: 'integer' },
          }),
        }),
        trustLevel: TRUST_LEVEL,
        issuedBy: { type: 'string' },
        authorizationEnvelope: ENVELOPE,
      }),
      TravelReceipt: { type: 'object', additionalProperties: true, properties: { receiptId: { type: 'string' } } },
      TravelTrip: { type: 'object', additionalProperties: true, properties: { tripId: { type: 'string' } } },
      TravelVerifyResult: { type: 'object', additionalProperties: true, properties: { verified: { type: 'boolean' } } },
      Traveler: {
        type: 'object',
        description: 'Asserted by the caller and signed as sent',
        properties: {
          name: { type: 'string' },
          type: { type: 'string', enum: ['adult', 'child'] },
          passportHash: { type: 'string', example: 'sha256:<hash>' },
        },
      },
      TravelAgentIssueRequest: {
        type: 'object',
        required: ['agentDID', 'principalDID', 'travelers', 'proof'],
        properties: {
          agentDID: { type: 'string', description: 'Credential subject, a DID registered at MolTrust with a public key' },
          principalDID: { type: 'string', description: 'Person or company the agent books for. Asserted by the caller, and the credential says so' },
          travelers: { type: 'array', minItems: 1, items: { '$ref': '#/components/schemas/Traveler' } },
          proof: { '$ref': '#/components/schemas/HolderProof' },
          delegationChain: { type: 'array', items: { type: 'string' }, description: 'DIDs between principal and agent' },
          spendLimit: { type: 'number', exclusiveMinimum: 0, default: 5000 },
          currency: { type: 'string', default: 'USDC' },
          validDays: counted('validDays', 30),
          segments: { type: ['array', 'null'], items: { type: 'string', enum: ['hotel', 'flight', 'car_rental'] }, description: 'Null: no limit', default: null },
          cabinClass: { type: ['array', 'null'], items: { type: 'string', enum: ['economy', 'premium_economy', 'business', 'first'] }, description: 'Null: no limit', default: null },
          hotelMaxStarRating: counted('hotelMaxStarRating', 5),
          advanceBookingDays: counted('advanceBookingDays', 90),
          allowedMerchants: { ...textsOrNull('Null: no limit'), default: null },
          allowedDestinations: { ...textsOrNull('Null: no limit'), default: null },
          maxTransactionsPerDay: counted('maxTransactionsPerDay', 10),
          trustLevel: { ...TRUST_LEVEL, default: 'verified' },
          authorizationEnvelope: NARROWING_ENVELOPE,
        },
      },
      TravelAgentCredential: issuedCredential('Issued TravelAgentCredential (W3C VC), valid for validDays.', {
        id: { type: 'string', description: 'agentDID of the request' },
        principalDID: { type: 'string' },
        principalDIDVerification: PRINCIPAL_VERIFICATION,
        delegationChain: { type: 'array', items: { type: 'string' } },
        authorization: allOfThem({
          vertical: { type: 'string', enum: ['travel'] },
          validFrom: { type: 'string', format: 'date-time' },
          validUntil: { type: 'string', format: 'date-time' },
          spendLimit: { type: 'number' },
          currency: { type: 'string' },
          maxTransactionsPerDay: { type: 'integer' },
          travel: allOfThem({
            segments: textsOrNull(),
            cabinClass: textsOrNull(),
            hotelMaxStarRating: { type: 'integer' },
            advanceBookingDays: { type: 'integer' },
            travelers: { type: 'array', items: { '$ref': '#/components/schemas/Traveler' } },
            allowedMerchants: textsOrNull(),
            allowedDestinations: textsOrNull(),
          }),
        }),
        trustLevel: TRUST_LEVEL,
        issuedBy: { type: 'string' },
        authorizationEnvelope: ENVELOPE,
      }, {
        authorizationEnvelope: { ...ENVELOPE, description: 'Copy of the one in credentialSubject, outside the signature' },
      }),
      SalesguardRegResult: { type: 'object', additionalProperties: true, properties: { ok: { type: 'boolean' }, id: { type: 'string' } } },
      SalesguardVerifyResult: { type: 'object', additionalProperties: true, properties: {
        verified: { type: ['boolean', 'null'], description: 'Product route: true only with ?domain=, when a brand that has proven this domain has a record of the product ID whose credential is not revoked. Null with status 503' },
        status: { type: 'string', enum: ['unknown'], description: 'Product route: set when there is no record of this product ID, or none by the domain asked for. That does not say whether the product is genuine' },
        risk_level: { type: ['string', 'null'], enum: ['LOW', 'MEDIUM', null], description: 'Product route. LOW: verified is true. MEDIUM: there is a record and no verdict, see message. Null: no record, see status' },
        records: { type: 'array', description: 'Product route: one entry per brand that registered this product ID; with ?domain= only the brand that has proven that domain. The 50 oldest at most. With more than one entry in question, brand, credential_hash and registered_at beside this field are null',
          items: { type: 'object', properties: {
            brand: { '$ref': '#/components/schemas/SalesguardBrand' },
            brand_verified: { type: 'boolean', description: 'Whether the registrant has proven control of the domain' },
            brand_verification_note: { type: 'string' },
            brand_verification: { '$ref': '#/components/schemas/SalesguardBrandVerification' },
            credential_hash: { type: 'string' },
            registered_at: { type: 'string', format: 'date-time' },
            credential_revoked: { allOf: [{ '$ref': '#/components/schemas/RevocationNote' }], description: 'Set when the credential of this record has been revoked; the record counts for no verdict then' },
          } } },
        authorized: { type: ['boolean', 'null'], description: 'Reseller route: at least one brand, or the brand asked for, has an unexpired authorization and the DID of the reseller is not revoked. Read together with brand_verified. Null with status 503' },
        authorizations: { type: 'array', description: 'Reseller route: one entry per brand, its newest authorization. With more than one entry, brand, reseller_name, authorized_skus and expires_at beside this field are null',
          items: { type: 'object', properties: {
            authorized: { type: 'boolean' },
            brand: { '$ref': '#/components/schemas/SalesguardBrand' },
            brand_verified: { type: 'boolean', description: 'Whether the registrant has proven control of the domain' },
            brand_verification_note: { type: 'string' },
            brand_verification: { '$ref': '#/components/schemas/SalesguardBrandVerification' },
            reseller_name: { type: 'string' },
            authorized_skus: { type: 'array', items: { type: 'string' } },
            expires_at: { type: ['string', 'null'], format: 'date-time' },
            expired: { type: 'boolean' },
            credential_revoked: { allOf: [{ '$ref': '#/components/schemas/RevocationNote' }], description: 'Set when this one authorization has been revoked; authorized is false then' },
          } } },
        reseller_revoked: { type: ['object', 'null'], description: 'Reseller route: set when the DID of the reseller has been revoked',
          properties: { at: { type: 'string', format: 'date-time' }, reason: { type: ['string', 'null'] } } },
        more_records: { type: 'boolean', enum: [true], description: 'Product route: there are more records than the list holds' },
        brand: { oneOf: [{ '$ref': '#/components/schemas/SalesguardBrand' }, { type: 'null' }] },
        brand_verified: { type: 'boolean', description: 'Whether the registrant has proven control of the domain in brand_verification. The brand name is asserted by the registrant. Reseller route: true only with ?brand=; without it, read the entries of authorizations' },
        brand_verification_note: { type: 'string' },
        brand_verification: { '$ref': '#/components/schemas/SalesguardBrandVerification' },
      } },
      SalesguardBrand: { type: 'object', properties: {
        name: { type: 'string', description: 'As the registrant wrote it' }, did: { type: 'string' },
        domain: { type: 'string', description: 'The proven host name when brand_verified is true, otherwise as the registrant wrote it' },
      } },
      SalesguardBrandVerification: { type: 'object', description: 'Present while a proof of the domain counts',
        required: ['domain', 'method', 'verified_at', 'expires_at'], properties: {
          domain: { type: 'string', description: 'Compare with the domain of the brand you expect' },
          method: { type: 'string', enum: ['dns-txt', 'well-known'] },
          verified_at: { type: 'string', format: 'date-time' },
          expires_at: { type: 'string', format: 'date-time', description: '180 days after verified_at; the brand can repeat the proof at any time' },
        } },
      SalesguardDomainChallenge: { type: 'object', required: ['did', 'domain', 'expires_at', 'publish'], properties: {
        did: { type: 'string' },
        domain: { type: 'string' },
        expires_at: { type: 'string', format: 'date-time', description: 'Last moment the value can be used' },
        publish: { type: 'object', description: 'Two places for the value; one of them is enough', properties: {
          'dns-txt': { type: 'object', properties: { type: { type: 'string', enum: ['TXT'] }, name: { type: 'string' }, value: { type: 'string' } } },
          'well-known': { type: 'object', properties: { url: { type: 'string' }, content: { type: 'string' } } },
        } },
      } },
      PredictionScoreBreakdown: { type: 'object', additionalProperties: true, description: 'Parts of predictionScore, each 0 to 100. Empty until the first sync that stored a record',
        properties: {
          roi: { type: 'integer', description: 'Result against volume' },
          volume: { type: 'integer', description: 'USDC volume, logarithmic' },
          sampleSize: { type: 'integer', description: 'Number of trades; 100 from 50 trades on' },
          recency: { type: 'integer', description: 'Age of the last trade at the time of the sync' },
        } },
      PredictionWalletLink: { type: 'object', additionalProperties: true,
        required: ['address', 'platform', 'linked_did', 'didRevoked', 'predictionScore', 'totalBets', 'lastSynced', 'synced', 'syncStatus'],
        properties: {
          address: { type: 'string', description: 'Wallet address in lower case' },
          platform: { type: 'string', enum: ['polymarket'] },
          linked_did: { type: ['string', 'null'], description: 'DID the wallet is bound to. Null without a binding, and for one made before 2026-12-17, when no proof was asked for' },
          didRevoked: { '$ref': '#/components/schemas/RevocationNote' },
          predictionScore: { type: 'integer', minimum: 0, maximum: 100 },
          totalBets: { type: 'integer', description: 'Trades of the whole history' },
          totalVolume: { type: 'number', description: 'USDC volume of the whole history. Only when synced is true' },
          netPnl: { type: 'number', description: 'Result of the whole history in USDC. Only when synced is true' },
          scoreBreakdown: { '$ref': '#/components/schemas/PredictionScoreBreakdown' },
          synced: { type: 'boolean', description: 'Whether this call stored a record read from Polymarket' },
          syncStatus: { type: 'string', enum: ['ok', 'no_activity', 'shared_account', 'source_unavailable'], description: 'no_activity: no trades for this address. shared_account: Polymarket adds up several wallets of one account, so the result is not this wallet\'s. source_unavailable: no usable answer from Polymarket. In all three the stored record stays as it was' },
          lastSynced: { type: ['string', 'null'], format: 'date-time', description: 'Last sync that stored a record' },
          message: { type: 'string', description: 'What syncStatus means for this call. Only when synced is false' },
        } },
      PredictionWalletInfo: { type: 'object', additionalProperties: true,
        required: ['address', 'platform', 'linked_did', 'didRevoked', 'predictionScore', 'scoreBreakdown', 'totalBets', 'totalVolume', 'netPnl', 'lastSynced', 'recentEvents'],
        properties: {
          address: { type: 'string', description: 'Wallet address in lower case' },
          platform: { type: 'string', enum: ['polymarket'] },
          linked_did: { type: ['string', 'null'], description: 'DID the wallet is bound to. Null without a binding, and for one made before 2026-12-17, when no proof was asked for' },
          didRevoked: { '$ref': '#/components/schemas/RevocationNote' },
          predictionScore: { type: 'integer', minimum: 0, maximum: 100 },
          scoreBreakdown: { '$ref': '#/components/schemas/PredictionScoreBreakdown' },
          totalBets: { type: 'integer', description: 'Trades of the whole history' },
          totalVolume: { type: 'number', description: 'USDC volume of the whole history' },
          netPnl: { type: 'number', description: 'Result of the whole history in USDC' },
          lastSynced: { type: ['string', 'null'], format: 'date-time', description: 'Last sync that stored a record' },
          recentEvents: { type: 'array', maxItems: 10, description: 'One entry per market, newest first',
            items: { type: 'object', required: ['marketId', 'question', 'outcome', 'position', 'amountIn', 'timestamp'], properties: {
              marketId: { type: 'string', description: 'Polymarket condition id' },
              question: { type: ['string', 'null'] },
              outcome: { type: ['string', 'null'], description: 'Label of the side the wallet backs' },
              position: { type: ['string', 'null'], description: 'The same side by its index: yes is the first outcome of the market, no the second' },
              amountIn: { type: ['number', 'null'], description: 'USDC spent on this market' },
              timestamp: { type: ['string', 'null'], format: 'date-time', description: 'Last trade on this market' },
            } } },
        } },
      PredictionLeaderboard: { type: 'object', additionalProperties: true, required: ['entries', 'total'],
        properties: {
          entries: { type: 'array', description: 'Wallets with at least one trade, highest predictionScore first. A wallet bound to a DID is listed only when the binding was proven by the wallet and by the DID',
            items: { type: 'object', additionalProperties: true,
              required: ['rank', 'address', 'did', 'didRevoked', 'predictionScore', 'totalBets', 'totalVolume', 'netPnl', 'scoreBreakdown', 'lastSynced'],
              properties: {
                rank: { type: 'integer' },
                address: { type: 'string' },
                did: { type: ['string', 'null'], description: 'DID the wallet is bound to' },
                didRevoked: { '$ref': '#/components/schemas/RevocationNote' },
                predictionScore: { type: 'integer', minimum: 0, maximum: 100 },
                totalBets: { type: 'integer' },
                totalVolume: { type: 'number', description: 'USDC' },
                netPnl: { type: 'number', description: 'USDC' },
                scoreBreakdown: { '$ref': '#/components/schemas/PredictionScoreBreakdown' },
                lastSynced: { type: ['string', 'null'], format: 'date-time' },
              } } },
          total: { type: 'integer', description: 'Number of entries in this answer' },
        } },
      PredictionIntegrity: { type: 'object', additionalProperties: true,
        required: ['marketId', 'trackedWallets', 'verifiedWallets', 'averagePredictionScore', 'positionBreakdown', 'herdingDetected', 'topParticipants'],
        properties: {
          marketId: { type: 'string', description: 'The condition id from the path' },
          trackedWallets: { type: 'integer', minimum: 0, maximum: 20, description: 'Wallets registered with MolTrust that traded on this market, at most the 20 with the highest predictionScore. The other fields are computed over these wallets. 0 when none is known' },
          verifiedWallets: { type: 'integer', description: 'How many of them are bound, with proof of wallet and DID, to a DID that is not revoked. Bindings from before 2026-12-17 carry no proof and do not count' },
          averagePredictionScore: { type: 'integer', minimum: 0, maximum: 100, description: '0 when trackedWallets is 0' },
          positionBreakdown: { type: 'object', required: ['yes', 'no'], description: 'Wallets per side',
            properties: { yes: { type: 'integer' }, no: { type: 'integer' } } },
          herdingDetected: { type: 'boolean', description: 'More than 5 wallets, and more than 80 % of them on one side' },
          topParticipants: { type: 'array', maxItems: 10, description: 'Highest predictionScore first',
            items: { type: 'object', required: ['address', 'did', 'didRevoked', 'predictionScore', 'position', 'amountIn'], properties: {
              address: { type: 'string' },
              did: { type: ['string', 'null'], description: 'Null without a proven binding' },
              didRevoked: { '$ref': '#/components/schemas/RevocationNote' },
              predictionScore: { type: 'integer', minimum: 0, maximum: 100 },
              position: { type: ['string', 'null'], description: 'yes is the first outcome of the market, no the second' },
              amountIn: { type: ['number', 'null'], description: 'USDC spent on this market' },
            } } },
        } },
      PredictionTrackCredential: { type: 'object', additionalProperties: true, required: ['credential', 'jws'],
        description: 'Issued PredictionTrackCredential (W3C VC) with its signature. The record comes from the Polymarket data API.',
        properties: {
          credential: { type: 'object', required: ['@context', 'type', 'issuer', 'issuanceDate', 'expirationDate', 'credentialSubject', 'credentialStatus'],
            properties: {
              '@context': { type: 'array', items: { type: 'string' } },
              type: { type: 'array', items: { type: 'string' } },
              issuer: { type: 'string' },
              issuanceDate: { type: 'string', format: 'date-time' },
              expirationDate: { type: 'string', format: 'date-time', description: '90 days after issuance' },
              credentialSubject: { type: 'object',
                required: ['id', 'wallet', 'platform', 'predictionScore', 'scoreBreakdown', 'trackRecord', 'period', 'authorizationEnvelope'],
                properties: {
                  id: { type: 'string', description: 'The did from the request' },
                  wallet: { type: 'string' },
                  platform: { type: 'string', enum: ['polymarket'], description: 'Where the record comes from' },
                  predictionScore: { type: 'integer', minimum: 0, maximum: 100 },
                  scoreBreakdown: { '$ref': '#/components/schemas/PredictionScoreBreakdown' },
                  trackRecord: { type: 'object', required: ['totalBets', 'totalVolume', 'netPnl'], properties: {
                    totalBets: { type: 'integer' },
                    totalVolume: { type: 'number', description: 'USDC' },
                    netPnl: { type: 'number', description: 'USDC' },
                  } },
                  period: { type: 'object', required: ['to'], description: 'The time trackRecord covers', properties: {
                    from: { type: 'string', format: 'date-time', description: 'First trade of the wallet on Polymarket. Missing when Polymarket did not name it at issuance' },
                    to: { type: 'string', format: 'date-time', description: 'Last sync of the record' },
                  } },
                  authorizationEnvelope: { type: 'object', additionalProperties: true },
                } },
              credentialStatus: { type: 'array', items: { '$ref': '#/components/schemas/CredentialStatusEntry' }, description: 'Place of the credential in the published status lists, one entry per purpose' },
            } },
          jws: { type: 'string', description: 'JWS (EdDSA) over credential' },
        } },
      RadarClusters: { type: 'object', additionalProperties: true, description: 'MoltRadar cluster feed. signature.value is a JWS over {generated, filters, count, markets}.',
        properties: {
          generated: { type: 'string', format: 'date-time' },
          filters: { type: 'object', description: 'Values applied to this answer, also in the signed payload',
            required: ['limit', 'min_wallets', 'sort', 'open_only', 'open_on'],
            properties: {
              limit: { type: 'integer' }, min_wallets: { type: 'integer' },
              sort: { type: 'string', enum: ['wallets', 'net', 'value'] }, open_only: { type: 'boolean' },
              open_on: { type: ['string', 'null'], format: 'date', description: 'UTC day open_only was measured against; null when open_only is false' },
            } },
          count: { type: 'integer' },
          markets: { type: 'array', items: { type: 'object', additionalProperties: true } },
          signature: { type: 'object', additionalProperties: true },
        } },
      RadarOperators: { type: 'object', additionalProperties: true, description: 'MoltRadar operator ranking. Not signed.',
        required: ['entries', 'total', '_meta'],
        properties: {
          entries: { type: 'array', maxItems: 50, items: { type: 'object', required: ['operator', 'markets', 'wallets', 'identitySource'], properties: {
            operator: { type: 'string', description: 'On-chain owner address of the wallets' },
            markets: { type: 'integer', description: 'Number of prediction markets the operator holds a position in' },
            wallets: { type: 'integer', description: 'Largest number of identified wallets of this operator on one market' },
            identitySource: { type: 'string' },
          } } },
          total: { type: 'integer', description: 'Number of entries in this answer' },
          _meta: { type: 'object', additionalProperties: true },
        } },
      GraphScoreEdge: { type: 'object', additionalProperties: true, properties: { from_did: { type: 'string' }, to_did: { type: 'string' }, from_did_revoked: { '$ref': '#/components/schemas/RevocationNote' }, to_did_revoked: { '$ref': '#/components/schemas/RevocationNote' }, score: { type: ['number', 'null'], description: 'Null without an interaction on record' } } },
      GraphNeighbours: { type: 'object', additionalProperties: true, properties: { did: { type: 'string' }, neighbours: { type: 'array', items: { type: 'object', additionalProperties: true, properties: { to_did: { type: 'string' }, to_did_revoked: { '$ref': '#/components/schemas/RevocationNote' } } } } } },
      GraphStats: { type: 'object', additionalProperties: true, properties: { totalNodes: { type: 'integer' }, totalEdges: { type: 'integer' }, avgDegree: { type: 'number' } } },
      FlagSummary: { type: 'object', additionalProperties: true, properties: { flagId: { type: 'string' }, severity: { type: 'string' }, target: { type: 'string' }, createdAt: { type: 'string', format: 'date-time' } } },
      FlagList: { type: 'array', items: { '$ref': '#/components/schemas/FlagSummary' } },
      FlagTrackRecord: { type: 'object', additionalProperties: true, properties: { settled_flags: { type: 'integer', description: 'Flags whose market has settled' }, computed_at: { type: 'string', format: 'date-time' } } },
      FlagRecordResult: { type: 'object', additionalProperties: true, properties: { ok: { type: 'boolean' }, flagId: { type: 'string' } } },
      AAEEvalResult: { type: 'object', additionalProperties: true, description: 'AAE permission evaluation verdict.',
        properties: { decision: { type: 'string', enum: ['permit','deny','indeterminate'] }, reasons: { type: 'array', items: { type: 'string' } }, constraints: { type: 'object', additionalProperties: true } } },
      AAEEnvelopeLookup: { type: 'object', required: ['credentialId', 'did', 'holderBinding', 'authorizationEnvelope'],
        description: 'Envelope of a stored credential. `holderBinding` equals the requested `did`.',
        properties: {
          credentialId: { type: 'string' },
          did: { type: 'string' },
          holderBinding: { type: 'string', description: 'validity.holderBinding of the envelope' },
          authorizationEnvelope: { type: 'object', additionalProperties: true, description: 'Agent Authorization Envelope (mandate, constraints, validity) as @moltrust/aae validates it' },
        } },
      AAEEnvelopeRefusal: { type: 'object', required: ['error', 'message'],
        description: 'Reason why no envelope is returned. Never contains the envelope.',
        properties: {
          error: { type: 'string', enum: ['missing_param', 'credential_not_found', 'no_envelope', 'holder_mismatch',
            'credential_revoked', 'holder_revoked', 'credential_expired', 'inactive_envelope',
            'credential_unverifiable', 'invalid_envelope', 'lookup_unavailable'] },
          message: { type: 'string' },
        } },
      AAEInfo: { type: 'object', additionalProperties: true, description: 'AAE-evaluation service info: schema URI, supported operations.' },
      GovernanceValidateResult: { type: 'object', additionalProperties: true,
        description: 'Capability-validation verdict (used by aeoess + MolTrust agents). Spend-ceiling + score-gate.',
        properties: { decision: { type: 'string', enum: ['permit','deny'] }, score: { type: 'number' }, reasons: { type: 'array', items: { type: 'string' } } } },
      ActionCheckResult: { type: 'object', additionalProperties: true,
        properties: { allowed: { type: 'boolean' }, riskScore: { type: 'integer' }, reasons: { type: 'array', items: { type: 'string' } } } },
      ActionStats: { type: 'object', additionalProperties: true, properties: { totalChecks: { type: 'integer' }, allowed: { type: 'integer' }, denied: { type: 'integer' } } },
      ActionEvents: { type: 'array', items: { type: 'object', additionalProperties: true, properties: { eventId: { type: 'string' }, did: { type: 'string' }, action: { type: 'string' }, timestamp: { type: 'string', format: 'date-time' } } } },
      WalletAttestation: { type: 'object', additionalProperties: true, description: 'USDC balances of a wallet, read for this request. Not signed.',
        required: ['wallet', 'did', 'usdc_base', 'usdc_polygon', 'total_usdc', 'skin_in_the_game', 'wallet_score', 'attested_at', 'ttl_minutes'],
        properties: {
          wallet: { type: 'string', description: 'The address from the request' },
          did: { type: ['string', 'null'], description: 'The DID the attestation is stored for. Null when the request named none; nothing is stored then' },
          usdc_base: { type: 'number', description: 'USDC on Base, rounded to cents' },
          usdc_polygon: { type: 'number', description: 'USDC.e (0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174) on Polygon, rounded to cents' },
          total_usdc: { type: 'number', description: 'Sum of both balances, rounded to cents' },
          skin_in_the_game: { type: 'boolean', description: 'True from a total of 10 USDC' },
          wallet_score: { type: 'integer', minimum: 0, maximum: 20, description: '2 points per full 50 USDC of the total, at most 20' },
          attested_at: { type: 'string', format: 'date-time' },
          ttl_minutes: { type: 'integer', description: 'Minutes after which GET /api/wallet/attest/{did} calls the attestation stale' },
        } },
      StoredWalletAttestation: { type: 'object', additionalProperties: true, description: 'The attestation stored for a DID. The balances are not read again. Not signed.',
        required: ['did', 'wallet', 'total_usdc', 'wallet_score', 'attested_at', 'stale', 'did_revoked'],
        properties: {
          did: { type: 'string' },
          wallet: { type: 'string' },
          total_usdc: { type: 'string', description: 'Decimal string with two places, for example "0.44". A number in the answer of POST /api/wallet/attest' },
          wallet_score: { type: 'integer', minimum: 0, maximum: 20 },
          attested_at: { type: 'string', format: 'date-time', description: 'When the attestation was stored' },
          stale: { type: 'boolean', description: 'True when attested_at is more than 30 minutes ago' },
          did_revoked: { '$ref': '#/components/schemas/RevocationNote' },
        } },
      HackathonRegisterResult: { type: 'object', additionalProperties: true,
        properties: { apiKey: { type: 'string', description: 'Hackathon API key. It does not replace an x402 payment.' }, expiresAt: { type: 'string', format: 'date-time' } } },
      HackathonStats: { type: 'object', additionalProperties: true,
        properties: { totalParticipants: { type: 'integer' }, activeKeys: { type: 'integer' } } },
      KeyRegistrationRefusal: {
        type: 'object',
        required: ['error', 'message', 'use'],
        properties: {
          error: { type: 'string', enum: ['first_registration_locked', 'key_replacement_moved'] },
          message: { type: 'string' },
          use: { type: 'string', description: 'The call that does what was asked for', example: 'POST https://api.moltrust.ch/identity/rotate-key' },
        },
      },
      VCChallenge: { type: 'object', additionalProperties: true,
        required: ['nonce', 'expires_at', 'format', 'message'],
        properties: {
          nonce: { type: 'string', pattern: '^[0-9a-f]{64}$', description: 'Single use' },
          expires_at: { type: 'string', format: 'date-time', description: '5 minutes after the request' },
          format: { type: 'string', description: 'The text to sign, with its blanks', example: HOLDER_PROOF_FORMAT },
          message: { type: 'string', description: 'How to fill in and sign the text' },
        } },
      VCBindingRequest: { type: 'object', required: ['did', 'nonce', 'signature'],
        properties: {
          did: { type: 'string', description: 'DID of the agent that signed' },
          nonce: { type: 'string', description: 'hex nonce from GET /vc/challenge' },
          signature: { type: 'string', description: 'Ed25519 signature by the agent, base64url' },
          audience: { type: 'string', pattern: '^[\\x21-\\x7e]{1,255}$', example: 'shop.example',
            description: 'Your own name, as the agent knows you. Take it from your configuration, never from the request of the agent. '
              + `Required from ${NONCE_ONLY_UNTIL.toISOString()} on. Until then a request without it is answered for a signature over the nonce alone.` },
        } },
      VCBindingResult: { type: 'object', additionalProperties: true, required: ['binding_verified'],
        properties: {
          binding_verified: { type: 'boolean' },
          did: { type: 'string' },
          purpose: { type: ['string', 'null'], description: `${AUTHENTICATION}, or null when the request had no audience` },
          audience: { type: ['string', 'null'], description: 'The audience the agent signed for, or null when the request had none' },
          verified_at: { type: 'string', format: 'date-time' },
          method: { type: 'string', example: 'ed25519-challenge-response' },
          warning: { type: 'string', description: 'Only without audience: the agent may have given this signature to somebody else' },
          error: { type: 'string', description: 'Only when binding_verified is false' },
          detail: { type: 'string', description: 'Only when binding_verified is false' },
        } },
    },
  },
  // Default: public/free; paid endpoints declare `security: [{ x402: [] }]` per-path.
  security: [],
  paths: {
    '/api/agent/detail/{address}': {
      get: {
        tags: ['agent-scoring'],
        summary: 'Detailed wallet risk profile (paid)',
        description:
          'Full agent score + breakdown + on-chain wallet data + ERC-8004 registration status + ' +
          'MolTrust profile (if registered). Combines outputs of calculateAgentScore + getWalletData ' +
          '+ getUsdcBalance + getERC8004Data + resolveByAgentId.',
        operationId: 'getAgentDetailPaid',
        security: [{ x402: [] }],
        ...({ 'x-moltrust-pricing': {
          amount: '0.01', currency: 'USDC', chain: 'eip155:8453',
        } } as any),
        parameters: [
          { name: 'address', in: 'path', required: true, schema: { type: 'string', pattern: '^0x[a-fA-F0-9]{40}$' }, description: 'EVM 0x address' },
        ],
        responses: {
          '200': {
            description: 'Detailed wallet risk profile',
            content: { 'application/json': { schema: { $ref: '#/components/schemas/AgentDetail' } } },
          },
          '400': {
            description: 'Invalid 0x address',
            content: { 'application/json': { schema: { $ref: '#/components/schemas/InvalidAddressError' } } },
          },
          '402': {
            description: 'x402 payment required',
            content: { 'application/json': { schema: { $ref: '#/components/schemas/PaymentRequired' } } },
          },
          '503': WALLET_UNAVAILABLE,
        },
      },
    },
    '/api/agent/sample': {
      get: {
        tags: ['agent-scoring'],
        summary: 'Sample agent score response (mock data, no auth)',
        description:
          'Returns a fixed mock AgentScore for wallet 0x000...000. Useful for client integration testing ' +
          'without hitting paid /api/agent/score. No rate limit.',
        operationId: 'getAgentSample',
        responses: {
          '200': {
            description: 'Mock sample',
            content: { 'application/json': { schema: { $ref: '#/components/schemas/AgentScoreSample' } } },
          },
        },
      },
    },
    '/api/agent/score/{address}': {
      get: {
        tags: ['agent-scoring'],
        summary: 'Wallet risk score with breakdown (paid)',
        description:
          'Computes agent score for the given address using calculateAgentScore. Returns wallet, score (0-100), ' +
          'and component breakdown. For full on-chain + ERC-8004 + MolTrust integration use /api/agent/detail/{address}.',
        operationId: 'getAgentScorePaid',
        security: [{ x402: [] }],
        ...({ 'x-moltrust-pricing': {
          amount: '0.01', currency: 'USDC', chain: 'eip155:8453',
        } } as any),
        parameters: [
          { name: 'address', in: 'path', required: true, schema: { type: 'string', pattern: '^0x[a-fA-F0-9]{40}$' }, description: 'EVM 0x address' },
        ],
        responses: {
          '200': {
            description: 'Score with breakdown',
            content: { 'application/json': { schema: { $ref: '#/components/schemas/AgentScoreFull' } } },
          },
          '400': {
            description: 'Invalid 0x address',
            content: { 'application/json': { schema: { $ref: '#/components/schemas/InvalidAddressError' } } },
          },
          '402': {
            description: 'x402 payment required',
            content: { 'application/json': { schema: { $ref: '#/components/schemas/PaymentRequired' } } },
          },
          '503': WALLET_UNAVAILABLE,
        },
      },
    },
    '/api/agent/score-free/{address}': {
      get: {
        tags: ['agent-scoring'],
        summary: 'Wallet risk score (free, rate-limited 1/10min)',
        description:
          'Free-tier wallet score — wallet + score, no breakdown. Rate-limited to 1 request per 10 minutes per IP. ' +
          'For unlimited access + breakdown use paid /api/agent/score/{address}.',
        operationId: 'getAgentScoreFree',
        parameters: [
          { name: 'address', in: 'path', required: true, schema: { type: 'string', pattern: '^0x[a-fA-F0-9]{40}$' }, description: 'EVM 0x address' },
        ],
        responses: {
          '200': {
            description: 'Score (no breakdown)',
            content: { 'application/json': { schema: { $ref: '#/components/schemas/AgentScoreFree' } } },
          },
          '400': {
            description: 'Invalid 0x address',
            content: { 'application/json': { schema: { $ref: '#/components/schemas/InvalidAddressError' } } },
          },
          '429': {
            description: 'Rate limit exceeded',
            content: { 'application/json': { schema: { $ref: '#/components/schemas/RateLimitError' } } },
          },
          '503': WALLET_UNAVAILABLE,
        },
      },
    },
    '/health': {
      get: {
        tags: ['transparency'],
        summary: 'Service liveness check',
        description:
          'Returns 200 OK if the MoltGuard service is up, also when its database does not answer; ' +
          '`database` says which. No auth, no rate limit.',
        operationId: 'getHealth',
        responses: {
          '200': {
            description: 'Service is up',
            content: {
              'application/json': { schema: { $ref: '#/components/schemas/Health' } },
            },
          },
        },
      },
    },
    '/api/info': {
      get: {
        tags: ['transparency'],
        summary: 'Self-documentation of capabilities + pricing inventory',
        description:
          'Returns MoltGuard service metadata: version, x402-enabled flag, payment wallet, ' +
          'free/paid endpoint inventory, pricing. Designed for live introspection by agents.',
        operationId: 'getApiInfo',
        responses: {
          '200': {
            description: 'Service info',
            content: {
              'application/json': { schema: { $ref: '#/components/schemas/ApiInfo' } },
            },
          },
        },
      },
    },
    '/transparency/latest': {
      get: {
        tags: ['transparency'],
        summary: 'Latest published TrustProof (sanitized)',
        description:
          'Returns the most recent TrustProof — sanitized to public metadata only. ' +
          'No system prompts, no test inputs, no raw model outputs. Backed by ~/data/trust-proofs/latest.json.',
        operationId: 'getTransparencyLatest',
        responses: {
          '200': {
            description: 'Sanitized TrustProof',
            content: {
              'application/json': { schema: { $ref: '#/components/schemas/TrustProofSummary' } },
            },
          },
          '404': {
            description: 'No proofs published yet',
            content: { 'application/json': { schema: { $ref: '#/components/schemas/Error' } } },
          },
          '500': {
            description: 'Parse error on stored proof',
            content: { 'application/json': { schema: { $ref: '#/components/schemas/Error' } } },
          },
        },
      },
    },
    '/transparency/history': {
      get: {
        tags: ['transparency'],
        summary: 'Last 12 TrustProofs (abbreviated metadata)',
        description:
          'Returns up to 12 most-recent TrustProofs as an array of summary entries (no full proof payload). ' +
          'Empty array if no proofs exist.',
        operationId: 'getTransparencyHistory',
        responses: {
          '200': {
            description: 'Array of TrustProof history entries (≤ 12)',
            content: {
              'application/json': {
                schema: {
                  type: 'array',
                  items: { $ref: '#/components/schemas/TrustProofHistoryEntry' },
                  maxItems: 12,
                },
              },
            },
          },
        },
      },
    },
    '/transparency/verify/{hash}': {
      get: {
        tags: ['transparency'],
        summary: 'Verify a TrustProof hash exists in the proof store',
        description:
          'Searches the proof store for a TrustProof whose proofHash matches the given hash. ' +
          'Accepts both raw sha256 hex and "sha256:"-prefixed forms.',
        operationId: 'verifyTransparencyHash',
        parameters: [
          {
            name: 'hash',
            in: 'path',
            required: true,
            schema: { type: 'string' },
            description: 'sha256 hash of the TrustProof, with or without "sha256:" prefix',
          },
        ],
        responses: {
          '200': {
            description: 'Hash found — proof exists',
            content: {
              'application/json': { schema: { $ref: '#/components/schemas/VerifyHashResponseOk' } },
            },
          },
          '404': {
            description: 'Hash not found in proof store',
            content: {
              'application/json': { schema: { $ref: '#/components/schemas/VerifyHashResponseNotFound' } },
            },
          },
        },
      },
    },
    '/api/sybil/scan/{address}': {
      get: {
        tags: ['sybil-detection'],
        summary: 'On-chain sybil-cluster detection (paid)',
        description: 'Heuristic clustering: wallet age, counterparty graph, funding-source convergence. Returns cluster detection verdict + confidence + evidence.',
        operationId: 'getSybilScan',
        security: [{ x402: [] }],
        ...({ 'x-moltrust-pricing': { amount: '0.02', currency: 'USDC', chain: 'eip155:8453' } } as any),
        parameters: [
          { name: 'address', in: 'path', required: true, schema: { type: 'string', pattern: '^0x[a-fA-F0-9]{40}$' }, description: 'EVM 0x address' },
        ],
        responses: {
          '200': { description: 'Sybil scan result', content: { 'application/json': { schema: { '$ref': '#/components/schemas/SybilScanResponse' } } } },
          '400': { description: 'Invalid 0x address', content: { 'application/json': { schema: { '$ref': '#/components/schemas/InvalidAddressError' } } } },
          '402': { description: 'x402 payment required', content: { 'application/json': { schema: { '$ref': '#/components/schemas/PaymentRequired' } } } },
          '503': WALLET_UNAVAILABLE,
        },
      },
    },
    '/api/market/check-free/{marketId}': {
      get: {
        tags: ['market-integrity'],
        summary: 'Market integrity check (free, rate-limited 1/10min)',
        description: 'Free-tier Polymarket/Kalshi integrity check. Rate-limited 1/10min per IP.',
        operationId: 'getMarketCheckFree',
        parameters: [
          { name: 'marketId', in: 'path', required: true, schema: { type: 'string', pattern: '^[1-9][0-9]{0,11}$' }, description: 'Numeric Polymarket market id (the `id` field of the Gamma API), as in 1339767' },
        ],
        responses: {
          '200': { description: 'Market check result', content: { 'application/json': { schema: { '$ref': '#/components/schemas/MarketCheckResult' } } } },
          '400': { description: 'invalid_market_id: not a numeric Polymarket market id' },
          '429': { description: 'Rate limit exceeded', content: { 'application/json': { schema: { '$ref': '#/components/schemas/RateLimitError' } } } },
        },
      },
    },
    '/api/market/check/{marketId}': {
      get: {
        tags: ['market-integrity'],
        summary: 'Market integrity check (paid)',
        description: 'Polymarket/Kalshi integrity check — outcome anomalies, oracle manipulation, statistical irregularities.',
        operationId: 'getMarketCheckPaid',
        security: [{ x402: [] }],
        ...({ 'x-moltrust-pricing': { amount: '0.01', currency: 'USDC', chain: 'eip155:8453' } } as any),
        parameters: [
          { name: 'marketId', in: 'path', required: true, schema: { type: 'string', pattern: '^[1-9][0-9]{0,11}$' }, description: 'Numeric Polymarket market id (the `id` field of the Gamma API), as in 1339767' },
        ],
        responses: {
          '200': { description: 'Market check result', content: { 'application/json': { schema: { '$ref': '#/components/schemas/MarketCheckResult' } } } },
          '400': { description: 'invalid_market_id: not a numeric Polymarket market id. No payment is requested' },
          '402': { description: 'x402 payment required', content: { 'application/json': { schema: { '$ref': '#/components/schemas/PaymentRequired' } } } },
        },
      },
    },
    '/api/market/feed': {
      get: {
        tags: ['market-integrity'],
        summary: 'Aggregated market integrity feed (paid)',
        description: 'NOTE per BACKLOG: this endpoint is currently in BOTH X402_PRICES and X402_FREE_PATHS in moltguard middleware; live behaviour is free. Pricing-config will be consolidated at P2-followup. Spec reflects intent (paid \$0.02).',
        operationId: 'getMarketFeed',
        security: [{ x402: [] }],
        ...({ 'x-moltrust-pricing': { amount: '0.02', currency: 'USDC', chain: 'eip155:8453' } } as any),
        responses: {
          '200': { description: 'Market feed', content: { 'application/json': { schema: { '$ref': '#/components/schemas/MarketFeedResult' } } } },
        },
      },
    },
    '/api/market/sample': {
      get: {
        tags: ['market-integrity'],
        summary: 'Sample market integrity response (mock, no auth)',
        operationId: 'getMarketSample',
        responses: {
          '200': { description: 'Sample', content: { 'application/json': { schema: { '$ref': '#/components/schemas/MarketSample' } } } },
        },
      },
    },
    '/events/feed': {
      get: {
        tags: ['market-integrity'],
        summary: 'Polymarket events feed (free — anomaly + multi_outcome scanner output)',
        description: 'Refreshed every 6h by cron (30 */6 * * *) from ~/moltstack/agents/moltguard.py scanner. Returns last_scan, anomaly_count, multi_outcome_count, and events array.',
        operationId: 'getEventsFeed',
        responses: {
          '200': { description: 'Events feed', content: { 'application/json': { schema: { '$ref': '#/components/schemas/EventsFeedResult' } } } },
          '404': { description: 'Scan has not run yet', content: { 'application/json': { schema: { '$ref': '#/components/schemas/Error' } } } },
        },
      },
    },
    '/audit/checks': {
      get: {
        tags: ['skill-verification'],
        summary: 'List of audit checks the skill auditor runs',
        operationId: 'getAuditChecks',
        responses: {
          '200': { description: 'Checks listing', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AuditChecks' } } } },
        },
      },
    },
    '/audit/version': {
      get: {
        tags: ['skill-verification'],
        summary: 'Auditor version metadata (used by CONFORMANCE drift-check)',
        operationId: 'getAuditVersion',
        responses: {
          '200': { description: 'Version', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AuditVersion' } } } },
        },
      },
    },
    '/skill/anchor/{skillHash}': {
      get: {
        tags: ['skill-verification'],
        summary: 'On-chain anchor lookup for a skillHash',
        operationId: 'getSkillAnchor',
        parameters: [
          { name: 'skillHash', in: 'path', required: true, schema: { type: 'string' }, description: 'sha256 hash (with or without "sha256:" prefix)' },
        ],
        responses: {
          '200': { description: 'Anchor lookup result', content: { 'application/json': { schema: { '$ref': '#/components/schemas/SkillAnchorResult' } } } },
        },
      },
    },
    '/skill/audit': {
      get: {
        tags: ['skill-verification'],
        summary: 'Audit a GitHub repo for skill integrity (free, rate-limited 5/hr)',
        description: '8-point security audit (canonicalized auditor v1.2.0). Deductive scoring 100 → findings. Rate-limited 5 requests per hour per IP. Fetches only from github.com and raw.githubusercontent.com over https: other hosts, redirects to other hosts and names that resolve to non-public addresses are refused with 400.',
        operationId: 'getSkillAudit',
        parameters: [
          { name: 'url', in: 'query', required: true, schema: { type: 'string', format: 'uri' }, description: 'https URL on github.com (repository; main/SKILL.md is read, HEAD as fallback) or raw.githubusercontent.com (SKILL.md file). No other host is accepted.' },
          { name: 'profile', in: 'query', required: false, schema: { type: 'string' }, description: 'Optional audit profile' },
        ],
        responses: {
          '200': { description: 'Audit result', content: { 'application/json': { schema: { '$ref': '#/components/schemas/SkillAuditResult' } } } },
          '400': { description: 'invalid_url (not an https URL on github.com or raw.githubusercontent.com, or a redirect off those hosts) or blocked_address (the host resolves to a non-public address)' },
          '429': { description: 'Rate limit exceeded', content: { 'application/json': { schema: { '$ref': '#/components/schemas/RateLimitError' } } } },
        },
      },
    },
    '/skill/info': {
      get: {
        tags: ['skill-verification'],
        summary: 'Skill-verification service info',
        operationId: 'getSkillInfo',
        responses: { '200': { description: 'Info', content: { 'application/json': { schema: { '$ref': '#/components/schemas/SkillInfo' } } } } },
      },
    },
    '/skill/schema': {
      get: {
        tags: ['skill-verification'],
        summary: 'VerifiedSkillCredential schema document',
        operationId: 'getSkillSchema',
        responses: { '200': { description: 'Schema', content: { 'application/json': { schema: { '$ref': '#/components/schemas/SkillSchema' } } } } },
      },
    },
    '/skill/verify/did/{did}': {
      get: {
        tags: ['skill-verification'],
        summary: 'Verify skill credentials issued to a DID',
        operationId: 'verifySkillByDid',
        parameters: [
          { name: 'did', in: 'path', required: true, schema: { type: 'string' }, description: 'URL-encoded DID' },
        ],
        responses: {
          '200': { description: 'Verification result', content: { 'application/json': { schema: { '$ref': '#/components/schemas/SkillVerifyResult' } } } },
          '503': { description: 'revocation_status_unavailable: the registry could not be asked whether the DID is revoked, so no rating is given' },
        },
      },
    },
    '/skill/verify/{skillHash}': {
      get: {
        tags: ['skill-verification'],
        summary: 'Verify a skill credential by skillHash',
        operationId: 'verifySkillByHash',
        parameters: [
          { name: 'skillHash', in: 'path', required: true, schema: { type: 'string' } },
        ],
        responses: { '200': { description: 'Verification result', content: { 'application/json': { schema: { '$ref': '#/components/schemas/SkillVerifyResult' } } } } },
      },
    },
    '/vc/skill/issue': {
      post: {
        tags: ['skill-verification'],
        summary: 'Issue a VerifiedSkillCredential (paid)',
        description: 'Premium VC issuance. Returns W3C VC with Ed25519 JWS proof. The skill hash is anchored on Base L2 after issuance, usually within minutes (GET /skill/anchor/{skillHash}). Body: authorDID and repositoryUrl, an https URL on github.com (repository) or raw.githubusercontent.com (SKILL.md file); other hosts, redirects off those hosts and names that resolve to non-public addresses are refused with 400. '
          + 'Since 2026-12-16 the body also carries proof (HolderProof) for authorDID, and authorDID must equal the author: field of the SKILL.md frontmatter. '
          + 'Without proof 401; a DID the caller cannot sign for 401 or 403; author mismatch 403; no author declared 422. Refusals are not charged.',
        operationId: 'issueSkillVC',
        security: [{ x402: [] }],
        ...({ 'x-moltrust-pricing': { amount: '5.00', currency: 'USDC', chain: 'eip155:8453' } } as any),
        requestBody: {
          required: true,
          content: { 'application/json': { schema: { '$ref': '#/components/schemas/SkillIssueRequest' } } },
        },
        responses: {
          '201': { description: 'Issued VC', content: { 'application/json': { schema: { '$ref': '#/components/schemas/VerifiedSkillCredential' } } } },
          '400': { description: 'missing_field; invalid_url: repositoryUrl is not an address the route reads; or envelope_refused' },
          '401': { description: 'proof missing (proof_required), or signature invalid for authorDID' },
          '403': { description: 'nonce issued for another DID (did_mismatch), authorDID revoked or not the declared author, or the file did not pass the audit' },
          '404': { description: 'no SKILL.md in the repository, nonce_not_found, or authorDID not registered or without a key on record' },
          '409': { description: 'credential already issued or just being issued for this skill hash, or nonce_already_used' },
          '410': { description: 'nonce_expired: get a new nonce' },
          '413': { description: 'SKILL.md is over the size limit' },
          '422': { description: 'SKILL.md frontmatter names no author' },
          '429': { description: 'too many requests in the last hour that ended without a settled payment; Retry-After says when to come back' },
          '502': { description: 'GitHub could not be reached' },
          '503': { description: 'the holder proof or the skill could not be checked right now' },
          '402': { description: 'x402 payment required', content: { 'application/json': { schema: { '$ref': '#/components/schemas/PaymentRequired' } } } },
        },
      },
    },
    '/api/credential/issue': {
      post: {
        tags: ['credential-issuance'],
        summary: 'Issue an AgentTrustCredential for a wallet (paid)',
        operationId: 'issueCredential',
        security: [{ x402: [] }],
        ...({ 'x-moltrust-pricing': { amount: '0.02', currency: 'USDC', chain: 'eip155:8453' } } as any),
        requestBody: { required: true, content: { 'application/json': { schema: { '$ref': '#/components/schemas/AgentTrustIssueRequest' } } } },
        responses: {
          '200': { description: 'Issued VC', content: { 'application/json': { schema: { '$ref': '#/components/schemas/CredentialIssueResult' } } } },
          '400': { description: 'invalid_address: address is not a 0x wallet address; or the body carries an authorizationEnvelope (envelope_not_supported, not charged): the credential assesses a wallet and carries no mandate' },
          '403': { description: 'payer_mismatch: the payment did not come from the address the credential is issued to' },
          '402': { description: 'x402 payment required', content: { 'application/json': { schema: { '$ref': '#/components/schemas/PaymentRequired' } } } },
          '503': WALLET_UNAVAILABLE,
        },
      },
    },
    '/api/molcheck/check': {
      post: {
        tags: ['molcheck'],
        summary: 'MolCheck: check one proposed action against its mandate (paid)',
        description:
          'Returns PERMIT, DENY or PENDING with a MolCheck record (core and sha256 core_digest) that anyone '
          + 'holding the same mandate and transaction can recompute offline. Fail-closed: a missing or '
          + 'malformed mandate yields DENY with HTTP 200. Stateless: nothing is stored or anchored.',
        operationId: 'molcheckCheck',
        security: [{ x402: [] }],
        ...({ 'x-moltrust-pricing': { amount: '0.01', currency: 'USDC', chain: 'eip155:8453' } } as any),
        requestBody: {
          required: true,
          content: { 'application/json': { schema: {
            type: 'object',
            required: ['mandate', 'transaction'],
            properties: {
              mandate: { type: 'object', additionalProperties: true, description: 'Mandate with grants (type_fields, action_binding, constraints, disposition)' },
              transaction: { type: 'object', additionalProperties: true, description: 'Proposed transaction; action carries exactly the grant type_fields' },
              prev_core_digest: { type: 'string', pattern: '^sha256:[a-f0-9]{64}$', description: 'Optional link to a previous MolCheck record' },
            },
          } } },
        },
        responses: {
          '200': { description: 'Verdict and MolCheck record', content: { 'application/json': { schema: {
            type: 'object',
            properties: {
              verdict: { type: 'string', enum: ['PERMIT', 'DENY', 'PENDING'] },
              reason: { type: 'string' },
              grant_index: { type: ['integer', 'null'] },
              trace: { type: 'array', items: { type: 'object', additionalProperties: true } },
              record: { type: 'object', properties: { core: { type: 'object', additionalProperties: true }, core_digest: { type: 'string' } } },
            },
          } } } },
          '400': { description: 'Body is not a JSON object, exceeds 64 KiB, carries a malformed prev_core_digest, or uses profile "ads". Refused before payment.' },
          '402': { description: 'x402 payment required', content: { 'application/json': { schema: { '$ref': '#/components/schemas/PaymentRequired' } } } },
          '502': { description: 'The check could not be completed after payment.' },
          '503': { description: 'Not configured on this host. Refused before payment.' },
        },
      },
    },
    '/api/credential/verify': {
      post: {
        tags: ['credential-issuance'],
        summary: 'Verify a credential signed by MoltGuard (free)',
        operationId: 'verifyCredential',
        requestBody: {
          required: true,
          content: { 'application/json': { schema: { type: 'object', additionalProperties: true, description: 'VC to verify (full credentialSubject + proof)' } } },
        },
        responses: {
          '200': { description: 'Verification result', content: { 'application/json': { schema: { '$ref': '#/components/schemas/CredentialVerifyResult' } } } },
          '503': { description: 'The revocation status of the subject could not be read (revocation_status_unavailable); valid is null, no verdict' },
        },
      },
    },
    '/shopping/info': {
      get: {
        tags: ['shopping-vc'],
        summary: 'MT Shopping service info',
        operationId: 'getShoppingInfo',
        responses: { '200': { description: 'Info', content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } } },
      },
    },
    '/shopping/receipt/{id}': {
      get: {
        tags: ['shopping-vc'],
        summary: 'Get an issued BuyerAgentCredential receipt by id',
        operationId: 'getShoppingReceipt',
        parameters: [
          { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
        ],
        responses: {
          '200': { description: 'Receipt', content: { 'application/json': { schema: { '$ref': '#/components/schemas/ShoppingReceipt' } } } },
        },
      },
    },
    '/shopping/schema': {
      get: {
        tags: ['shopping-vc'],
        summary: 'BuyerAgentCredential schema document',
        operationId: 'getShoppingSchema',
        responses: { '200': { description: 'Schema', content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } } },
      },
    },
    '/shopping/verify': {
      post: {
        tags: ['shopping-vc'],
        summary: 'Verify a BuyerAgentCredential (10-step pipeline, free)',
        operationId: 'verifyShopping',
        requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } },
        responses: {
          '200': { description: 'Verify result', content: { 'application/json': { schema: { '$ref': '#/components/schemas/ShoppingVerifyResult' } } } },
        },
      },
    },
    '/vc/buyer-agent/issue': {
      post: {
        tags: ['shopping-vc'],
        summary: 'Issue a BuyerAgentCredential (paid)',
        operationId: 'issueBuyerAgentVC',
        security: [{ x402: [] }],
        ...({ 'x-moltrust-pricing': { amount: '5.00', currency: 'USDC', chain: 'eip155:8453' } } as any),
        requestBody: { required: true, content: { 'application/json': { schema: { '$ref': '#/components/schemas/BuyerAgentIssueRequest' } } } },
        responses: {
          '201': { description: 'Issued VC', content: { 'application/json': { schema: { '$ref': '#/components/schemas/BuyerAgentCredential' } } } },
          '402': { description: 'x402 payment required', content: { 'application/json': { schema: { '$ref': '#/components/schemas/PaymentRequired' } } } },
          ...AGENT_ISSUE_REFUSALS,
        },
      },
    },
    '/travel/info': {
      get: { tags: ['travel-vc'], summary: 'MT Travel service info', operationId: 'getTravelInfo',
        responses: { '200': { description: 'Info', content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } } } },
    },
    '/travel/receipt/{id}': {
      get: { tags: ['travel-vc'], summary: 'Get an issued TravelAgentCredential receipt by id', operationId: 'getTravelReceipt',
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { '200': { description: 'Receipt', content: { 'application/json': { schema: { '$ref': '#/components/schemas/TravelReceipt' } } } } } },
    },
    '/travel/schema': {
      get: { tags: ['travel-vc'], summary: 'TravelAgentCredential schema document', operationId: 'getTravelSchema',
        responses: { '200': { description: 'Schema', content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } } } },
    },
    '/travel/trip/{tripId}': {
      get: { tags: ['travel-vc'], summary: 'Get trip-detail snapshot by tripId', operationId: 'getTravelTrip',
        parameters: [{ name: 'tripId', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { '200': { description: 'Trip', content: { 'application/json': { schema: { '$ref': '#/components/schemas/TravelTrip' } } } } } },
    },
    '/travel/verify': {
      post: { tags: ['travel-vc'], summary: 'Verify a TravelAgentCredential (delegation chain, free)', operationId: 'verifyTravel',
        requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } },
        responses: { '200': { description: 'Verify result', content: { 'application/json': { schema: { '$ref': '#/components/schemas/TravelVerifyResult' } } } } } },
    },
    '/vc/travel-agent/issue': {
      post: { tags: ['travel-vc'], summary: 'Issue a TravelAgentCredential (paid)', operationId: 'issueTravelAgentVC',
        security: [{ x402: [] }],
        ...({ 'x-moltrust-pricing': { amount: '5.00', currency: 'USDC', chain: 'eip155:8453' } } as any),
        requestBody: { required: true, content: { 'application/json': { schema: { '$ref': '#/components/schemas/TravelAgentIssueRequest' } } } },
        responses: {
          '201': { description: 'Issued VC', content: { 'application/json': { schema: { '$ref': '#/components/schemas/TravelAgentCredential' } } } },
          '402': { description: 'x402 payment required', content: { 'application/json': { schema: { '$ref': '#/components/schemas/PaymentRequired' } } } },
          ...AGENT_ISSUE_REFUSALS,
        },
      },
    },
    '/salesguard/brand/register': {
      post: { tags: ['salesguard'], summary: 'Register a brand', operationId: 'registerBrand',
        requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } },
        responses: { '200': { description: 'Registered', content: { 'application/json': { schema: { '$ref': '#/components/schemas/SalesguardRegResult' } } } } } },
    },
    '/salesguard/brand/domain/challenge': {
      post: { tags: ['salesguard'], summary: 'Get a one-time value to prove the domain of the brand', operationId: 'challengeBrandDomain',
        description: 'Send the API key of the brand as Bearer token. Publish the value in one of the two places, then call /salesguard/brand/domain/verify. '
          + 'The value counts for 7 days and once; a new one replaces it. A proof that still counts stays as it is.',
        responses: {
          '201': { description: 'The value and where to publish it', content: { 'application/json': { schema: { '$ref': '#/components/schemas/SalesguardDomainChallenge' } } } },
          '400': { description: 'invalid_domain: the brand is registered with something else than a host name' },
          '401': { description: 'unauthorized: no valid brand key' },
        } },
    },
    '/salesguard/brand/domain/verify': {
      post: { tags: ['salesguard'], summary: 'Check the published value and store the proof', operationId: 'verifyBrandDomain',
        description: 'Send the API key of the brand as Bearer token. After success, credentials and answers about this brand say that it is verified, for 180 days. A domain has one proven brand: the proof of another brand for the same domain ends.',
        requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', required: ['method'],
          properties: { method: { type: 'string', enum: ['dns-txt', 'well-known'] } } } } } },
        responses: {
          '200': { description: 'Proven', content: { 'application/json': { schema: { type: 'object', properties: {
            did: { type: 'string' }, domain: { type: 'string' }, brand_verified: { type: 'boolean', enum: [true] },
            brand_verification_note: { type: 'string' },
            brand_verification: { '$ref': '#/components/schemas/SalesguardBrandVerification' },
          } } } } },
          '400': { description: 'invalid_field or invalid_domain' },
          '401': { description: 'unauthorized: no valid brand key' },
          '409': { description: 'no_challenge: no open value, or it has been used, replaced or is older than 7 days' },
          '422': { description: 'proof_not_found: the value is not published there; message says what was found' },
          '429': { description: 'too_many_checks: one check every 30 seconds per brand' },
        } },
    },
    '/salesguard/product/register': {
      post: { tags: ['salesguard'], summary: 'Register a product (ProductProvenanceCredential)', operationId: 'registerProduct',
        requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } },
        responses: { '200': { description: 'Registered', content: { 'application/json': { schema: { '$ref': '#/components/schemas/SalesguardRegResult' } } } } } },
    },
    '/salesguard/reseller/authorize': {
      post: { tags: ['salesguard'], summary: 'Authorize a reseller (AuthorizedResellerCredential)', operationId: 'authorizeReseller',
        requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } },
        responses: {
          '200': { description: 'Authorized', content: { 'application/json': { schema: { '$ref': '#/components/schemas/SalesguardRegResult' } } } },
          '400': { description: 'missing_field or invalid_field: expires_at needs an offset and lies at most 730 days ahead' },
          '403': { description: 'sku_not_owned: authorized_skus names a product this brand has not registered' },
        } },
    },
    '/salesguard/reseller/verify/{reseller_did}': {
      get: { tags: ['salesguard'], summary: 'Verify which brands authorize a reseller', operationId: 'verifyReseller',
        description: 'The newest authorization of a brand is what counts for that brand. authorizations has one entry per brand; '
          + 'with brand set, the answer is about that brand only. Anyone can register a brand, so a caller that checks a seller for one brand should set it.',
        parameters: [
          { name: 'reseller_did', in: 'path', required: true, schema: { type: 'string' } },
          { name: 'brand', in: 'query', required: false, schema: { type: 'string', minLength: 1, maxLength: 256 }, description: 'DID of a brand; answer for this brand only' },
        ],
        responses: {
          '200': { description: 'Verify result', content: { 'application/json': { schema: { '$ref': '#/components/schemas/SalesguardVerifyResult' } } } },
          '400': { description: 'invalid_field: brand is empty or longer than 256 characters' },
          '503': { description: 'revocation_status_unavailable: the registry could not be read, so there is no verdict' },
        } },
    },
    '/salesguard/verify/{product_id}': {
      get: { tags: ['salesguard'], summary: 'Verify a product provenance', operationId: 'verifyProduct',
        description: 'Two brands can use the same product ID, and anyone can register one. Name the domain of the brand you expect to get a verdict; '
          + 'without it the answer lists who has a record. A record is about the ID and does not examine an item.',
        parameters: [
          { name: 'product_id', in: 'path', required: true, schema: { type: 'string' } },
          { name: 'domain', in: 'query', required: false, schema: { type: 'string', maxLength: 253 }, description: 'Host name of the brand, like example.com; answer for brands that have proven it' },
        ],
        responses: {
          '200': { description: 'Verify result', content: { 'application/json': { schema: { '$ref': '#/components/schemas/SalesguardVerifyResult' } } } },
          '400': { description: 'invalid_field: domain is not a host name' },
          '503': { description: 'revocation_status_unavailable: it could not be read whether the credential is revoked, so there is no verdict' },
        } },
    },
    '/prediction/integrity/{market_id}': {
      get: { tags: ['prediction-markets'], summary: 'Prediction-market integrity check (paid)',
        description: 'What the wallets registered with MolTrust do on one Polymarket market: how many there are, how many are bound to a DID, '
          + 'their average predictionScore, their sides, and whether they crowd on one of them.',
        operationId: 'getPredictionIntegrity',
        security: [{ x402: [] }],
        ...({ 'x-moltrust-pricing': { amount: '0.02', currency: 'USDC', chain: 'eip155:8453' } } as any),
        parameters: [{ name: 'market_id', in: 'path', required: true, schema: { type: 'string', pattern: '^0x[0-9a-fA-F]{64}$' }, description: 'Polymarket condition id (0x followed by 64 hex characters)' }],
        responses: {
          '200': { description: 'Integrity result', content: { 'application/json': { schema: { '$ref': '#/components/schemas/PredictionIntegrity' } } } },
          '400': { description: 'invalid_market_id: not a Polymarket condition id. No payment is requested' },
          '402': { description: 'x402 payment required', content: { 'application/json': { schema: { '$ref': '#/components/schemas/PaymentRequired' } } } },
          '503': { description: 'revocation_status_unavailable: the registry could not be asked whether the DID is revoked, so no rating is given' },
        } },
    },
    '/prediction/leaderboard': {
      get: { tags: ['prediction-markets'], summary: 'Prediction track leaderboard (free)', operationId: 'getPredictionLeaderboard',
        parameters: [
          { name: 'limit', in: 'query', schema: { type: 'integer', default: 20, minimum: 1, maximum: 100 } },
          { name: 'offset', in: 'query', schema: { type: 'integer', default: 0, minimum: 0 } },
        ],
        responses: {
          '200': { description: 'Leaderboard', content: { 'application/json': { schema: { '$ref': '#/components/schemas/PredictionLeaderboard' } } } },
          '503': { description: 'revocation_status_unavailable: the registry could not be asked whether the DID is revoked, so no rating is given' },
        } },
    },
    '/prediction/wallet-link': {
      post: { tags: ['prediction-markets'], summary: 'Register a wallet; with did, bind it to that DID', operationId: 'linkPredictionWallet',
        description: 'Without did: registers the wallet for tracking and leaves any binding unchanged. With did (since 2026-12-16): '
          + 'needs walletSignature from the wallet (action link) and proof (HolderProof) for the DID over the same nonce; '
          + 'an existing binding is replaced only with both. Every call reads the wallet from Polymarket: trades, USDC volume and result of its whole history.',
        requestBody: { required: true, content: { 'application/json': { schema: { '$ref': '#/components/schemas/PredictionWalletProofRequest' } } } },
        responses: {
          '200': { description: 'Registered or linked', content: { 'application/json': { schema: { '$ref': '#/components/schemas/PredictionWalletLink' } } } },
          '400': { description: 'unsupported_platform: platform names another source than Polymarket; or address or did is malformed' },
          '401': { description: 'did sent without a valid walletSignature or proof' },
          '503': { description: 'revocation_status_unavailable: the registry could not be asked whether the DID is revoked, so no rating is given' },
        } },
    },
    '/prediction/wallet/{address}': {
      get: { tags: ['prediction-markets'], summary: 'Track record, DID and last markets of a wallet', operationId: 'getPredictionWallet',
        parameters: [{ name: 'address', in: 'path', required: true, schema: { type: 'string', pattern: '^0x[a-fA-F0-9]{40}$' } }],
        responses: {
          '200': { description: 'Wallet info', content: { 'application/json': { schema: { '$ref': '#/components/schemas/PredictionWalletInfo' } } } },
          '503': { description: 'revocation_status_unavailable: the registry could not be asked whether the DID is revoked, so no rating is given' },
        } },
    },
    '/radar/clusters': {
      get: { tags: ['prediction-markets'], summary: 'Single-operator prediction-market clusters (signed)',
        description: `MoltRadar: prediction markets where the ERC-8004-identified wallets (the identity-carrying subset, NOT total holders) resolve to a single on-chain operator. Fields: identifiedWallets, distinctOperators, netDirection/netSize, concentration. EdDSA-JWS signed — verify against ${signingKid()} (JWKS at /.well-known/jwks.json). The signed payload is {generated, filters, count, markets}; filters holds the values applied to this answer, so count is the number of markets after them. Free (in X402_FREE_PATHS).`,
        operationId: 'getRadarClusters',
        parameters: [
          { name: 'limit', in: 'query', schema: { type: 'integer', default: 20, minimum: 1, maximum: 100 } },
          { name: 'min_wallets', in: 'query', schema: { type: 'integer', default: 5 } },
          { name: 'sort', in: 'query', schema: { type: 'string', enum: ['wallets', 'net', 'value'], default: 'wallets' } },
          { name: 'open_only', in: 'query', schema: { type: 'boolean', default: true } },
        ],
        responses: { '200': { description: 'Signed operator-cluster feed', content: { 'application/json': { schema: { '$ref': '#/components/schemas/RadarClusters' } } } },
          '503': { description: 'radar_data_stale: the data is older than 12 hours and is not served' } } },
    },
    '/radar/operators': {
      get: { tags: ['prediction-markets'], summary: 'Operator ranking',
        description: 'MoltRadar: on-chain operators ranked by number of prediction markets, up to 50, each with its identified-wallet count. Unlike /radar/clusters, this answer is not signed. Free.',
        operationId: 'getRadarOperators',
        responses: { '200': { description: 'Operator ranking', content: { 'application/json': { schema: { '$ref': '#/components/schemas/RadarOperators' } } } },
          '503': { description: 'radar_data_stale: the data is older than 12 hours and is not served' } } },
    },
    '/radar/market/{id}': {
      get: { tags: ['prediction-markets'], summary: 'Full operator decomposition for one market (paid)',
        description: 'MoltRadar: every ERC-8004-identified wallet on one market, its resolved on-chain operator, plus the dominant operator and its net side/size.',
        operationId: 'getRadarMarketPaid',
        security: [{ x402: [] }],
        ...({ 'x-moltrust-pricing': { amount: '0.01', currency: 'USDC', chain: 'eip155:8453' } } as any),
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string', pattern: '^0x[0-9a-fA-F]{64}$' }, description: 'Polymarket condition id (0x followed by 64 hex characters)' }],
        responses: {
          '200': { description: 'Operator decomposition', content: { 'application/json': { schema: { type: 'object' } } } },
          '400': { description: 'invalid_market_id: not a Polymarket condition id. No payment is requested' },
          '402': { description: 'x402 payment required', content: { 'application/json': { schema: { '$ref': '#/components/schemas/PaymentRequired' } } } },
          '503': { description: 'radar_data_stale: the data is older than 12 hours and is not served. No payment is requested' },
        } },
    },
    '/vc/prediction/issue': {
      post: { tags: ['prediction-markets'], summary: 'Issue a PredictionTrackCredential (paid)',
        description: 'Subject is did from the body (required). Since 2026-12-16 the caller proves both the wallet (walletSignature, action issue) '
          + 'and the DID (proof, HolderProof) over the same nonce; the stored linked_did is not used. The track record must have been synced within the last 7 days '
          + '(POST /prediction/wallet-link, free). Refusals are not charged.',
        operationId: 'issuePredictionVC',
        security: [{ x402: [] }],
        ...({ 'x-moltrust-pricing': { amount: '5.00', currency: 'USDC', chain: 'eip155:8453' } } as any),
        requestBody: { required: true, content: { 'application/json': { schema: { '$ref': '#/components/schemas/PredictionWalletProofRequest' } } } },
        responses: {
          '200': { description: 'Issued VC', content: { 'application/json': { schema: { '$ref': '#/components/schemas/PredictionTrackCredential' } } } },
          '400': { description: 'unsupported_platform: platform names another source than Polymarket; or address or did is missing' },
          '401': { description: 'walletSignature or proof missing or invalid' },
          '403': { description: 'nonce issued for another DID' },
          '404': { description: 'prediction_data_missing: no track record for this wallet; nonce_not_found; or did not registered or without a key on record' },
          '409': { description: 'prediction_data_stale: the last sync is more than 7 days old; or the nonce has been used' },
          '410': { description: 'nonce_expired: get a new nonce' },
          '402': { description: 'x402 payment required', content: { 'application/json': { schema: { '$ref': '#/components/schemas/PaymentRequired' } } } },
        } },
    },
    '/api/graph/neighbours/{did}': {
      get: { tags: ['agent-graph'], summary: 'Get endorsement-graph neighbours for a DID', operationId: 'getGraphNeighbours',
        parameters: [{ name: 'did', in: 'path', required: true, schema: { type: 'string' } }],
        responses: {
          '200': { description: 'Neighbours', content: { 'application/json': { schema: { '$ref': '#/components/schemas/GraphNeighbours' } } } },
          '503': { description: 'revocation_status_unavailable: the registry could not be asked whether the DID is revoked, so no rating is given' },
        } },
    },
    '/api/graph/score/{fromDid}/{toDid}': {
      get: { tags: ['agent-graph'], summary: 'Compute graph-based trust score along an endorsement path', operationId: 'getGraphScore',
        parameters: [
          { name: 'fromDid', in: 'path', required: true, schema: { type: 'string' } },
          { name: 'toDid', in: 'path', required: true, schema: { type: 'string' } },
        ],
        responses: {
          '200': { description: 'Score edge', content: { 'application/json': { schema: { '$ref': '#/components/schemas/GraphScoreEdge' } } } },
          '503': { description: 'revocation_status_unavailable: the registry could not be asked whether the DID is revoked, so no rating is given' },
        } },
    },
    '/api/graph/stats': {
      get: { tags: ['agent-graph'], summary: 'Aggregate endorsement-graph statistics', operationId: 'getGraphStats',
        responses: { '200': { description: 'Stats', content: { 'application/json': { schema: { '$ref': '#/components/schemas/GraphStats' } } } } } },
    },
    '/api/flags': {
      get: { tags: ['agent-flags'], summary: 'List active anomaly flags', operationId: 'listFlags',
        parameters: [
          { name: 'limit', in: 'query', schema: { type: 'integer', default: 20, minimum: 1, maximum: 100 } },
          { name: 'page', in: 'query', schema: { type: 'integer', default: 1, minimum: 1 } },
        ],
        responses: { '200': { description: 'Flag list', content: { 'application/json': { schema: { '$ref': '#/components/schemas/FlagList' } } } } } },
    },
    '/api/flags/record': {
      post: { tags: ['agent-flags'], summary: 'Record a new anomaly flag', operationId: 'recordFlag',
        requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } },
        responses: { '200': { description: 'Recorded', content: { 'application/json': { schema: { '$ref': '#/components/schemas/FlagRecordResult' } } } } } },
    },
    '/api/flags/track-record': {
      get: { tags: ['agent-flags'], summary: 'Number of flags whose market has settled', operationId: 'getFlagTrackRecord',
        responses: { '200': { description: 'Track record', content: { 'application/json': { schema: { '$ref': '#/components/schemas/FlagTrackRecord' } } } } } },
    },
    '/api/flags/{flagId}': {
      get: { tags: ['agent-flags'], summary: 'Get a flag by id', operationId: 'getFlag',
        parameters: [{ name: 'flagId', in: 'path', required: true, schema: { type: 'string' } }],
        responses: {
          '200': { description: 'Flag detail', content: { 'application/json': { schema: { '$ref': '#/components/schemas/FlagSummary' } } } },
          '404': { description: 'Not found', content: { 'application/json': { schema: { '$ref': '#/components/schemas/Error' } } } },
        } },
    },
    '/api/action/check': {
      post: { tags: ['aae-evaluation'], summary: 'Check whether an action is permitted for a DID (free)',
        description: 'Pre-action gate — evaluates AAE + flags + risk profile.',
        operationId: 'checkAction',
        requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } },
        responses: { '200': { description: 'Check result', content: { 'application/json': { schema: { '$ref': '#/components/schemas/ActionCheckResult' } } } } } },
    },
    '/api/action/events/{did}': {
      get: { tags: ['aae-evaluation'], summary: 'List action events for a DID', operationId: 'getActionEvents',
        parameters: [{ name: 'did', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { '200': { description: 'Events', content: { 'application/json': { schema: { '$ref': '#/components/schemas/ActionEvents' } } } } } },
    },
    '/api/action/stats': {
      get: { tags: ['aae-evaluation'], summary: 'Aggregate action-check statistics', operationId: 'getActionStats',
        responses: { '200': { description: 'Stats', content: { 'application/json': { schema: { '$ref': '#/components/schemas/ActionStats' } } } } } },
    },
    '/governance/validate-capabilities': {
      post: { tags: ['aae-evaluation'], summary: 'Validate an agent\'s authorized capabilities (free)',
        description: 'Used by aeoess + MolTrust cross-verify pipeline. Returns permit/deny + score + reasons.',
        operationId: 'validateCapabilities',
        requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } },
        responses: { '200': { description: 'Validation verdict', content: { 'application/json': { schema: { '$ref': '#/components/schemas/GovernanceValidateResult' } } } } } },
    },
    '/vc/aae/evaluate': {
      get: { tags: ['aae-evaluation'], summary: 'Evaluate the envelope of a stored credential (free)', operationId: 'evaluateAAEGet',
        description: 'Applies the authorization envelope of a stored credential to an action. The credential has to be issued to `did`; the conditions and refusals are those of GET /vc/aae/envelope.',
        parameters: [
          { name: 'credentialId', in: 'query', required: true, schema: { type: 'string' },
            description: 'Skill hash (`sha256:` and 64 hex characters) or row id of a skill credential' },
          { name: 'did', in: 'query', required: true, schema: { type: 'string' }, description: 'DID of the agent that presents the credential' },
          { name: 'action', in: 'query', required: true, schema: { type: 'string' } },
          { name: 'resource', in: 'query', schema: { type: 'string' } },
          { name: 'amount', in: 'query', schema: { type: 'number', minimum: 0 } },
          { name: 'jurisdiction', in: 'query', schema: { type: 'string' } },
          { name: 'counterpartyScore', in: 'query', schema: { type: 'number', minimum: 0, maximum: 100 } },
        ],
        responses: {
          '200': { description: 'AAE evaluation', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEEvalResult' } } } },
          '400': { description: 'missing_param, invalid_param', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEEnvelopeRefusal' } } } },
          '403': { description: 'holder_mismatch', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEEnvelopeRefusal' } } } },
          '404': { description: 'credential_not_found, no_envelope', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEEnvelopeRefusal' } } } },
          '410': { description: 'credential_revoked, holder_revoked, credential_expired, inactive_envelope', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEEnvelopeRefusal' } } } },
          '422': { description: 'credential_unverifiable, invalid_envelope', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEEnvelopeRefusal' } } } },
          '503': { description: 'lookup_unavailable', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEEnvelopeRefusal' } } } },
        } },
      post: { tags: ['aae-evaluation'], summary: 'Evaluate AAE — POST variant (body-driven)', operationId: 'evaluateAAEPost',
        requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } },
        responses: { '200': { description: 'AAE evaluation', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEEvalResult' } } } } } },
    },
    '/vc/aae/envelope': {
      get: { tags: ['aae-evaluation'], summary: 'Envelope of a credential, bound to a DID (free)', operationId: 'getAAEEnvelope',
        description: 'For a relying party that received a DID and a credential id from an agent (@moltrust/sdk: X-Agent-DID, X-Agent-Credential). '
          + 'Returns the authorization envelope only if the credential was issued to `did`, the envelope is bound to `did`, and neither the credential nor the DID is revoked or expired. '
          + 'It does not prove that the caller controls the DID; use GET /vc/challenge and POST /vc/verify-binding with your own name as `audience` for that.',
        parameters: [
          { name: 'credentialId', in: 'query', required: true, schema: { type: 'string' },
            description: 'Skill hash (`sha256:` and 64 hex characters) or row id of a skill credential. The row number of a credential from moltrust-api is accepted; those carry no envelope.' },
          { name: 'did', in: 'query', required: true, schema: { type: 'string' }, description: 'DID of the agent that presents the credential' },
        ],
        responses: {
          '200': { description: 'Envelope bound to `did`', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEEnvelopeLookup' } } } },
          '400': { description: 'missing_param', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEEnvelopeRefusal' } } } },
          '403': { description: 'holder_mismatch', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEEnvelopeRefusal' } } } },
          '404': { description: 'credential_not_found, no_envelope', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEEnvelopeRefusal' } } } },
          '410': { description: 'credential_revoked, holder_revoked, credential_expired, inactive_envelope', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEEnvelopeRefusal' } } } },
          '422': { description: 'credential_unverifiable, invalid_envelope', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEEnvelopeRefusal' } } } },
          '503': { description: 'lookup_unavailable', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEEnvelopeRefusal' } } } },
        } },
    },
    '/vc/aae/info': {
      get: { tags: ['aae-evaluation'], summary: 'AAE-evaluation service info', operationId: 'getAAEInfo',
        responses: { '200': { description: 'Info', content: { 'application/json': { schema: { '$ref': '#/components/schemas/AAEInfo' } } } } } },
    },
    '/api/wallet/attest': {
      post: { tags: ['attestation-and-hackathon'], summary: 'Issue a wallet-attestation (DID binding)', operationId: 'attestWallet',
        description: 'Body: { wallet, did?, proof?, walletSignature? }. Without `did` only the USDC balances are returned and nothing is stored. '
          + 'With `did` the attestation is stored for that DID only with two proofs over one challenge nonce from GET /vc/challenge?did=<did>: '
          + '`proof: { nonce, signatureB64url }` signed with the key registered for the DID (HolderProof), and `walletSignature` (EIP-191 personal_sign by `wallet`) over '
          + '"MolTrust prediction wallet v1\\naction: attest\\naddress: <wallet lowercase>\\ndid: <did>\\nnonce: <nonce>". Missing or invalid proofs: 4xx, nothing stored.',
        requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } },
        responses: {
          '200': { description: 'Attestation', content: { 'application/json': { schema: { '$ref': '#/components/schemas/WalletAttestation' } } } },
          '503': { description: 'balance_unavailable: the balance could not be read on every chain, so no score is given and nothing is stored. A stored attestation stays as it was' },
        } },
    },
    '/api/wallet/attest/{did}': {
      get: { tags: ['attestation-and-hackathon'], summary: 'Look up wallet attestation by DID', operationId: 'getWalletAttestation',
        parameters: [{ name: 'did', in: 'path', required: true, schema: { type: 'string' } }],
        responses: {
          '200': { description: 'Attestation', content: { 'application/json': { schema: { '$ref': '#/components/schemas/StoredWalletAttestation' } } } },
          '503': { description: 'revocation_status_unavailable: the registry could not be asked whether the DID is revoked, so no rating is given' },
        } },
    },
    '/hackathon/register': {
      post: { tags: ['attestation-and-hackathon'], summary: 'Register for hackathon (issues an API key)',
        description: 'IP-rate-limited. Returns a time-limited hackathon API key. Priced routes still ask for the x402 payment.',
        operationId: 'registerHackathon',
        requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } },
        responses: {
          '200': { description: 'Registered', content: { 'application/json': { schema: { '$ref': '#/components/schemas/HackathonRegisterResult' } } } },
          '410': { description: 'No event runs, so no keys are issued' },
          '429': { description: 'IP rate limit exceeded', content: { 'application/json': { schema: { '$ref': '#/components/schemas/RateLimitError' } } } },
        } },
    },
    '/hackathon/stats': {
      get: { tags: ['attestation-and-hackathon'], summary: 'Hackathon participation stats', operationId: 'getHackathonStats',
        responses: { '200': { description: 'Stats', content: { 'application/json': { schema: { '$ref': '#/components/schemas/HackathonStats' } } } } } },
    },
    '/vc/challenge': {
      get: { tags: ['attestation-and-hackathon'], summary: 'Issue a challenge nonce for VC-holder binding', operationId: 'getVCChallenge',
        description: `The holder of the DID signs this text (UTF-8, \\n is a line break), not the nonce alone: "${HOLDER_PROOF_FORMAT.replaceAll('\n', '\\n')}". `
          + `For a route of MolTrust the purpose is its path in this document and the audience is ${MOLTRUST_AUDIENCE}. `
          + `To identify itself to anybody else, the agent signs for the purpose ${AUTHENTICATION} and the audience it knows the other side by, such as shop.example. `
          + 'The agent builds the text itself and takes only the nonce, 64 hex characters, from the other side. A signature then works for that purpose and that audience only.',
        parameters: [{ name: 'did', in: 'query', required: false, schema: { type: 'string' }, description: 'Binds the nonce to this DID' }],
        responses: { '200': { description: 'Challenge', content: { 'application/json': { schema: { '$ref': '#/components/schemas/VCChallenge' } } } } } },
    },
    '/vc/register-key': {
      post: { tags: ['attestation-and-hackathon'], summary: 'Closed: registers and replaces no key', operationId: 'registerVCKey',
        deprecated: true,
        description: 'Every request is refused. A first key is set with POST https://api.moltrust.ch/identity/first-key, a key on record is replaced with '
          + 'POST https://api.moltrust.ch/identity/rotate-key. For a registered DID the answer names the one that applies in `use`.',
        requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', required: ['did', 'publicKeyHex'], properties: {
          did: { type: 'string' }, publicKeyHex: { type: 'string', pattern: '^[a-fA-F0-9]{64}$' },
        } } } } },
        responses: {
          '400': { description: 'invalid_public_key: publicKeyHex is not 64 hex characters', content: { 'application/json': { schema: { '$ref': '#/components/schemas/Error' } } } },
          '403': { description: 'first_registration_locked: the DID has no key on record', content: { 'application/json': { schema: { '$ref': '#/components/schemas/KeyRegistrationRefusal' } } } },
          '404': { description: 'did_not_found: the DID is not registered', content: { 'application/json': { schema: { '$ref': '#/components/schemas/Error' } } } },
          '410': { description: 'key_replacement_moved: the DID has a key on record', content: { 'application/json': { schema: { '$ref': '#/components/schemas/KeyRegistrationRefusal' } } } },
          '422': { description: 'validation_error: did or publicKeyHex is missing', content: { 'application/json': { schema: { '$ref': '#/components/schemas/Error' } } } },
        } },
    },
    '/vc/verify-binding': {
      post: { tags: ['attestation-and-hackathon'], summary: 'Verify a holder signed the challenge nonce', operationId: 'verifyVCBinding',
        description: 'For a service that wants to know whether the agent in front of it holds the key of a DID: get a nonce from GET /vc/challenge, give it to the agent, '
          + 'send its signature here with your own name as `audience`. A signature the agent gave to somebody else is refused.',
        requestBody: { required: true, content: { 'application/json': { schema: { '$ref': '#/components/schemas/VCBindingRequest' } } } },
        responses: {
          '200': { description: 'The agent holds the key and signed for this audience', content: { 'application/json': { schema: { '$ref': '#/components/schemas/VCBindingResult' } } } },
          '401': { description: 'invalid_signature, nonce_only_signature (the agent signed the nonce alone)', content: { 'application/json': { schema: { '$ref': '#/components/schemas/VCBindingResult' } } } },
          '403': { description: 'did_mismatch, did_revoked', content: { 'application/json': { schema: { '$ref': '#/components/schemas/VCBindingResult' } } } },
          '404': { description: 'nonce_not_found, did_not_found, no_public_key', content: { 'application/json': { schema: { '$ref': '#/components/schemas/VCBindingResult' } } } },
          '409': { description: 'nonce_already_used', content: { 'application/json': { schema: { '$ref': '#/components/schemas/VCBindingResult' } } } },
          '410': { description: 'nonce_expired', content: { 'application/json': { schema: { '$ref': '#/components/schemas/VCBindingResult' } } } },
          '422': { description: 'validation_error: a field is missing or malformed; audience_required' },
        } },
    },
  },
  tags: [
    { name: 'agent-scoring',           description: 'Wallet risk scoring + score-free samples' },
    { name: 'sybil-detection',         description: 'On-chain sybil-cluster detection' },
    { name: 'market-integrity',        description: 'Polymarket/Kalshi integrity checks + feed + events' },
    { name: 'skill-verification',      description: 'VerifiedSkillCredential audit + issue + verify + anchor' },
    { name: 'credential-issuance',     description: 'Generic VC issuance + verify' },
    { name: 'shopping-vc',             description: 'BuyerAgentCredential receipt + verify + issue' },
    { name: 'travel-vc',               description: 'TravelAgentCredential trip + verify + issue' },
    { name: 'salesguard',              description: 'Brand/Product/Reseller registration + verify' },
    { name: 'prediction-markets',      description: 'Wallet-link + leaderboard + PredictionTrackCredential' },
    { name: 'transparency',            description: 'TrustProof history + health + info' },
    { name: 'agent-graph',             description: 'Endorsement graph score/neighbours/stats' },
    { name: 'agent-flags',             description: 'Anomaly flag tracking + record' },
    { name: 'aae-evaluation',          description: 'AAE permission evaluation' },
    { name: 'attestation-and-hackathon', description: 'Wallet attestation + challenge-response + hackathon' },
  ],
};

export default spec;
