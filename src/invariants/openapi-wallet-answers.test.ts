// Enforces docs/invariants/openapi-wallet-answers.md: the OpenAPI document
// describes the answers of POST /api/wallet/attest and
// GET /api/wallet/attest/{did} with the fields and types the routes return.
//
// The real handlers answer, with real signatures. The balance reads and the
// database are stubbed. The document is read as it is served.
import { generateKeyPairSync, randomBytes, sign as edSign } from 'node:crypto';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { holderProofText, MOLTRUST_AUDIENCE } from '../lib/holder-proof.js';
import { comparison, servedDocument } from './openapi-schema.js';

type Row = Record<string, any>;
const DID = 'did:moltrust:1111222233334444';
const REVOKED_DID = 'did:moltrust:aaaabbbbccccdddd';
const agent = generateKeyPairSync('ed25519');
const agentHex = (agent.publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12).toString('hex');
const nonces = new Map<string, Row>();
const attestations = new Map<string, Row>();

vi.mock('viem', async (orig) => ({
  ...(await orig<typeof import('viem')>()),
  createPublicClient: () => ({ readContract: async () => 60_440_000n }),
}));

const query = vi.fn(async (sql: string, p: any[] = []) => {
  const rows = (r: Row[]) => ({ rows: r, rowCount: r.length });
  if (sql.includes('FROM vc_challenges')) return rows(nonces.has(p[0]) ? [nonces.get(p[0])!] : []);
  if (sql.includes('UPDATE vc_challenges')) { nonces.get(p[0])!.used = true; return { rows: [], rowCount: 1 }; }
  if (sql.includes('revoked_at')) {
    return rows([p[0]].flat().includes(REVOKED_DID) ? [{ did: REVOKED_DID, revoked_at: new Date(), revocation_reason: 'key_compromise' }] : []);
  }
  if (sql.includes('FROM agents')) return rows(p[0] === DID ? [{ public_key_hex: agentHex }] : []);
  if (sql.includes('INSERT INTO wallet_attestations')) {
    // total_usdc is NUMERIC(12,2), which node-postgres returns as a string.
    attestations.set(p[0], { did: p[0], wallet: p[1], total_usdc: Number(p[2]).toFixed(2), wallet_score: p[3], attested_at: new Date() });
    return rows([]);
  }
  if (sql.includes('FROM wallet_attestations')) return rows(attestations.has(p[0]) ? [attestations.get(p[0])!] : []);
  throw new Error(`unexpected query: ${sql.slice(0, 60)}`);
});
vi.mock('../services/db.js', () => ({ query, default: { query, connect: async () => ({ query, release: () => {} }) } }));

const { default: wallet } = await import('../routes/wallet.js');
const { predictionWalletMessage } = await import('../services/wallet-proof.js');

const doc = await servedDocument();
const { departures, described } = comparison(doc.components.schemas);

const account = privateKeyToAccount(generatePrivateKey());
const WALLET = account.address.toLowerCase();
/** `METHOD /path` as in the document -> answers with status 200. */
const answers: Record<string, Row[]> = {};

async function call(operation: string, path: string, body?: Row): Promise<void> {
  const res = await wallet.request(path, body
    ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : undefined);
  const answer = await res.json() as Row;
  expect(res.status, `${operation}: ${JSON.stringify(answer)}`).toBe(200);
  (answers[operation] ??= []).push(answer);
}

beforeAll(async () => {
  const nonce = randomBytes(32).toString('hex');
  nonces.set(nonce, { id: 1, did: DID, expires_at: new Date(Date.now() + 300_000).toISOString(), used: false });
  const text = holderProofText({ purpose: '/api/wallet/attest', audience: MOLTRUST_AUDIENCE }, DID, nonce);
  // Without a DID the answer has `did: null`. With one it is stored and can be looked up.
  await call('POST /api/wallet/attest', '/api/wallet/attest', { wallet: WALLET });
  await call('POST /api/wallet/attest', '/api/wallet/attest', {
    wallet: WALLET, did: DID,
    proof: { nonce, signatureB64url: edSign(null, Buffer.from(text), agent.privateKey).toString('base64url') },
    walletSignature: await account.signMessage({ message: predictionWalletMessage('attest', WALLET, DID, nonce) }),
  });
  attestations.set(REVOKED_DID, { ...attestations.get(DID)!, did: REVOKED_DID });
  await call('GET /api/wallet/attest/{did}', `/api/wallet/attest/${DID}`);
  await call('GET /api/wallet/attest/{did}', `/api/wallet/attest/${REVOKED_DID}`);
});

const operations = Object.entries(doc.paths)
  .filter(([path]) => path.startsWith('/api/wallet/'))
  .flatMap(([path, item]) => Object.entries(item).map(([method, op]) => ({
    operation: `${method.toUpperCase()} ${path}`,
    schema: op.responses['200']?.content?.['application/json']?.schema ?? {},
  })));

describe('invariant: the OpenAPI document describes the wallet answers the routes give', () => {
  it('every wallet route is in the document and called here', () => {
    const served = wallet.routes.map(({ method, path }) => `${method} ${path.replace(/:(\w+)/g, '{$1}')}`).sort();
    expect(operations.map(({ operation }) => operation).sort()).toEqual(served);
    expect(Object.keys(answers).sort()).toEqual(served);
  });

  it.each(operations)('$operation: every field of the answer is described, with its type', ({ operation, schema }) => {
    expect(answers[operation].flatMap((a) => departures(schema, a, new Set()))).toEqual([]);
  });

  it.each(operations)('$operation: every field described occurs in an answer', ({ operation, schema }) => {
    const seen = new Set<string>();
    for (const a of answers[operation]) departures(schema, a, seen);
    expect(described(schema)).not.toEqual([]); // a schema without fields describes nothing
    expect(described(schema).filter((f) => !seen.has(f))).toEqual([]);
  });
});
