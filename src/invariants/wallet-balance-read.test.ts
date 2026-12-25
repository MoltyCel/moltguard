// Enforces docs/invariants/wallet-balance-read.md: POST /api/wallet/attest gives
// a score only when both chains answered. A chain that cannot be read is a 503,
// and the stored attestation stays as it was.
//
// The real handler and the real viem client, with real signatures. The chain
// endpoints are stubbed at `fetch`, the database at `query`.
import { generateKeyPairSync, randomBytes, sign as edSign } from 'node:crypto';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { holderProofText, MOLTRUST_AUDIENCE } from '../lib/holder-proof.js';

type Row = Record<string, any>;
type Chain = 'base' | 'matic';
const DID = 'did:moltrust:1111222233334444';
const agent = generateKeyPairSync('ed25519');
const agentHex = (agent.publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12).toString('hex');
const account = privateKeyToAccount(generatePrivateKey());
const WALLET = account.address.toLowerCase();

const nonces = new Map<string, Row>();
let stored: Row;
let writes = 0;

const query = vi.fn(async (sql: string, p: any[] = []) => {
  const rows = (r: Row[]) => ({ rows: r, rowCount: r.length });
  if (sql.includes('FROM vc_challenges')) return rows(nonces.has(p[0]) ? [nonces.get(p[0])!] : []);
  if (sql.includes('UPDATE vc_challenges')) { nonces.get(p[0])!.used = true; return { rows: [], rowCount: 1 }; }
  if (sql.includes('revoked_at')) return rows([]);
  if (sql.includes('FROM agents')) return rows(p[0] === DID ? [{ public_key_hex: agentHex }] : []);
  if (sql.includes('INTO wallet_attestations')) {
    writes++;
    stored = { did: p[0], wallet: p[1], total_usdc: p[2], wallet_score: p[3] };
    return rows([]);
  }
  throw new Error(`unexpected query: ${sql.slice(0, 60)}`);
});
vi.mock('../services/db.js', () => ({ query, default: { query, connect: async () => ({ query, release: () => {} }) } }));

/** What an endpoint does with one JSON-RPC call. */
type Endpoint = (id: number) => Response;
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const holds = (usdc: number): Endpoint => (id) =>
  json({ jsonrpc: '2.0', id, result: `0x${(BigInt(usdc) * 1_000_000n).toString(16).padStart(64, '0')}` });
const OUTAGES: Record<string, Endpoint> = {
  'no connection': () => { throw new TypeError('fetch failed'); },
  'HTTP 503': () => new Response('unavailable', { status: 503 }),
  'JSON-RPC error': (id) => json({ jsonrpc: '2.0', id, error: { code: -32005, message: 'limit exceeded' } }),
  'empty result': (id) => json({ jsonrpc: '2.0', id, result: '0x' }),
};
const endpoints = {} as Record<Chain, Endpoint>;
vi.stubGlobal('fetch', async (input: string | URL | Request, init?: RequestInit) => {
  const url = new URL(input instanceof Request ? input.url : input);
  const chain = url.pathname.slice(1) as Chain;
  if (url.host !== '1rpc.io' || !endpoints[chain]) throw new Error(`unexpected request: ${url}`);
  const raw = init?.body ?? await (input as Request).text();
  return endpoints[chain](JSON.parse(String(raw)).id);
});
// The outage is logged; the log is not what is tested here.
vi.spyOn(console, 'error').mockImplementation(() => {});
afterAll(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const { default: wallet } = await import('../routes/wallet.js');
const { default: openapi } = await import('../routes/openapi.js');
const { predictionWalletMessage } = await import('../services/wallet-proof.js');

async function attest(did?: string): Promise<{ status: number; body: Row }> {
  const body: Row = { wallet: WALLET };
  if (did) {
    const nonce = randomBytes(32).toString('hex');
    nonces.set(nonce, { id: 1, did, expires_at: new Date(Date.now() + 300_000).toISOString(), used: false });
    const text = holderProofText({ purpose: '/api/wallet/attest', audience: MOLTRUST_AUDIENCE }, did, nonce);
    body.did = did;
    body.proof = { nonce, signatureB64url: edSign(null, Buffer.from(text), agent.privateKey).toString('base64url') };
    body.walletSignature = await account.signMessage({ message: predictionWalletMessage('attest', WALLET, did, nonce) });
  }
  const res = await wallet.request('/api/wallet/attest', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
  return { status: res.status, body: await res.json() as Row };
}

const BEFORE = { did: DID, wallet: WALLET, total_usdc: 600, wallet_score: 20 };
beforeEach(() => {
  endpoints.base = holds(400);
  endpoints.matic = holds(200);
  stored = { ...BEFORE };
  writes = 0;
});

const cases = Object.keys(OUTAGES).flatMap((outage) =>
  ([['base'], ['matic'], ['base', 'matic']] as Chain[][]).map((down) => ({ outage, down, chains: down.join(' and ') })));

describe('invariant: a wallet score needs a balance from every chain', () => {
  it.each(cases)('$outage on $chains: 503 without a score, the stored row stays', async ({ outage, down }) => {
    for (const chain of down) endpoints[chain] = OUTAGES[outage];
    const refused = { status: 503, body: { error: 'balance_unavailable', message: expect.stringMatching(/ Reference: err_[0-9a-f]{16}$/) } }; // no balance, no score
    const [view, attestation] = [await attest(), await attest(DID)];
    expect({ view, attestation, writes, stored }).toEqual({ view: refused, attestation: refused, writes: 0, stored: BEFORE });
  }, 20_000);

  it('an empty wallet is a result: 200 with score 0, and the row is replaced', async () => {
    endpoints.base = holds(0);
    endpoints.matic = holds(0);
    const { status, body } = await attest(DID);
    expect(status).toBe(200);
    expect(body).toMatchObject({ total_usdc: 0, wallet_score: 0, skin_in_the_game: false });
    expect(writes).toBe(1);
    expect(stored).toMatchObject({ did: DID, total_usdc: 0, wallet_score: 0 });
  });

  it('both chains answer: 200 with the sum', async () => {
    const { status, body } = await attest();
    expect(status).toBe(200);
    expect(body).toMatchObject({ usdc_base: 400, usdc_polygon: 200, total_usdc: 600, wallet_score: 20 });
  });

  it('the OpenAPI document names the 503 and its error code', async () => {
    const doc = await (await openapi.request('/openapi.json')).json() as Row;
    expect(doc.paths['/api/wallet/attest'].post.responses['503']?.description).toContain('balance_unavailable');
  });
});
