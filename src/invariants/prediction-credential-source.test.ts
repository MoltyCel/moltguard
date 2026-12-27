// Enforces docs/invariants/prediction-credential-source.md: a
// PredictionTrackCredential names the platform and the period its figures come
// from, whatever the caller sent and whenever the wallet was registered.
//
// The real handlers answer. The database is one row; Polymarket is stubbed with
// recorded answers, the one for the first trade from 2026-12-24.
import { generateKeyPairSync, randomBytes, sign as edSign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { holderProofText, MOLTRUST_AUDIENCE } from '../lib/holder-proof.js';

type Row = Record<string, any>;
const DID = 'did:moltrust:owner00000000001';
const agent = generateKeyPairSync('ed25519');
const agentHex = (agent.publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12).toString('hex');
const account = privateKeyToAccount(generatePrivateKey());
const WALLET = account.address.toLowerCase();

let wallet: Row;
let queries: string[];
let nonces: Map<string, Row>;
const signed: Row[] = [];

vi.mock('../services/db.js', () => ({
  query: vi.fn(async (sql: string, p: any[] = []) => {
    queries.push(sql);
    const rows = (r: Row[]) => ({ rows: r, rowCount: r.length });
    if (sql.includes('FROM vc_challenges')) return rows(nonces.has(p[0]) ? [nonces.get(p[0])!] : []);
    if (sql.includes('UPDATE vc_challenges')) return { rows: [], rowCount: 1 };
    if (sql.includes('revoked_at')) return rows([]);
    if (sql.includes('FROM agents')) return rows([{ public_key_hex: agentHex }]);
    if (sql.includes('prediction_market_events')) return rows([]);
    if (sql.includes('prediction_wallets')) return rows([wallet]);
    throw new Error(`unexpected query: ${sql.slice(0, 60)}`);
  }),
}));
vi.mock('../services/credential.js', async (orig) => ({
  ...(await orig<typeof import('../services/credential.js')>()),
  createJWS: vi.fn(async (payload: Row) => { signed.push(payload); return 'header.payload.signature'; }),
}));

const { default: prediction, vcPredictionRoute } = await import('../routes/prediction.js');
const { clearWalletActivityCache } = await import('../services/polymarket-wallet.js');
const { predictionWalletMessage } = await import('../services/wallet-proof.js');

const recorded = (name: string): Row =>
  JSON.parse(readFileSync(join(import.meta.dirname, '..', 'services', 'fixtures', 'polymarket', name), 'utf8')
    .replaceAll('0x56687bf447db6ffa42ffe2204a05edaa20f55839', WALLET));
const answer: Record<string, Row> = {
  '/v2/activity': recorded('v2-activity.json'),
  '/v2/user-stats': recorded('v2-user-stats.json'),
  '/v2/user-volume': recorded('v2-user-volume.json'),
};
let first: () => Response;

const realFetch = globalThis.fetch;
beforeEach(() => {
  wallet = { address: WALLET, platform: 'polymarket', linked_did: null, total_bets: 16002, total_volume: '20066524.35821',
    net_pnl: '22053933.752321', prediction_score: 80, score_breakdown: {}, last_synced: new Date(),
    created_at: new Date('2026-04-01T00:00:00Z') };
  queries = [];
  nonces = new Map();
  signed.length = 0;
  clearWalletActivityCache();
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  first = () => Response.json(recorded('v2-activity-first.json'));
  globalThis.fetch = (async (url: string) => {
    const { pathname, searchParams } = new URL(String(url));
    return searchParams.get('sort_direction') === 'ASC' ? first() : Response.json(answer[pathname]);
  }) as typeof fetch;
});
afterAll(() => { globalThis.fetch = realFetch; vi.restoreAllMocks(); });

const post = async (app: any, path: string, body: Row) => {
  const r = await app.request(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  return { status: r.status as number, body: (await r.json()) as Row };
};
const link = (body: Row = {}) => post(prediction, '/wallet-link', { address: WALLET, ...body });
async function issue(body: Row = {}) {
  const nonce = randomBytes(32).toString('hex');
  nonces.set(nonce, { id: 1, did: DID, expires_at: new Date(Date.now() + 300_000).toISOString(), used: false });
  return post(vcPredictionRoute, '/issue', {
    address: WALLET, did: DID,
    proof: { nonce, signatureB64url: edSign(null, Buffer.from(holderProofText({ purpose: '/vc/prediction/issue', audience: MOLTRUST_AUDIENCE }, DID, nonce)), agent.privateKey).toString('base64url') },
    walletSignature: await account.signMessage({ message: predictionWalletMessage('issue', WALLET, DID, nonce) }),
    ...body,
  });
}

describe('the platform is the one the figures come from', () => {
  it.each(['kalshi', 'Kalshi', '', null, 5])('wallet-link with platform %j: 400, nothing read or stored', async (platform) => {
    const r = await link({ platform });
    expect(r).toMatchObject({ status: 400, body: { error: 'unsupported_platform' } });
    expect(queries).toEqual([]);
  });

  it('issue with platform kalshi: 400, nothing signed', async () => {
    expect(await issue({ platform: 'kalshi' })).toMatchObject({ status: 400, body: { error: 'unsupported_platform' } });
    expect(signed).toEqual([]);
  });

  it.each([{}, { platform: 'polymarket' }])('%j is accepted', async (body) => {
    expect(await link(body)).toMatchObject({ status: 200, body: { platform: 'polymarket', synced: true } });
    expect(await issue(body)).toMatchObject({ status: 200 });
  });

  it('a wallet stored under another name: every answer and the credential say polymarket', async () => {
    wallet.platform = 'kalshi';
    expect((await link()).body.platform).toBe('polymarket');
    expect(((await (await prediction.request(`/wallet/${WALLET}`)).json()) as Row).platform).toBe('polymarket');
    await issue();
    expect(signed[0].credentialSubject.platform).toBe('polymarket');
  });
});

describe('the period is the one the figures cover', () => {
  it('starts with the first trade, not with the registration', async () => {
    expect((await issue()).status).toBe(200);
    expect(signed[0].credentialSubject.period).toEqual({
      from: '2024-10-14T15:15:52.000Z', to: wallet.last_synced.toISOString(),
    });
  });

  it.each<[string, () => Response]>([
    ['Polymarket answers 503', () => new Response('', { status: 503 })],
    ['no connection', () => { throw new TypeError('fetch failed'); }],
    ['no trade', () => Response.json({ data: [] })],
    ['a trade of another wallet of the account', () => {
      const other = recorded('v2-activity-first.json');
      other.data[0].proxy_wallet = '0x' + 'cd'.repeat(20);
      return Response.json(other);
    }],
    ['the list from the newest trade on, limit and order ignored', () => Response.json(answer['/v2/activity'])],
  ])('%s: issued without a start', async (_name, reply) => {
    first = reply;
    expect((await issue()).status).toBe(200);
    expect(signed[0].credentialSubject.period).toEqual({ to: wallet.last_synced.toISOString() });
  });
});
