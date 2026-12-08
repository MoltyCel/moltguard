// Attack tests for the payment claims (docs/claims/register.json), against the
// whole app with x402 enabled. The real middleware and the real verifier run;
// only LAB_PAYMENT is accepted as paid, every other header goes to the real
// verifier, whose facilitator and chain calls meet the refused network.
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { generateKeyPairSync, sign as edSign } from 'node:crypto';

vi.mock('../services/db.js', async () => (await import('./lab.js')).dbModule());
vi.mock('../services/x402-verify.js', async (io) => (await import('./lab.js')).x402VerifyModule(io));

const lab = await import('./lab.js');
const MARKET = '0x' + '5a'.repeat(32);
lab.writeRadarStore({
  [MARKET]: {
    conditionId: MARKET, question: 'lab market', slug: 'lab', endDate: '2999-01-01',
    identifiedWallets: 6, distinctOperators: 1, concentration: 1, dominantOperator: 'op',
    dominantWallets: 6, netDirection: 'YES', netSize: 10, currentValueUsd: 100, flag: null,
    operators: [{ operator: 'op', walletCount: 6, identitySource: 'erc8004' }],
  },
});
const app = await lab.loadApp({ X402_ENABLED: 'true' });
const { X402_PRICES } = await import('../middleware/x402-prices.js');

const WALLET = '0x' + '1'.repeat(40);
const paid = { 'PAYMENT-SIGNATURE': lab.LAB_PAYMENT };
const postJson = (body: unknown, headers: Record<string, string> = {}) =>
  ({ method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });

const MOLCHECK_OK = { mandate: { profile: 'commerce' }, transaction: { amount: 1 } };
const MOLCHECK_VERDICT = {
  verdict: 'DENY', reason: 'lab', grant_index: null, trace: [],
  record: { core: { enforce_version: '3.0' }, core_digest: 'sha256:' + 'ab'.repeat(32) },
};

beforeEach(() => {
  lab.resetStubs();
  lab.db.reset();
  lab.payments.reset();
  // Gamma knows every market the tests name; whether a handler then runs is
  // what the assertions look at.
  lab.stub('https://gamma-api.polymarket.com/markets/', () => lab.json({ id: '123456', question: 'q' }));
});

/** Outbound calls other than the market-existence lookup the middleware makes. */
const handlerCalls = () => lab.outbound.filter((u) => !u.startsWith('https://gamma-api.polymarket.com/'));

const PAID_ROUTES: Array<[string, string, RequestInit | undefined]> = [
  ['GET /api/agent/score/:address', `/api/agent/score/${WALLET}`, undefined],
  ['GET /api/agent/detail/:address', `/api/agent/detail/${WALLET}`, undefined],
  ['GET /api/sybil/scan/:address', `/api/sybil/scan/${WALLET}`, undefined],
  ['GET /api/market/check/:marketId', '/api/market/check/123456', undefined],
  ['GET /radar/market/:id', `/radar/market/${MARKET}`, undefined],
  ['POST /api/credential/issue', '/api/credential/issue', postJson({ address: WALLET })],
  ['POST /api/molcheck/check', '/api/molcheck/check', postJson(MOLCHECK_OK)],
  ['POST /vc/skill/issue', '/vc/skill/issue', postJson({ authorDID: 'did:web:a.example', repositoryUrl: 'https://github.com/o/r' })],
];

describe('G001: paid routes answer 402 without a valid payment', () => {
  for (const [route, path, init] of PAID_ROUTES) {
    it(`G001: ${route} without payment is 402 and the handler does not run`, async () => {
      const res = await app.request(path, init);
      expect(res.status).toBe(402);
      expect(handlerCalls()).toEqual([]);
      expect(lab.db.log.filter((q) => !/request_log|ip_geo|gate_decisions/.test(q.text))).toEqual([]);
    });
  }

  it('G001: GET /api/agent/detail/:address with a forged EIP-3009 payment is 402', async () => {
    const now = Math.floor(Date.now() / 1000);
    const forged = Buffer.from(JSON.stringify({
      x402Version: 2,
      accepted: { scheme: 'exact', network: 'eip155:8453', asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
        amount: '10000', payTo: lab.LAB_PAY_TO, maxTimeoutSeconds: 60 },
      payload: {
        signature: '0x' + '11'.repeat(65),
        authorization: { from: WALLET, to: lab.LAB_PAY_TO, value: '10000', validAfter: String(now - 60),
          validBefore: String(now + 600), nonce: '0x' + 'a1'.repeat(32) },
      },
    })).toString('base64');
    const res = await app.request(`/api/agent/detail/${WALLET}`, { headers: { 'PAYMENT-SIGNATURE': forged } });
    expect(res.status).toBe(402);
    expect(lab.outbound.filter((u) => u.includes('blockscout') || u.includes('rpc.lab'))).toEqual([]);
  });

  it('G001: GET /api/agent/score/:address with a garbage payment header is 402', async () => {
    const res = await app.request(`/api/agent/score/${WALLET}`, { headers: { 'X-PAYMENT': 'Zm9vYmFy' } });
    expect(res.status).toBe(402);
    expect(handlerCalls()).toEqual([]);
  });

  for (const spelling of [`/api/%61gent/score/${WALLET}`, `//api/agent/score/${WALLET}`, `/api/agent/score/${WALLET}/`,
    `/api/agent//detail/${WALLET}`, `/api/sybil/scan/${WALLET}%2F`]) {
    it(`G001: GET /api/agent/score/:address spelled ${spelling} is not served for free`, async () => {
      const res = await app.request(spelling);
      expect(res.status).not.toBe(200);
      expect([400, 402, 404]).toContain(res.status);
      expect(handlerCalls()).toEqual([]);
    });
  }

  it('G001: HEAD /api/agent/detail/:address without payment is 402', async () => {
    const res = await app.request(`/api/agent/detail/${WALLET}`, { method: 'HEAD' });
    expect(res.status).toBe(402);
    expect(handlerCalls()).toEqual([]);
  });

  it('G001 silence: GET /api/agent/detail/:address with a verified payment is served', async () => {
    lab.stubChain({ block: 23_000_001 });
    const res = await app.request(`/api/agent/detail/${WALLET}`, { headers: paid });
    expect(res.status).toBe(200);
    expect((await res.json()).wallet).toBe(WALLET);
    expect(lab.payments.committed).toBe(1);
  });
});

describe('G002: free routes answer without payment', () => {
  it('G002: GET /api/agent/sample is served without payment', async () => {
    const res = await app.request('/api/agent/sample');
    expect(res.status).toBe(200);
  });

  it('G002: POST /api/credential/verify is served without payment', async () => {
    const res = await app.request('/api/credential/verify', postJson({ jws: 'a.b.c' }));
    expect(res.status).toBe(200);
    expect((await res.json()).valid).toBe(false);
  });

  it('G002: GET /radar/clusters is served without payment', async () => {
    const res = await app.request('/radar/clusters');
    expect(res.status).toBe(200);
  });

  it('G002: POST /api/credential/verify with a trailing slash still asks no payment', async () => {
    const res = await app.request('/api/credential/verify/', postJson({ jws: 'a.b.c' }));
    expect(res.status).not.toBe(402);
  });

  it('G002 silence: GET /radar/clusters is free while GET /api/agent/score/:address next to it still answers 402', async () => {
    expect((await app.request('/radar/clusters')).status).toBe(200);
    expect((await app.request(`/api/agent/score/${WALLET}`)).status).toBe(402);
  });
});

describe('G011: a 402 states the price', () => {
  for (const [route, path, init, key] of [
    ['GET /radar/market/:id', `/radar/market/${MARKET}`, undefined, 'GET /radar/market'],
    ['POST /api/credential/issue', '/api/credential/issue', postJson({ address: WALLET }), 'POST /api/credential/issue'],
  ] as const) {
    it(`G011: ${route} 402 carries the table price in body and header`, async () => {
      const res = await app.request(path, init);
      expect(res.status).toBe(402);
      const body = await res.json();
      const header = JSON.parse(Buffer.from(res.headers.get('PAYMENT-REQUIRED') ?? '', 'base64').toString());
      const expected = String(Math.round(X402_PRICES[key] * 1e6));
      expect(body.accepts[0].amount).toBe(expected);
      expect(header.accepts[0].amount).toBe(expected);
      expect(header.accepts[0].payTo.toLowerCase()).toBe(lab.LAB_PAY_TO.toLowerCase());
    });
  }

  it('G011 silence: GET /radar/market/:id with a verified payment is served, not quoted', async () => {
    const res = await app.request(`/radar/market/${MARKET}`, { headers: paid });
    expect(res.status).toBe(200);
    expect((await res.json()).conditionId).toBe(MARKET);
    expect(lab.payments.committed).toBe(1);
  });
});

describe('G005: an empty hit on GET /api/agent/score/:address is answered but not charged', () => {
  it('G005: GET /api/agent/score/:address for a never-used address gives score 0 and releases the payment uncommitted', async () => {
    lab.stubChain({ block: 23_000_100 });
    const empty = '0x' + '2'.repeat(40);
    const res = await app.request(`/api/agent/score/${empty}`, { headers: paid });
    expect(res.status).toBe(200);
    expect((await res.json()).score).toBe(0);
    expect(res.headers.get('X-MolTrust-Charged')).toMatch(/^no; reason=empty/);
    expect(lab.payments.committed).toBe(0);
    expect(lab.payments.released).toBe(1);
  });

  it('G005: GET /api/agent/score/:address for a never-used address in mixed case is not charged either', async () => {
    lab.stubChain({ block: 23_000_101 });
    const empty = '0x' + 'aBcD'.repeat(10);
    const res = await app.request(`/api/agent/score/${empty}`, { headers: paid });
    expect(res.status).toBe(200);
    expect(lab.payments.committed).toBe(0);
  });

  it('G005 silence: GET /api/agent/score/:address for an address with history is charged and carries a receipt', async () => {
    const used = '0x' + '3'.repeat(40);
    const day = Math.floor(Date.now() / 1000) - 200 * 86400;
    lab.stubChain({
      block: 23_000_102, usdcMicro: 50_000_000n,
      txs: [{ hash: '0x' + '01'.repeat(32), from: '0x' + '9'.repeat(40), to: used, value: '1000', timeStamp: String(day) }],
    });
    const res = await app.request(`/api/agent/score/${used}`, { headers: paid });
    expect(res.status).toBe(200);
    expect(res.headers.get('X-MolTrust-Charged')).toBe('yes');
    const receipt = (await res.json()).receipt;
    expect(receipt.settlement.tx).toMatch(/^0x[0-9a-f]{64}$/);
    expect(typeof receipt.evaluated_at_block).toBe('number');
    expect(lab.payments.committed).toBe(1);
  });
});

describe('G017: POST /api/molcheck/check refuses before any payment is taken', () => {
  const refused: Array<[string, string, number]> = [
    ['invalid JSON', '{"mandate":', 400],
    ['profile ads', JSON.stringify({ mandate: { profile: 'ads' }, transaction: {} }), 400],
    ['malformed prev_core_digest', JSON.stringify({ ...MOLCHECK_OK, prev_core_digest: 'sha256:xyz' }), 400],
    ['a body over 64 KiB', JSON.stringify({ ...MOLCHECK_OK, pad: 'x'.repeat(70_000) }), 400],
    ['a JSON array', '[1,2]', 400],
  ];
  for (const [name, body, status] of refused) {
    it(`G017: POST /api/molcheck/check with ${name} is refused, nothing verified or forwarded`, async () => {
      const res = await app.request('/api/molcheck/check', {
        method: 'POST', headers: { 'Content-Type': 'application/json', ...paid }, body,
      });
      expect(res.status).toBe(status);
      expect(lab.payments.verified).toBe(0);
      expect(lab.payments.committed).toBe(0);
      expect(lab.outbound).toEqual([]);
    });
  }

  for (const did of [undefined, 'did:moltrust:XYZ', 'did:web:operator.example']) {
    it(`G017: POST /api/molcheck/check with operator DID ${did ?? 'unset'} is 503 before payment`, async () => {
      const prev = process.env.MOLTRUST_GATE_OPERATOR_DID;
      if (did === undefined) delete process.env.MOLTRUST_GATE_OPERATOR_DID;
      else process.env.MOLTRUST_GATE_OPERATOR_DID = did;
      try {
        const res = await app.request('/api/molcheck/check', postJson(MOLCHECK_OK, paid));
        expect(res.status).toBe(503);
        expect((await res.json()).error).toBe('molcheck_not_configured');
        expect(lab.payments.verified).toBe(0);
        expect(lab.outbound).toEqual([]);
      } finally {
        process.env.MOLTRUST_GATE_OPERATOR_DID = prev;
      }
    });
  }

  it('G017 silence: POST /api/molcheck/check with a well-formed body is forwarded and settled after the verdict', async () => {
    lab.stub('http://127.0.0.1:8000/enforce/check', () => lab.json(MOLCHECK_VERDICT));
    const res = await app.request('/api/molcheck/check', postJson(MOLCHECK_OK, paid));
    expect(res.status).toBe(200);
    expect((await res.json()).verdict).toBe('DENY');
    expect(lab.payments.committed).toBe(1);
  });
});

describe('G018: POST /api/molcheck/check names the operator, not the caller', () => {
  it('G018: POST /api/molcheck/check does not pass a caller-supplied X-MolTrust-DID upstream', async () => {
    let seen: { did: string | null; body: string } | null = null;
    lab.stub('http://127.0.0.1:8000/enforce/check', (_u, init) => {
      seen = { did: new Headers(init?.headers).get('X-MolTrust-DID'), body: String(init?.body) };
      return lab.json(MOLCHECK_VERDICT);
    });
    const raw = '{"mandate": {"profile":"commerce"},   "transaction": {"amount": 1}}';
    const res = await app.request('/api/molcheck/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-MolTrust-DID': 'did:moltrust:ffffffffffffffff', ...paid },
      body: raw,
    });
    expect(res.status).toBe(200);
    expect(seen).not.toBeNull();
    expect(seen!.did).toBe(lab.LAB_OPERATOR_DID);
    expect(seen!.body).toBe(raw);
  });
});

describe('G014: on a paid issuance route, payment is not identity', () => {
  it('G014: POST /vc/buyer-agent/issue with a verified payment but no holder proof signs nothing', async () => {
    const res = await app.request('/vc/buyer-agent/issue',
      postJson({ agentDID: 'did:moltrust:00000000000000cc', humanDID: 'did:web:h.example' }, paid));
    expect(res.status).toBe(401);
    const body = await res.json();
    expect(body.error).toBe('proof_required');
    expect(JSON.stringify(body)).not.toMatch(/jws|proof"\s*:\s*\{/);
  });

  it('G014: POST /vc/travel-agent/issue with a verified payment and a proof by a foreign key signs nothing', async () => {
    const victim = 'did:moltrust:00000000000000dd';
    const owner = generateKeyPairSync('ed25519');
    const attacker = generateKeyPairSync('ed25519');
    const ownerHex = (owner.publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12).toString('hex');
    const nonce = 'ee'.repeat(32);
    lab.db.on((text, params) => {
      if (text.includes('FROM vc_challenges WHERE nonce') && params[0] === nonce) {
        return { rows: [{ id: 1, did: null, expires_at: new Date(Date.now() + 60_000).toISOString(), used: false }] };
      }
      if (text.includes('SELECT public_key_hex FROM agents') && params[0] === victim) return { rows: [{ public_key_hex: ownerHex }] };
      return undefined;
    });
    const signatureB64url = edSign(null, Buffer.from(nonce, 'hex'), attacker.privateKey).toString('base64url');
    const res = await app.request('/vc/travel-agent/issue', postJson({
      agentDID: victim, principalDID: 'did:web:p.example', travelers: [{ name: 'x' }],
      proof: { nonce, signatureB64url },
    }, paid));
    expect(res.status).toBe(401);
    expect((await res.json()).error).toBe('invalid_signature');
  });
});
