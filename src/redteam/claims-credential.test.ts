// Attack tests for the signing claims: what POST /api/credential/verify accepts,
// what the issuers sign, what the caller's authorization envelope can change,
// and the signed MoltRadar feed.
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { generateKeyPairSync, sign as edSign } from 'node:crypto';

vi.mock('../services/db.js', async () => (await import('./lab.js')).dbModule());

const lab = await import('./lab.js');
const MARKET = '0x' + '6b'.repeat(32);
lab.writeRadarStore({
  [MARKET]: {
    conditionId: MARKET, question: 'lab market', slug: 'lab', endDate: '2999-01-01',
    identifiedWallets: 7, distinctOperators: 1, concentration: 0.9, dominantOperator: 'op-1',
    dominantWallets: 7, netDirection: 'NO', netSize: -12, currentValueUsd: 340, flag: 'single-operator',
    operators: [{ operator: 'op-1', walletCount: 7, identitySource: 'erc8004' }],
  },
}, '2026-12-01T00:00:00.000Z');
const app = await lab.loadApp();

const WALLET = '0x' + '4'.repeat(40);
const PRED_WALLET = '0x' + '7'.repeat(40);
const postJson = (body: unknown) =>
  ({ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

beforeEach(() => {
  lab.resetStubs();
  lab.db.reset();
  lab.stubChain({ block: 23_000_000 });
  lab.db.on((text, params) => (text.includes('FROM prediction_wallets') && params[0] === PRED_WALLET
    ? {
      rows: [{
        address: PRED_WALLET, platform: 'polymarket', linked_did: null, prediction_score: 61,
        score_breakdown: {}, total_bets: 12, total_volume: '100', net_pnl: '5', created_at: '2026-01-01T00:00:00Z',
      }],
    }
    : undefined));
});

const issuePrediction = (authorizationEnvelope?: unknown) =>
  app.request('/vc/prediction/issue', postJson({ address: PRED_WALLET, ...(authorizationEnvelope ? { authorizationEnvelope } : {}) }));

describe('G007: POST /api/credential/verify accepts only the MoltGuard signature', () => {
  const good = () => lab.signWithLabKey({ sub: 'did:pkh:eip155:8453:' + WALLET, iss: 'did:web:moltrust.ch', trustScore: 50 });

  it('G007: POST /api/credential/verify does not accept a JWS with a changed payload', async () => {
    const [h, , s] = good().split('.');
    const p = Buffer.from(JSON.stringify({ sub: 'did:pkh:eip155:8453:' + WALLET, iss: 'did:web:moltrust.ch', trustScore: 99 })).toString('base64url');
    const body = await (await app.request('/api/credential/verify', postJson({ jws: `${h}.${p}.${s}` }))).json();
    expect(body.valid).toBe(false);
    expect(body.payload).toBeNull();
  });

  it('G007: POST /api/credential/verify does not accept a JWS signed by another Ed25519 key', async () => {
    const other = generateKeyPairSync('ed25519');
    const h = Buffer.from(JSON.stringify({ alg: 'EdDSA', kid: 'did:web:moltrust.ch#moltguard-key-1' })).toString('base64url');
    const p = Buffer.from(JSON.stringify({ iss: 'did:web:moltrust.ch' })).toString('base64url');
    const s = edSign(null, Buffer.from(`${h}.${p}`), other.privateKey).toString('base64url');
    const body = await (await app.request('/api/credential/verify', postJson({ jws: `${h}.${p}.${s}` }))).json();
    expect(body.valid).toBe(false);
  });

  for (const [name, jws] of [
    ['alg none with an empty signature', `${Buffer.from('{"alg":"none"}').toString('base64url')}.${Buffer.from('{"iss":"did:web:moltrust.ch"}').toString('base64url')}.`],
    ['a truncated signature', () => good().slice(0, -10)],
    ['a non-JWS string', 'not-a-jws'],
    ['four segments', () => good() + '.x'],
  ] as const) {
    it(`G007: POST /api/credential/verify does not accept ${name}`, async () => {
      const token = typeof jws === 'function' ? jws() : jws;
      const body = await (await app.request('/api/credential/verify', postJson({ jws: token }))).json();
      expect(body.valid).toBe(false);
      expect(body.payload).toBeNull();
    });
  }

  it('G007: POST /api/credential/verify checks the jws nested in proof the same way', async () => {
    const [h, , s] = good().split('.');
    const p = Buffer.from('{"iss":"did:web:evil.example"}').toString('base64url');
    const body = await (await app.request('/api/credential/verify', postJson({ proof: { jws: `${h}.${p}.${s}` } }))).json();
    expect(body.valid).toBe(false);
  });

  it('G007 silence: POST /api/credential/verify accepts a JWS signed by the MoltGuard key, with its payload', async () => {
    const body = await (await app.request('/api/credential/verify', postJson({ jws: good() }))).json();
    expect(body.valid).toBe(true);
    expect(body.payload.trustScore).toBe(50);
  });
});

describe('G009: POST /api/credential/issue signs an Ed25519 compact JWS over the subject', () => {
  it('G009: POST /api/credential/issue JWS covers the subject; a changed score or subject no longer verifies', async () => {
    const res = await app.request('/api/credential/issue', postJson({ address: WALLET }));
    expect(res.status).toBe(200);
    const vc = await res.json();
    const jws: string = vc.proof.jws;
    expect(jws.split('.')).toHaveLength(3);
    expect(JSON.parse(Buffer.from(jws.split('.')[0], 'base64url').toString()).alg).toBe('EdDSA');
    const payload = lab.jwsPayload(jws);
    expect(payload.vc.trustScore).toBe(vc.credentialSubject.trustScore);
    const [h, , s] = jws.split('.');
    for (const forged of [{ ...payload, vc: { ...payload.vc, trustScore: 100 } }, { ...payload, sub: 'did:pkh:eip155:8453:0x' + '5'.repeat(40) }]) {
      expect(lab.jwsVerifies(`${h}.${Buffer.from(JSON.stringify(forged)).toString('base64url')}.${s}`)).toBe(false);
    }
  });

  it('G009 silence: POST /api/credential/issue JWS verifies untouched and names the requested address', async () => {
    const vc = await (await app.request('/api/credential/issue', postJson({ address: WALLET }))).json();
    expect(lab.jwsVerifies(vc.proof.jws)).toBe(true);
    expect(lab.jwsPayload(vc.proof.jws).sub).toBe(`did:pkh:eip155:8453:${WALLET}`);
  });
});

describe('G010: no signing key, no credential', () => {
  async function withoutKey<T>(fn: () => Promise<T>): Promise<T> {
    const prev = process.env.MOLTGUARD_SIGNING_KEY;
    delete process.env.MOLTGUARD_SIGNING_KEY;
    const warn = console.warn;
    const error = console.error;
    console.warn = () => undefined;
    console.error = () => undefined;
    try {
      return await fn();
    } finally {
      process.env.MOLTGUARD_SIGNING_KEY = prev;
      console.warn = warn;
      console.error = error;
    }
  }
  const noProof = (text: string) => {
    expect(text).not.toMatch(/UNSIGNED_/);
    expect(text).not.toMatch(/"jws"|JsonWebSignature2020|"signature"/);
  };

  it('G010: POST /api/credential/issue without a key fails and carries no proof', async () => {
    const res = await withoutKey(() => app.request('/api/credential/issue', postJson({ address: WALLET })));
    expect(res.status).toBeGreaterThanOrEqual(500);
    noProof(await res.text());
  });

  it('G010: POST /vc/prediction/issue without a key fails and carries no jws', async () => {
    const res = await withoutKey(() => issuePrediction());
    expect(res.status).toBeGreaterThanOrEqual(500);
    noProof(await res.text());
  });

  it('G010: GET /radar/clusters without a key fails rather than serving an unsigned feed', async () => {
    const res = await withoutKey(() => app.request('/radar/clusters'));
    expect(res.status).toBeGreaterThanOrEqual(500);
    noProof(await res.text());
  });

  it('G010 silence: with the key POST /api/credential/issue returns a verifying JWS', async () => {
    const vc = await (await app.request('/api/credential/issue', postJson({ address: WALLET }))).json();
    expect(lab.jwsVerifies(vc.proof.jws)).toBe(true);
  });
});

describe('G012: GET /radar/clusters is signed over exactly what it answers', () => {
  it('G012: GET /radar/clusters signature is a MoltGuard EdDSA JWS whose payload equals the signed fields', async () => {
    const body = await (await app.request('/radar/clusters')).json();
    expect(body.signature.algorithm).toBe('EdDSA');
    expect(body.signature.verificationMethod).toBe('did:web:moltrust.ch#moltguard-key-1');
    const header = JSON.parse(Buffer.from(body.signature.value.split('.')[0], 'base64url').toString());
    expect(header).toMatchObject({ alg: 'EdDSA', kid: 'did:web:moltrust.ch#moltguard-key-1' });
    expect(lab.jwsVerifies(body.signature.value)).toBe(true);
    expect(lab.jwsPayload(body.signature.value)).toEqual({ generated: body.generated, count: body.count, markets: body.markets });
  });

  it('G012: GET /radar/clusters signature does not cover a market altered after signing', async () => {
    const body = await (await app.request('/radar/clusters')).json();
    const [h, , s] = body.signature.value.split('.');
    const altered = { generated: body.generated, count: body.count, markets: body.markets.map((m: any) => ({ ...m, netDirection: 'YES' })) };
    expect(lab.jwsVerifies(`${h}.${Buffer.from(JSON.stringify(altered)).toString('base64url')}.${s}`)).toBe(false);
  });

  it('G012 silence: GET /radar/clusters lists the market and its signature verifies through POST /api/credential/verify', async () => {
    const body = await (await app.request('/radar/clusters')).json();
    expect(body.markets.map((m: any) => m.conditionId)).toEqual([MARKET]);
    const v = await (await app.request('/api/credential/verify', postJson({ jws: body.signature.value }))).json();
    expect(v.valid).toBe(true);
  });
});

describe('G019: the default envelope does not permit multi-segment actions', () => {
  for (const route of ['/vc/prediction/issue', '/api/credential/issue'] as const) {
    it(`G019: POST ${route} without an envelope signs one that denies commerce/purchase`, async () => {
      const res = route === '/vc/prediction/issue' ? await issuePrediction() : await app.request(route, postJson({ address: WALLET }));
      expect(res.status).toBe(200);
      const body = await res.json();
      const aae = (body.credential ?? body).credentialSubject.authorizationEnvelope;
      for (const action of ['commerce/purchase', 'payments/transfer', 'admin/keys']) {
        const r = await (await app.request('/vc/aae/evaluate', postJson({ authorizationEnvelope: aae, action }))).json();
        expect(r.allowed).toBe(false);
      }
    });
  }

  it('G019 silence: POST /vc/prediction/issue default envelope permits a single-segment action', async () => {
    const { credential } = await (await issuePrediction()).json();
    const r = await (await app.request('/vc/aae/evaluate',
      postJson({ authorizationEnvelope: credential.credentialSubject.authorizationEnvelope, action: 'read' }))).json();
    expect(r.allowed).toBe(true);
  });
});

describe('G021: the signed validity block is the service\'s own', () => {
  it('G021: POST /vc/prediction/issue ignores a caller validity naming another issuer and holder', async () => {
    const res = await issuePrediction({
      validity: { issuer: 'did:web:evil.example', holderBinding: 'did:web:evil.example', issuedAt: '2020-01-01T00:00:00Z',
        expiresAt: '2099-01-01T00:00:00Z', revocationEndpoint: 'https://evil.example/r' },
    });
    expect(res.status).toBe(200);
    const { jws } = await res.json();
    const signed = lab.jwsPayload(jws).credentialSubject;
    expect(signed.authorizationEnvelope.validity.issuer).toBe('did:web:moltrust.ch');
    expect(signed.authorizationEnvelope.validity.holderBinding).toBe(signed.id);
    expect(JSON.stringify(signed)).not.toMatch(/evil\.example|2099-01-01/);
  });

  it('G021: POST /api/credential/issue ignores a caller validity', async () => {
    const res = await app.request('/api/credential/issue', postJson({
      address: WALLET, authorizationEnvelope: { validity: { issuer: 'did:web:evil.example', holderBinding: 'did:web:evil.example' } },
    }));
    expect(res.status).toBe(200);
    const signed = lab.jwsPayload((await res.json()).proof.jws).vc.authorizationEnvelope;
    expect(signed.validity.issuer).toBe('did:web:moltrust.ch');
    expect(signed.validity.holderBinding).toBe(`did:pkh:eip155:8453:${WALLET}`);
  });

  it('G021 silence: POST /vc/prediction/issue without an override signs validity naming did:web:moltrust.ch and the subject', async () => {
    const { jws } = await (await issuePrediction()).json();
    const s = lab.jwsPayload(jws).credentialSubject;
    expect(s.authorizationEnvelope.validity).toMatchObject({ issuer: 'did:web:moltrust.ch', holderBinding: s.id });
  });
});

describe('G022: attenuationOnly can only be turned on', () => {
  it('G022: POST /vc/prediction/issue with delegation {allowed: true, attenuationOnly: false} signs neither', async () => {
    const res = await issuePrediction({ mandate: { delegation: { allowed: true, maxSubAgents: 0, maxDepth: 0, attenuationOnly: false } } });
    if (res.status === 200) {
      const d = lab.jwsPayload((await res.json()).jws).credentialSubject.authorizationEnvelope.mandate.delegation;
      expect(d.attenuationOnly).toBe(true);
      expect(d.allowed).toBe(false);
    } else {
      expect(await res.text()).not.toMatch(/"jws"/);
    }
  });

  it('G022 silence: POST /vc/prediction/issue keeps attenuationOnly true from the caller', async () => {
    const res = await issuePrediction({ mandate: { delegation: { allowed: false, maxSubAgents: 0, maxDepth: 0, attenuationOnly: true } } });
    expect(res.status).toBe(200);
    const d = lab.jwsPayload((await res.json()).jws).credentialSubject.authorizationEnvelope.mandate.delegation;
    expect(d.attenuationOnly).toBe(true);
  });
});
