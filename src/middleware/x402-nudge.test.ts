// ops ADOPT-6-NUDGE: the 402 names the free allowance and the attestation
// route as fields, in the x402 `extensions` of PAYMENT-REQUIRED and, on
// `attestation_missing`, in moltrustGate.attestation plus a Link header.
// Trigger: those fields are there. Silence: the gate decision, the price and
// `accepts` are untouched, the extension is the same for every caller, no Link
// on any other reason, nothing on issuance, and a served request is unchanged.
import { describe, it, expect, vi, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Hono } from 'hono';
import { buildMoltrustExtension, attestationLink, MOLTRUST_EXTENSION_KEY, HELP_URL } from '../services/x402-moltrust-ext.js';
import { ATTESTATION_HINT, gateBlock } from './gate-invite.js';
import { FREE_CALLS_PER_MONTH, ATTESTATION_URL_TEMPLATE } from '../services/free-tier.js';
import type { Decision, DenialReason } from './moltrust-gate.js';

vi.mock('../services/db.js', () => ({ query: vi.fn().mockResolvedValue({ rows: [] }) }));

const decision = (reason: Decision['reason']): Decision =>
  ({ allowed: reason === 'ok', reason, detail: `detail for ${reason}` });

const OTHER_REASONS: (DenialReason | 'ok')[] = [
  'ok', 'proof_missing', 'attestation_invalid', 'proof_invalid', 'proof_replayed',
  'score_withheld', 'score_missing', 'score_below_minimum', 'track_record_invalid',
  'credential_missing',
];

describe('the extension entry', () => {
  it('names the allowance, three proofs and the free attestation route', () => {
    const ext = buildMoltrustExtension(false)!;
    expect(ext.info.freeTier.monthly_free_calls).toBe(FREE_CALLS_PER_MONTH);
    expect(ext.info.freeTier.proofs.map((p) => p.kind)).toEqual(['wallet', 'gate', 'api_key']);
    expect(ext.info.attestation.url_template).toBe(ATTESTATION_URL_TEMPLATE);
    expect(ext.info.attestation.header).toBe('x-moltrust-attestation');
    expect(ext.info.attestation.price).toBe('free');
    // x402 v2 section 5.1.2: every extension is { info, schema }.
    expect(Object.keys(ext).sort()).toEqual(['info', 'schema']);
    expect(ext.schema.required).toEqual(['freeTier', 'attestation']);
  });

  it('silence: no allowance on credential issuance', () => {
    expect(buildMoltrustExtension(true)).toBeUndefined();
  });

  it('the body hint and the extension name the same route and header', () => {
    const ext = buildMoltrustExtension(false)!;
    expect(ATTESTATION_HINT.url_template).toBe(ext.info.attestation.url_template);
    expect(ATTESTATION_HINT.header).toBe(ext.info.attestation.header);
    expect(ATTESTATION_HINT.also_send).toEqual(ext.info.attestation.also_send);
  });
});

describe('gate block and Link', () => {
  it('trigger: attestation_missing carries the attestation fields and a help link', () => {
    expect(gateBlock(decision('attestation_missing'), null).attestation).toEqual(ATTESTATION_HINT);
    expect(attestationLink('attestation_missing')).toBe(`<${HELP_URL}>; rel="help"`);
  });

  it('silence: no attestation block and no link on any other reason', () => {
    for (const reason of OTHER_REASONS) {
      expect(gateBlock(decision(reason), null), reason).not.toHaveProperty('attestation');
      expect(attestationLink(reason), reason).toBeNull();
    }
    expect(attestationLink(null)).toBeNull();
  });
});

// --- Through the middleware ------------------------------------------------

const ENV_KEYS = ['X402_ENABLED', 'MOLTRUST_JWKS_PATH', 'BASE_ADDR', 'MOLTRUST_GATE_OPERATOR_DID'];
const saved: Record<string, string | undefined> = {};
let dir: string;

beforeAll(() => {
  for (const k of ENV_KEYS) saved[k] = process.env[k];
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nudge-'));
  const { publicKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string };
  const jwksPath = path.join(dir, 'jwks.json');
  fs.writeFileSync(jwksPath, JSON.stringify({ keys: [{ kty: 'OKP', crv: 'Ed25519', kid: 'test', x: jwk.x }] }));
  process.env.X402_ENABLED = 'true';
  process.env.MOLTRUST_JWKS_PATH = jwksPath;
  process.env.BASE_ADDR = '0x' + '1'.repeat(40);
  delete process.env.MOLTRUST_GATE_OPERATOR_DID;
});

afterAll(() => {
  for (const k of ENV_KEYS) {
    if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k];
  }
  fs.rmSync(dir, { recursive: true, force: true });
});

async function app() {
  vi.resetModules();
  const { createX402Middleware } = await import('./x402.js');
  const a = new Hono();
  a.use('*', createX402Middleware());
  a.all('*', (c) => c.json({ served: true }));
  return a;
}

const SCORED_PATH = '/api/agent/score/0x' + '1'.repeat(40);
const decode = (h: string | null) => JSON.parse(Buffer.from(h ?? '', 'base64').toString());

describe('the 402, end to end', () => {
  it('trigger: PAYMENT-REQUIRED carries extensions.moltrust next to bazaar, accepts unchanged', async () => {
    const res = await (await app()).request(SCORED_PATH);
    expect(res.status).toBe(402);
    const header = decode(res.headers.get('PAYMENT-REQUIRED'));
    expect(Object.keys(header).sort()).toEqual(['accepts', 'extensions', 'resource', 'x402Version']);
    expect(header.extensions).toHaveProperty('bazaar');
    expect(header.extensions[MOLTRUST_EXTENSION_KEY]).toEqual(JSON.parse(JSON.stringify(buildMoltrustExtension(false))));
    expect(header.accepts).toHaveLength(1);
    expect(header.accepts[0].amount).toBe('10000');
    const body = await res.json();
    expect(body.moltrustGate.reason).toBe('attestation_missing');
    expect(body.moltrustGate.attestation).toEqual(ATTESTATION_HINT);
    expect(body.extensions).toEqual(header.extensions);
    expect(res.headers.get('Link')).toBe(`<${HELP_URL}>; rel="help"`);
  });

  it('silence: another reason gets the same extension, the same price and no Link', async () => {
    const a = await app();
    const missing = await a.request(SCORED_PATH);
    const invalid = await a.request(SCORED_PATH, { headers: { 'x-moltrust-attestation': 'not.a.jws' } });
    expect(invalid.status).toBe(402);
    expect(invalid.headers.get('PAYMENT-REQUIRED')).toBe(missing.headers.get('PAYMENT-REQUIRED'));
    expect(invalid.headers.get('Link')).toBeNull();
    const body = await invalid.json();
    expect(body.moltrustGate.reason).not.toBe('attestation_missing');
    expect(body.moltrustGate).not.toHaveProperty('attestation');
  });

  it('silence: a free path is served as before, no Link, no PAYMENT-REQUIRED', async () => {
    const res = await (await app()).request('/');
    expect(res.status).toBe(200);
    expect(res.headers.get('Link')).toBeNull();
    expect(res.headers.get('PAYMENT-REQUIRED')).toBeNull();
    expect(await res.text()).toBe(JSON.stringify({ served: true }));
  });
});

describe('gate_sources (measurement)', () => {
  it('writes the network and reason of a decision, and nothing without a network', async () => {
    vi.resetModules();
    const { query } = await import('../services/db.js');
    const q = query as any;
    q.mockClear();
    const { recordGateDecision } = await import('../services/gateLog.js');
    recordGateDecision({ path: '/x', amount: 1, reason: 'attestation_missing', net: '203.0.113.0/24' });
    recordGateDecision({ path: '/x', amount: 1, reason: 'attestation_missing', net: null });
    await new Promise((r) => setTimeout(r, 5));
    const inserts = q.mock.calls.filter((c: any[]) => String(c[0]).includes('INSERT INTO gate_sources'));
    expect(inserts).toHaveLength(1);
    expect(inserts[0][1]).toEqual(['203.0.113.0/24', 'attestation_missing', null]);
    // gate_decisions keeps its shape: one row per decision, no network column.
    const decisions = q.mock.calls.filter((c: any[]) => String(c[0]).includes('INSERT INTO gate_decisions'));
    expect(decisions).toHaveLength(2);
    expect(decisions.every((c: any[]) => !String(c[0]).includes('net'))).toBe(true);
  });
});
