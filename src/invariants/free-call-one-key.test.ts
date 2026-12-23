// Invariant (docs/invariants/free-call-one-key.md): one verified proof buys one
// free call, in every spelling of the proof.
//
// The real middleware, the real gate and the real signature checks run. The
// database is an in-memory stand-in for x402_free_calls; all keys are created
// in this process and never written anywhere except the public JWKS.
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Hono } from 'hono';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';

type Row = { id: number; identity: string; proof: string | null };
let rows: Row[] = [];
let nextId = 1;

function counterQuery(text: string, p: unknown[] = []) {
  if (text.includes('AS month_used')) {
    return { rows: [{
      month_used: String(rows.filter((r) => r.identity === p[0]).length),
      day_used: String(rows.length),
      replays: String(rows.filter((r) => r.proof !== null && r.proof === p[2]).length),
    }] };
  }
  if (text.includes('INSERT INTO x402_free_calls')) {
    const row = { id: nextId++, identity: String(p[1]), proof: (p[7] as string) ?? null };
    rows.push(row);
    return { rows: [{ id: row.id }] };
  }
  return { rows: [], rowCount: 0 };
}
vi.mock('../services/db.js', () => ({
  query: async (text: string, p?: unknown[]) => counterQuery(text, p),
  default: { connect: async () => ({ query: async (text: string, p?: unknown[]) => counterQuery(text, p), release: () => undefined }) },
}));
vi.mock('../middleware/clientIp.js', () => ({ getClientIp: () => '203.0.113.7' }));

const rawPublicKey = (key: KeyObject) => (key.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12);
const registry = generateKeyPairSync('ed25519');
const agent = generateKeyPairSync('ed25519');
const jwksPath = join(mkdtempSync(join(tmpdir(), 'moltguard-free-call-')), 'jwks.json');
writeFileSync(jwksPath, JSON.stringify({
  keys: [{ kty: 'OKP', crv: 'Ed25519', kid: 'test-registry', x: rawPublicKey(registry.publicKey).toString('base64url') }],
}));
Object.assign(process.env, {
  X402_ENABLED: 'true',
  BASE_ADDR: '0x00000000000000000000000000000000000Ab123',
  MOLTRUST_JWKS_PATH: jwksPath,
  MOLTRUST_GATE_OPERATOR_DID: 'did:moltrust:214298170282752d',
});

const { createX402Middleware } = await import('../middleware/x402.js');
const { bindingString } = await import('../middleware/moltrust-gate.js');
const { walletBinding } = await import('../services/free-tier.js');

const PATH = '/api/agent/score/0x1111111111111111111111111111111111111111';
const DID = 'did:moltrust:0123456789abcdef';
const app = new Hono();
app.use('*', createX402Middleware());
app.get('/api/agent/score/:address', (c) => c.json({ score: 1 }));

type RequestHeaders = Record<string, string>;
async function answer(headers: RequestHeaders): Promise<string> {
  const res = await app.request(PATH, { headers });
  if (res.status === 200) return 'granted';
  return ((await res.json()) as { freeTier: { status: string } }).freeTier.status;
}

beforeEach(() => { rows = []; nextId = 1; });

// --- gate proof: 64 bytes of Ed25519 signature, sent as base64url -----------

const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
const signingInput = `${encode({ alg: 'EdDSA', typ: 'JWT', kid: 'test-registry' })}.${encode({
  v: 2, did: DID, public_key: rawPublicKey(agent.publicKey).toString('hex'), trust_score: 75, withheld: false,
  credential_types: [], computed_at: new Date().toISOString(),
  valid_until: new Date(Date.now() + 3600_000).toISOString(), policy_version: 'phase2',
})}`;
const attestation = `${signingInput}.${sign(null, Buffer.from(signingInput), registry.privateKey).toString('base64url')}`;

function gateHeaders(timestamp: string): RequestHeaders {
  const proof = sign(null, bindingString('GET', PATH, DID, timestamp), agent.privateKey).toString('base64url');
  return { 'x-moltrust-attestation': attestation, 'x-moltrust-timestamp': timestamp, 'x-moltrust-proof': proof };
}

/** A proof whose text holds both `-` and `_`, so the `+/` spelling differs. */
function gateHeadersWithBoth(): RequestHeaders {
  for (let back = 0; ; back++) {
    const headers = gateHeaders((Date.now() / 1000 - back / 1000).toFixed(3));
    if (/-/.test(headers['x-moltrust-proof']) && /_/.test(headers['x-moltrust-proof'])) return headers;
  }
}

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const PROOF_SPELLINGS: Record<string, (text: string) => string> = {
  'as sent': (t) => t,
  'spare bits of the last character': (t) => t.slice(0, -1) + ALPHABET[ALPHABET.indexOf(t.slice(-1)) ^ 1],
  padding: (t) => `${t}==`,
  '+ and / for - and _': (t) => t.replace(/-/g, '+').replace(/_/g, '/'),
  'foreign characters inside': (t) => `${t.slice(0, 8)}!!!!${t.slice(8)}`,
  'spaces inside': (t) => `${t.slice(0, 8)}    ${t.slice(8)}`,
};

describe('a gate proof buys one free call', () => {
  it.each(Object.keys(PROOF_SPELLINGS))('used first as sent, then: %s', async (name) => {
    const headers = gateHeadersWithBoth();
    const sent = headers['x-moltrust-proof'];
    const other = PROOF_SPELLINGS[name](sent);
    if (name !== 'as sent') expect(other).not.toBe(sent);
    expect(Buffer.from(other, 'base64url').equals(Buffer.from(sent, 'base64url'))).toBe(true);

    expect(await answer(headers)).toBe('granted');
    expect(await answer({ ...headers, 'x-moltrust-proof': other })).toBe('replayed');
    expect(rows).toHaveLength(1);
  });

  it('a second proof of the same agent is a second call; a changed one is none', async () => {
    const headers = gateHeadersWithBoth();
    const sent = headers['x-moltrust-proof'];
    expect(await answer(headers)).toBe('granted');
    expect(await answer({ ...headers, 'x-moltrust-proof': (sent[0] === 'A' ? 'B' : 'A') + sent.slice(1) })).toBe('anonymous');
    expect(await answer(gateHeaders((Date.now() / 1000 - 60).toFixed(3)))).toBe('granted');
    expect(rows).toHaveLength(2);
  });
});

// --- wallet signature: ECDSA (r, s, v), sent as hex --------------------------

const ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
/** (r, s, v) and (r, n - s, the other v) recover to the same address; v is 27/28 or 0/1. */
function respell(signature: string, highS: boolean, vBase: 0 | 27): string {
  const s = BigInt(`0x${signature.slice(66, 130)}`);
  const parity = parseInt(signature.slice(130), 16) - 27;
  return signature.slice(0, 66)
    + (highS ? ORDER - s : s).toString(16).padStart(64, '0')
    + (vBase + (highS ? 1 - parity : parity)).toString(16).padStart(2, '0');
}
const WALLET_SPELLINGS: Record<string, (signature: string) => string> = {
  'as sent': (s) => s,
  'upper-case hex': (s) => `0x${s.slice(2).toUpperCase()}`,
  'v as 0/1': (s) => respell(s, false, 0),
  'high s': (s) => respell(s, true, 27),
  'high s, v as 0/1': (s) => respell(s, true, 0),
};

describe('a wallet signature buys one free call', () => {
  const account = privateKeyToAccount(generatePrivateKey());
  async function walletHeaders(timestamp: string): Promise<RequestHeaders> {
    return {
      'x-moltrust-wallet': account.address,
      'x-moltrust-wallet-timestamp': timestamp,
      'x-moltrust-wallet-signature': await account.signMessage({
        message: walletBinding('GET', PATH, account.address, timestamp),
      }),
    };
  }

  it.each(Object.keys(WALLET_SPELLINGS))('used first as sent, then: %s', async (name) => {
    const headers = await walletHeaders((Date.now() / 1000).toFixed(3));
    const other = WALLET_SPELLINGS[name](headers['x-moltrust-wallet-signature']);
    expect(await answer(headers)).toBe('granted');
    expect(await answer({ ...headers, 'x-moltrust-wallet-signature': other })).toBe('replayed');
    expect(rows).toHaveLength(1);
  });

  it('a signature over another timestamp is a second call', async () => {
    const now = Date.now() / 1000;
    expect(await answer(await walletHeaders(now.toFixed(3)))).toBe('granted');
    expect(await answer(await walletHeaders((now - 1).toFixed(3)))).toBe('granted');
    expect(rows).toHaveLength(2);
  });
});

// --- every kind of proof has a key built from what was verified --------------

describe('src/services/free-tier.ts', () => {
  it('takes every proofHash from a key function that the spellings above cover', () => {
    const source = readFileSync(new URL('../services/free-tier.ts', import.meta.url), 'utf8');
    const values = [...source.matchAll(/via: '(\w+)', proofHash: ([^}]+?) }/g)].map((m) => [m[1], m[2]]);
    expect(Object.fromEntries(values)).toEqual({
      wallet_signature: 'walletProofKey(message)',
      gate_proof: 'gateProofKey(proof)',
      api_key: 'null',
    });
    // No proofHash value the pattern above does not see.
    expect(source.match(/proofHash: (?!string \| null)/g)).toHaveLength(values.length);
  });
});
