// Invariant (docs/invariants/credential-key-by-kid.md): MoltGuard checks its own
// signatures with the key the signature names, so the signing key can be
// replaced while credentials signed with the old one are still valid.
//
// Real Ed25519 signatures with throwaway keys; the database is stubbed.
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../services/db.js', () => ({
  default: {},
  query: vi.fn(async () => ({ rows: [], rowCount: 0 })),
}));

const KEY_1 = 'did:web:moltrust.ch#moltguard-key-1';
const KEY_2 = 'did:web:moltrust.ch#moltguard-key-2';

const pair = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    privateKey,
    secret: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64'),
    public: Buffer.from(publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64'),
    hex: (publicKey.export({ type: 'spki', format: 'der' }) as Buffer).subarray(-32).toString('hex'),
  };
};
const first = pair();
const second = pair();

/** The configuration before, during and after a replacement of the key. */
function configure(state: 'before' | 'swapped' | 'old key withdrawn') {
  const swapped = state !== 'before';
  process.env.MOLTGUARD_SIGNING_KEY = (swapped ? second : first).secret;
  config.publicKey = state === 'old key withdrawn' ? null : first.public;
  config.publicKey2 = swapped ? second.public : null;
  config.signingKeyName = swapped ? 'moltguard-key-2' : null;
}

delete process.env.MOLTGUARD_SIGNING_KEY_ENCRYPTED;
const config = (await import('../config.js')).CONFIG as Record<string, unknown>;
const { createJWS, verifyJWS } = await import('../services/credential.js');
const { default: credentialRoutes } = await import('../routes/credential.js');
const { default: healthRoutes } = await import('../routes/health.js');

const PAYLOAD = { type: 'KidTest', n: 1 };
const headerOf = (jws: string) => JSON.parse(Buffer.from(jws.split('.')[0], 'base64url').toString());

/** A JWS with any header, signed with any key. */
function forge(header: unknown, key: KeyObject): string {
  const input = [header, PAYLOAD].map((x) => Buffer.from(JSON.stringify(x)).toString('base64url')).join('.');
  return `${input}.${sign(null, Buffer.from(input), key).toString('base64url')}`;
}
const withKid = (kid: unknown) => ({ alg: 'EdDSA', typ: 'JWT', kid });

async function verifyRoute(jws: string) {
  const r = await credentialRoutes.request('/api/credential/verify', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jws }),
  });
  return (await r.json()) as any;
}

beforeEach(() => configure('before'));
afterEach(() => vi.unstubAllEnvs());

describe('replacing the signing key', () => {
  it('a credential signed with the old key stays valid, a new one carries the new kid', async () => {
    const old = await createJWS(PAYLOAD);
    expect(headerOf(old).kid).toBe(KEY_1);

    configure('swapped');
    const fresh = await createJWS(PAYLOAD);
    expect(headerOf(fresh).kid).toBe(KEY_2);
    expect(verifyJWS(fresh)).toMatchObject({ valid: true, payload: PAYLOAD });
    expect(verifyJWS(old)).toMatchObject({ valid: true, payload: PAYLOAD });
  });

  it('POST /api/credential/verify accepts both and names the key it used', async () => {
    const old = await createJWS(PAYLOAD);
    configure('swapped');
    const fresh = await createJWS(PAYLOAD);
    expect(await verifyRoute(old)).toMatchObject({ valid: true, _meta: { verificationMethod: KEY_1 } });
    expect(await verifyRoute(fresh)).toMatchObject({ valid: true, _meta: { verificationMethod: KEY_2 } });
  });

  it('GET /api/info names the key that signs, with its public half', async () => {
    const signing = async () => ((await (await healthRoutes.request('/api/info')).json()) as any).signing;
    expect(await signing()).toMatchObject({ verificationMethod: KEY_1, publicKeyHex: first.hex });
    configure('swapped');
    expect(await signing()).toMatchObject({ verificationMethod: KEY_2, publicKeyHex: second.hex });
  });

  it('the old key withdrawn: its credentials are refused, new ones are not', async () => {
    const old = await createJWS(PAYLOAD);
    configure('old key withdrawn');
    expect(verifyJWS(old)).toMatchObject({ valid: false, payload: null });
    expect(verifyJWS(await createJWS(PAYLOAD)).valid).toBe(true);
  });
});

describe('a kid that names no key of ours', () => {
  it.each([
    ['an unknown key', 'did:web:moltrust.ch#moltguard-key-99'],
    ['another key in the same DID document', 'did:web:moltrust.ch#moltproof-key-1'],
    ['the same name under another DID', 'did:web:example.com#moltguard-key-1'],
    ['the bare name', 'moltguard-key-1'],
    ['a listed key that is not configured', KEY_2],
    ['an inherited property', 'did:web:moltrust.ch#constructor'],
    ['an empty string', ''],
    ['a list', [KEY_1]],
    ['null', null],
    ['nothing', undefined],
  ])('is refused although our key signed it: %s', async (_name, kid) => {
    const jws = forge(withKid(kid), first.privateKey);
    expect(verifyJWS(jws)).toMatchObject({ valid: false, payload: null });
    expect(await verifyRoute(jws)).toMatchObject({ valid: false, payload: null });
  });

  it.each([['null', null], ['a string', 'x'], ['a list', []]])('a header that is %s is refused', (_name, header) => {
    expect(verifyJWS(forge(header, first.privateKey)).valid).toBe(false);
  });

  it('the control: the same token with our kid is accepted', () => {
    expect(verifyJWS(forge(withKid(KEY_1), first.privateKey)).valid).toBe(true);
  });
});

describe('a kid of ours on a signature by another key', () => {
  it.each([
    [KEY_1, second.privateKey],
    [KEY_2, first.privateKey],
    [KEY_1, pair().privateKey],
  ])('is refused: %s', (kid, key) => {
    configure('swapped');
    expect(verifyJWS(forge(withKid(kid), key)).valid).toBe(false);
  });
});

describe('a half-done replacement signs nothing', () => {
  it('new private key, old kid', async () => {
    process.env.MOLTGUARD_SIGNING_KEY = second.secret;
    await expect(createJWS(PAYLOAD)).rejects.toThrow(/moltguard-key-1/);
  });

  it('new private key and kid, public key missing', async () => {
    configure('swapped');
    config.publicKey2 = null;
    await expect(createJWS(PAYLOAD)).rejects.toThrow(/moltguard-key-2/);
  });

  it('a kid that is not in the list', async () => {
    config.signingKeyName = 'moltguard-key-99';
    await expect(createJWS(PAYLOAD)).rejects.toThrow(/MOLTGUARD_SIGNING_KID/);
  });

  it('and with such a kid the service does not load, because the OpenAPI document names it', async () => {
    vi.stubEnv('MOLTGUARD_SIGNING_KID', 'moltguard-key-99');
    vi.resetModules();
    await expect(import('../openapi/spec.js')).rejects.toThrow(/MOLTGUARD_SIGNING_KID/);
  });
});

describe('the list of keys', () => {
  it('is the only place in the code and the served pages that names a credential key', () => {
    const root = fileURLToPath(new URL('../..', import.meta.url));
    const naming = ['src', 'scripts', 'public'].flatMap((dir) =>
      readdirSync(join(root, dir), { recursive: true, encoding: 'utf8' })
        .filter((f) => /\.(ts|js|mjs|cjs|html)$/.test(f) && !f.endsWith('.test.ts'))
        .map((f) => `${dir}/${f}`)
        .filter((f) => /moltguard-key-/.test(readFileSync(join(root, f), 'utf8'))));
    expect(naming).toEqual(['src/crypto/credential-keys.ts']);
  });
});
