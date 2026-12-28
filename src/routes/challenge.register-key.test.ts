// POST /vc/register-key replaces no key and sets no first key.
//
// Until 2026-12-24 it replaced a key on a signature by the key on record. That
// was a second way next to POST /identity/rotate-key in moltrust-api, and it
// left no row in agent_key_history and raised no key_rotated event, so the
// retired key vanished from the DID document (ops FIX-REGISTERKEY-1223).
// First-time registration stays closed (E1). Both refusals name the call that
// does what was asked for (ops GUARD-ERSTSCHLUESSEL-HINWEIS-1225).
//
// The requests go through the route. The signatures are real Ed25519; the
// database is stubbed and records every write.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync, randomBytes, sign as edSign, type KeyObject } from 'node:crypto';
import { comparison, servedDocument } from '../invariants/openapi-schema.js';

const DID = 'did:moltrust:aaaabbbbccccdddd';

type World = {
  key?: string | null; // agents.public_key_hex; undefined: no such agent
  revoked: boolean;
  challenge: { id: number; did: string; expires_at: string; used: boolean };
};

let world: World;
let writes: string[];
let queries: string[];

vi.mock('../services/db.js', () => ({
  default: {},
  query: vi.fn(async (text: string) => {
    queries.push(text);
    if (/^\s*(INSERT|UPDATE|DELETE)/.test(text)) {
      writes.push(text);
      return { rows: [], rowCount: 1 };
    }
    if (text.includes('FROM vc_challenges WHERE nonce')) return { rows: [{ ...world.challenge }], rowCount: 1 };
    if (text.includes('revoked_at')) {
      return world.revoked
        ? { rows: [{ revoked_at: new Date('2026-12-01T00:00:00.000Z'), revocation_reason: 'key_compromise' }], rowCount: 1 }
        : { rows: [], rowCount: 0 };
    }
    if (text.includes('public_key_hex FROM agents')) {
      return world.key === undefined
        ? { rows: [], rowCount: 0 }
        : { rows: [{ public_key_hex: world.key }], rowCount: 1 };
    }
    throw new Error(`unexpected query: ${text.slice(0, 60)}`);
  }),
}));

const { default: app } = await import('./challenge.js');

function makeKeypair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  // Ed25519 SPKI = 12-byte prefix + 32-byte raw key
  const der = publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
  return { privateKey, publicKeyHex: der.subarray(12).toString('hex') };
}

function proofBy(privateKey: KeyObject) {
  const nonce = randomBytes(32).toString('hex');
  return { nonce, signatureB64url: edSign(null, Buffer.from(nonce, 'hex'), privateKey).toString('base64url') };
}

async function registerKey(body: unknown) {
  const res = await app.request('/register-key', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

const current = makeKeypair();
const next = makeKeypair();

beforeEach(() => {
  writes = [];
  queries = [];
  world = {
    key: current.publicKeyHex,
    revoked: false,
    challenge: { id: 1, did: DID, expires_at: new Date(Date.now() + 5 * 60_000).toISOString(), used: false },
  };
});

describe('a DID with a key on record: 410, and the answer names /identity/rotate-key', () => {
  const cases: Array<[string, () => unknown]> = [
    ['a valid proof by the key on record', () => proofBy(current.privateKey)],
    ['a proof by another key', () => proofBy(next.privateKey)],
    ['no proof', () => undefined],
  ];

  for (const [name, proof] of cases) {
    it(name, async () => {
      const r = await registerKey({ did: DID, publicKeyHex: next.publicKeyHex, proof: proof() });
      expect(r.status).toBe(410);
      expect(r.body.error).toBe('key_replacement_moved');
      expect(r.body.use).toBe('POST https://api.moltrust.ch/identity/rotate-key');
      expect(r.body.message).toContain('/identity/rotate-key');
      expect(writes, 'neither the key nor the nonce is touched').toEqual([]);
    });
  }

  it('the same for a revoked DID', async () => {
    world.revoked = true;
    const r = await registerKey({ did: DID, publicKeyHex: next.publicKeyHex, proof: proofBy(current.privateKey) });
    expect(r.status).toBe(410);
    expect(writes).toEqual([]);
  });
});

describe('a DID without a key on record: 403, and the answer names /identity/first-key', () => {
  for (const [name, key] of [['null', null], ['an empty string', '']] as const) {
    it(`the column holds ${name}`, async () => {
      world.key = key;
      const r = await registerKey({ did: DID, publicKeyHex: next.publicKeyHex });
      expect(r.status).toBe(403);
      expect(r.body.error).toBe('first_registration_locked');
      expect(r.body.use).toBe('POST https://api.moltrust.ch/identity/first-key');
      expect(r.body.message).toContain('/identity/first-key');
      expect(r.body.message).toContain('/identity/register-challenge');
      expect(writes).toEqual([]);
    });
  }
});

describe('no other call would help: no `use`', () => {
  it('an unknown DID: 404', async () => {
    world.key = undefined;
    const r = await registerKey({ did: DID, publicKeyHex: next.publicKeyHex });
    expect(r.status).toBe(404);
    expect(r.body.error).toBe('did_not_found');
    expect(r.body).not.toHaveProperty('use');
  });

  it('a malformed key: 400 before the database is asked', async () => {
    const r = await registerKey({ did: DID, publicKeyHex: 'not-hex' });
    expect(r.status).toBe(400);
    expect(r.body.error).toBe('invalid_public_key');
    expect(r.body).not.toHaveProperty('use');
    expect(queries).toEqual([]);
  });

  it('a missing did or key: 422', async () => {
    expect((await registerKey({ publicKeyHex: next.publicKeyHex })).status).toBe(422);
    expect((await registerKey({ did: DID })).status).toBe(422);
  });
});

// docs/invariants/agent-key-one-writer.md. Until 2026-12-28 the document
// promised a 200 (ops FIX-OPENAPI-REGISTERKEY-1224).
it('the OpenAPI document calls the route deprecated and names its five refusals, no success', async () => {
  const { paths, components } = await servedDocument();
  const { deprecated, responses } = paths['/vc/register-key'].post;
  const publicKeyHex = next.publicKeyHex;
  // The key on record (undefined: no such agent) and the request.
  const requests: Array<[string | null | undefined, unknown]> = [
    [current.publicKeyHex, { did: DID, publicKeyHex: 'not-hex' }],
    [null, { did: DID, publicKeyHex }],
    [undefined, { did: DID, publicKeyHex }],
    [current.publicKeyHex, { did: DID, publicKeyHex }],
    [current.publicKeyHex, {}],
  ];
  const answered: Record<string, Record<string, unknown>> = {};
  for (const [key, body] of requests) {
    world.key = key;
    const r = await registerKey(body);
    answered[r.status] = r.body;
  }
  expect(Object.keys(answered)).toEqual(['400', '403', '404', '410', '422']);
  expect(Object.keys(responses)).toEqual(Object.keys(answered));
  for (const [status, body] of Object.entries(answered)) {
    expect(responses[status].description).toContain(body.error);
    const schema = responses[status].content!['application/json'].schema!;
    expect(comparison(components.schemas).departures(schema, body, new Set()), status).toEqual([]);
  }
  expect(deprecated).toBe(true);
});
