// GET /skill/verify/:skillHash does not call a skill verified when the DID of
// its author has been revoked. The credential's own signature and expiry still
// hold then, and the route looked at the expiry only.
import { beforeEach, describe, expect, it, vi } from 'vitest';

const AUTHOR = 'did:moltrust:aaaabbbbccccdddd';
const HASH = `sha256:${'ab'.repeat(32)}`;

let revoked = false;
let registryDown = false;
let expirationDate = '';

vi.mock('../services/db.js', () => ({
  default: {},
  query: vi.fn(async (text: string, params: any[] = []) => {
    if (text.includes('revoked_at')) {
      if (registryDown) throw new Error('connection terminated');
      if (revoked && params[0] === AUTHOR) {
        return { rows: [{ revoked_at: new Date('2026-12-01T00:00:00.000Z'), revocation_reason: 'key_compromise' }], rowCount: 1 };
      }
    }
    return { rows: [], rowCount: 0 };
  }),
}));

vi.mock('../services/skill.js', async (orig) => ({
  ...(await orig<typeof import('../services/skill.js')>()),
  getVCByHash: vi.fn(async () => ({ expirationDate, credentialSubject: { id: AUTHOR, skillHash: HASH } })),
}));

const { default: app } = await import('./skill.js');

async function verify() {
  const r = await app.request(`/skill/verify/${HASH}`);
  return { status: r.status, body: (await r.json()) as any };
}

beforeEach(() => {
  revoked = false;
  registryDown = false;
  expirationDate = new Date(Date.now() + 86_400_000).toISOString();
});

describe('GET /skill/verify/:skillHash', () => {
  it('revoked author: verified false, with when and why', async () => {
    revoked = true;
    const r = await verify();
    expect(r.status).toBe(200);
    expect(r.body.verified).toBe(false);
    expect(r.body.expired).toBe(false);
    expect(r.body.authorRevoked).toEqual({ at: '2026-12-01T00:00:00.000Z', reason: 'key_compromise' });
  });

  it('live author: verified true (silence probe)', async () => {
    const r = await verify();
    expect(r.body.verified).toBe(true);
    expect(r.body.authorRevoked ?? null).toBeNull();
  });

  it('expired credential of a live author: still verified false', async () => {
    expirationDate = new Date(Date.now() - 1000).toISOString();
    const r = await verify();
    expect(r.body).toMatchObject({ verified: false, expired: true });
  });

  it('status unreadable: 503 and no verdict', async () => {
    registryDown = true;
    const r = await verify();
    expect(r.status).toBe(503);
    expect(r.body.verified).toBeNull();
    expect(r.body.error).toBe('revocation_status_unavailable');
  });
});
