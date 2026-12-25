// GET /salesguard/reseller/verify/:reseller_did does not call a reseller
// authorized when its DID has been revoked. The authorization of the brand
// still runs then, and the route looked at its expiry only.
import { beforeEach, describe, expect, it, vi } from 'vitest';

const RESELLER = 'did:moltrust:aaaabbbbccccdddd';

let revoked = false;
let registryDown = false;
let expires_at = '';

vi.mock('../services/db.js', () => ({
  default: {},
  query: vi.fn(async (text: string, params: any[] = []) => {
    if (text.includes('revoked_at')) {
      if (registryDown) throw new Error('connection terminated');
      if (revoked && params[0] === RESELLER) {
        return { rows: [{ revoked_at: new Date('2026-12-01T00:00:00.000Z'), revocation_reason: 'key_compromise' }], rowCount: 1 };
      }
    }
    if (text.includes('FROM resellers') && params[0] === RESELLER) {
      return { rows: [{
        reseller_did: RESELLER, reseller_name: 'Shop', authorized_skus: ['SKU-1'], expires_at,
        brand_name: 'Example Watches SA', brand_did: 'did:web:api.moltrust.ch:brands:b1',
      }], rowCount: 1 };
    }
    return { rows: [], rowCount: 0 };
  }),
}));

const { default: app } = await import('./salesguard.js');

async function verify(did = RESELLER) {
  const r = await app.request(`/salesguard/reseller/verify/${did}`);
  return { status: r.status, body: (await r.json()) as any };
}

beforeEach(() => {
  revoked = false;
  registryDown = false;
  expires_at = new Date(Date.now() + 86_400_000).toISOString();
});

describe('GET /salesguard/reseller/verify/:reseller_did', () => {
  it('revoked reseller: authorized false, with when and why', async () => {
    revoked = true;
    const r = await verify();
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ authorized: false, expired: false });
    expect(r.body.reseller_revoked).toEqual({ at: '2026-12-01T00:00:00.000Z', reason: 'key_compromise' });
  });

  it('live reseller: authorized true (silence probe)', async () => {
    const r = await verify();
    expect(r.status).toBe(200);
    expect(r.body.authorized).toBe(true);
    expect(r.body.reseller_revoked ?? null).toBeNull();
  });

  it('expired authorization of a live reseller: still authorized false', async () => {
    expires_at = new Date(Date.now() - 1000).toISOString();
    expect((await verify()).body).toMatchObject({ authorized: false, expired: true });
  });

  it('registry unreadable: 503 and no verdict', async () => {
    registryDown = true;
    const r = await verify();
    expect(r.status).toBe(503);
    expect(r.body.authorized).toBeNull();
    expect(r.body.error).toBe('revocation_status_unavailable');
  });

  it('no authorization on record: authorized false, registry not needed', async () => {
    registryDown = true;
    const r = await verify('did:moltrust:0000000000000000');
    expect(r.status).toBe(200);
    expect(r.body.authorized).toBe(false);
  });
});
