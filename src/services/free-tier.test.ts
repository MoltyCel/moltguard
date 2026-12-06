// ops ADOPT-2-FREETIER: the pieces of the free tier that need no middleware.
import { describe, it, expect, vi } from 'vitest';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';

vi.mock('./db.js', () => ({
  query: async () => { throw new Error('connection refused'); },
  default: { connect: async () => { throw new Error('connection refused'); } },
}));

const {
  networkOf, monthReset, dayReset, gateIdentity, walletIdentity, walletBinding, consumeFreeCall, freeTierBlock,
} = await import('./free-tier.js');

describe('networkOf', () => {
  it('IPv4 to its /24, IPv6 to its /48, mapped IPv4 as IPv4', () => {
    expect(networkOf('203.0.113.77')).toBe('203.0.113.0/24');
    expect(networkOf('::ffff:203.0.113.77')).toBe('203.0.113.0/24');
    expect(networkOf('2001:db8:abcd:12::1')).toBe('2001:db8:abcd::/48');
    expect(networkOf('2001:db8::1')).toBe('2001:db8:0::/48');
  });
  it('anything else has no network', () => {
    for (const v of ['unknown', '', null, undefined, '999.1.1.1', 'x:y']) expect(networkOf(v as string)).toBeNull();
  });
});

describe('reset times', () => {
  it('month resets on the first, day at midnight, both UTC', () => {
    const now = new Date('2026-12-31T23:59:00Z');
    expect(monthReset(now)).toBe('2027-01-01T00:00:00.000Z');
    expect(dayReset(now)).toBe('2027-01-01T00:00:00.000Z');
  });
});

describe('gateIdentity', () => {
  it('a verified proof proves the DID even when the score is denied', () => {
    for (const reason of ['ok', 'score_withheld', 'score_below_minimum']) {
      const id = gateIdentity({ allowed: reason === 'ok', reason: reason as any, detail: '', did: 'did:moltrust:0123456789abcdef' }, 'proof');
      expect(id?.id, reason).toBe('did:moltrust:0123456789abcdef');
    }
  });
  it('a failed or missing proof proves nothing', () => {
    for (const reason of ['proof_invalid', 'attestation_invalid', 'attestation_missing', 'proof_missing', 'proof_replayed']) {
      expect(gateIdentity({ allowed: false, reason: reason as any, detail: '', did: 'did:moltrust:0123456789abcdef' }, 'p'), reason).toBeNull();
    }
    expect(gateIdentity(null, 'p')).toBeNull();
  });
});

describe('walletIdentity', () => {
  const path = '/api/agent/score/0x1111111111111111111111111111111111111111';
  it('accepts a fresh EIP-191 signature and refuses an old one', async () => {
    const account = privateKeyToAccount(generatePrivateKey());
    const ts = String(Math.floor(Date.now() / 1000));
    const signature = await account.signMessage({ message: walletBinding('GET', path, account.address, ts) });
    const headers: Record<string, string> = {
      'x-moltrust-wallet': account.address, 'x-moltrust-wallet-timestamp': ts, 'x-moltrust-wallet-signature': signature,
    };
    const ok = await walletIdentity('GET', path, (n) => headers[n]);
    expect(ok).toMatchObject({ present: true, identity: { kind: 'wallet', id: account.address.toLowerCase() } });
    const late = await walletIdentity('GET', path, (n) => headers[n], Date.now() + 301_000);
    expect(late).toMatchObject({ present: true, identity: null });
    const otherPath = await walletIdentity('GET', '/api/sybil/scan/0x1111111111111111111111111111111111111111', (n) => headers[n]);
    expect(otherPath).toMatchObject({ present: true, identity: null });
  });
  it('no wallet headers: not present', async () => {
    expect(await walletIdentity('GET', path, () => undefined)).toEqual({ present: false });
  });
});

describe('consumeFreeCall with the database down', () => {
  it('is unavailable, never granted, and the block says null', async () => {
    const out = await consumeFreeCall({
      identity: { kind: 'wallet', id: '0xabc', via: 'wallet_signature', proofHash: 'h' },
      net: '203.0.113.0/24', path: '/api/agent/score/x', priceKey: 'GET /api/agent/score', listAmount: 10000,
    });
    expect(out.status).toBe('unavailable');
    expect(out.rowId).toBeUndefined();
    expect(freeTierBlock(out).remaining_free).toBeNull();
  });
});
