// hostName() and brandMark() without a database. The whole flow is in
// src/invariants/brand-domain-proof.test.ts.
import { describe, expect, it } from 'vitest';
import { brandMark, hostName } from './brand-proof.js';

describe('hostName', () => {
  it.each([
    ['example.com', 'example.com'], ['Example.COM', 'example.com'], ['example.com.', 'example.com'],
    ['shop.example.co.uk', 'shop.example.co.uk'], ['müller.example', 'xn--mller-kva.example'],
    ['xn--mller-kva.example', 'xn--mller-kva.example'], ['a.xn--p1ai', 'a.xn--p1ai'],
  ])('%s is %s', (given, host) => expect(hostName(given)).toBe(host));

  it.each([
    '', '.', 'com', 'localhost', 'https://example.com', 'example.com/x', 'example.com:443', 'u@example.com',
    'example.com?x', 'example.com#x', 'example.com%2f', 'exa mple.com', ' example.com', 'example.com\n', 'example.com\\x',
    '127.0.0.1', '0x7f.1', '2130706433', '[::1]', '::1', '-a.example', 'a-.example', 'a..example', '.a.example',
    '_x.example', `${'a'.repeat(64)}.example`, `${'a.'.repeat(130)}example`, 'example.1', 'example.c',
    null, undefined, 1, {}, ['example.com'],
  ])('%j is no host name', (given) => expect(hostName(given)).toBeNull());
});

describe('brandMark', () => {
  const now = new Date('2026-12-25T12:00:00Z');
  const proven = {
    domain: 'Example.com', proven_domain: 'example.com', domain_proof_method: 'dns-txt' as const,
    domain_proven_at: '2026-12-01T00:00:00Z', domain_proof_expires_at: '2027-05-30T00:00:00Z',
  };

  it('is true with a proof that counts, and names the domain', () => {
    const mark = brandMark(proven, now);
    expect(mark.brandVerified).toBe(true);
    expect(mark.brandVerificationNote).toContain('example.com on 2026-12-01');
    expect(mark.brandVerification).toEqual({
      domain: 'example.com', method: 'dns-txt',
      verifiedAt: '2026-12-01T00:00:00.000Z', expiresAt: '2027-05-30T00:00:00.000Z',
    });
  });

  it.each<[string, Record<string, unknown>]>([
    ['has ended', { domain_proof_expires_at: '2026-12-25T12:00:00Z' }],
    ['has no end', { domain_proof_expires_at: null }],
    ['has an unreadable end', { domain_proof_expires_at: 'x' }],
    ['has no time', { domain_proven_at: null }],
    ['has no method', { domain_proof_method: null }],
    ['names no domain', { proven_domain: null }],
    ['is about another domain than the registered one', { domain: 'other.example' }],
    ['is missing', { proven_domain: undefined, domain_proof_method: undefined, domain_proven_at: undefined, domain_proof_expires_at: undefined }],
  ])('is false when the proof %s', (_case, change) => {
    const mark = brandMark({ ...proven, ...change }, now);
    expect(mark.brandVerified).toBe(false);
    expect(mark).not.toHaveProperty('brandVerification');
  });
});
