// The proof that a brand controls its domain, and the mark that follows from it
// (docs/invariants/salesguard-brand-mark.md).
//
// The brand asks for a one-time value, publishes it as a TXT record or as a file
// on the domain, and asks for the check. The value belongs to one brand, so a
// reader who copies it from the DNS gains nothing.
import { randomBytes } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { domainToASCII } from 'node:url';
import { pathSegment } from '../lib/outbound-url.js';
import { UNPROVEN_BRAND, type BrandMark, type ProofMethod } from '../schemas/SalesguardCredentials.js';
import { SkillFetchError, guardedGetOnce } from './skillFetch.js';

export const PROOF_METHODS: readonly ProofMethod[] = ['dns-txt', 'well-known'];
/** How long a proof counts. Domains change hands; the brand repeats the proof before this ends. */
export const PROOF_DAYS = 180;
/** How long a one-time value can be used. */
export const CHALLENGE_DAYS = 7;
/** Each check sends a request to an address the caller chose, so one brand gets one per interval. */
export const CHECK_INTERVAL_SECONDS = 30;

const TXT_LABEL = '_moltrust-challenge';
const TIMEOUT_MS = 8_000;

/** What the brand row says about the proof; absent on a row that never had one. */
export interface BrandProofRow {
  domain?: string | null;
  proven_domain?: string | null;
  domain_proof_method?: ProofMethod | null;
  domain_proven_at?: string | Date | null;
  domain_proof_expires_at?: string | Date | null;
}

// The last label starts with a letter, so no spelling of an IPv4 address fits.
const HOST = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

/**
 * The host name a domain stands for, in lower case and ASCII, or null when the
 * text is anything but a host name with at least two labels.
 */
export function hostName(domain: unknown): string | null {
  if (typeof domain !== 'string' || domain.length > 253 || /[\s/\\:@?#%[\]]/.test(domain)) return null;
  const host = domainToASCII(domain).toLowerCase().replace(/\.$/, '');
  return host.length <= 253 && HOST.test(host) ? host : null;
}

/** What is known about the brand at `now`. The only place that says it is proven. */
export function brandMark(brand: BrandProofRow, now: Date): BrandMark {
  const { proven_domain: domain, domain_proof_method: method } = brand;
  const provenAt = brand.domain_proven_at && new Date(brand.domain_proven_at);
  const expiresAt = brand.domain_proof_expires_at && new Date(brand.domain_proof_expires_at);
  if (!domain || !method || !provenAt || !expiresAt || !(expiresAt > now) || hostName(brand.domain) !== domain) {
    return UNPROVEN_BRAND;
  }
  return {
    brandVerified: true,
    brandVerificationNote: `the registrant proved control of the domain ${domain} on `
      + `${provenAt.toISOString().slice(0, 10)}; the brand name is asserted by the registrant`,
    brandVerification: {
      domain,
      method,
      verifiedAt: provenAt.toISOString(),
      expiresAt: expiresAt.toISOString(),
    },
  };
}

export const newChallenge = () => `moltrust-brand-verification=${randomBytes(32).toString('hex')}`;

const txtName = (host: string) => `${TXT_LABEL}.${host}`;
const fileUrl = (host: string) =>
  new URL(`https://${pathSegment(host)}/.well-known/moltrust-brand-verification.txt`);

/** Where the brand publishes the value; one of the two is enough. */
export const challengePlaces = (host: string, value: string) => ({
  'dns-txt': { type: 'TXT', name: txtName(host), value },
  'well-known': { url: fileUrl(host).href, content: value },
});

/** Null when the value is published on the domain, otherwise why it was not found. */
export async function whyNotPublished(host: string, method: ProofMethod, value: string): Promise<string | null> {
  if (method === 'dns-txt') {
    const name = txtName(host);
    let records: string[][];
    try {
      records = await new Resolver({ timeout: TIMEOUT_MS / 2, tries: 2 }).resolveTxt(name);
    } catch {
      return `no TXT record could be read at ${name}`;
    }
    // One record can arrive in several parts.
    return records.some((parts) => parts.join('') === value) ? null : `no TXT record at ${name} holds the value`;
  }
  const url = fileUrl(host);
  try {
    // A redirect is not followed: an open redirect on the domain would let
    // anyone answer for it.
    const res = await guardedGetOnce(url, {
      signal: AbortSignal.timeout(TIMEOUT_MS), maxBytes: 1024, userAgent: 'MoltGuard-BrandVerification',
    });
    if (res.status !== 200) return `${url.href} answered with status ${res.status}; 200 is needed, without a redirect`;
    return res.body?.trim() === value ? null : `${url.href} does not hold the value and nothing else`;
  } catch (e) {
    if (e instanceof SkillFetchError) return e.message;
    throw e;
  }
}
