// Outbound fetch for SKILL.md, limited to GitHub.
//
// GET /skill/audit is free and takes a URL from anyone, and POST /vc/skill/issue
// takes one in its body. Both used to hand any https URL to fetch() with default
// redirect handling, so a public https host could answer 302 to
// http://127.0.0.1:<port>/ and the server would read a loopback-only service
// and return its text in the audit. The rules below close that:
//
//   - the URL must be https on github.com or raw.githubusercontent.com, default
//     port, no credentials; WHATWG URL parsing turns decimal, octal and hex
//     IPv4 spellings into dotted form first, so they fail the host check;
//   - every address the host name resolves to must be public (no loopback,
//     private, link-local, CGNAT/Tailnet, ULA, multicast, documentation or
//     mapped ranges), otherwise nothing is fetched;
//   - the socket connects to the address that was checked, never to a second
//     lookup of the name;
//   - redirects are not followed by the HTTP client. Each Location is parsed
//     and run through the same checks before the next request, at most
//     MAX_REDIRECTS times.
import https from 'node:https';
import { BlockList, isIP } from 'node:net';
import { Resolver } from 'node:dns/promises';

export const SKILL_URL_HOSTS: readonly string[] = ['github.com', 'raw.githubusercontent.com'];
export const SKILL_URL_RULE =
  'url must be an https URL on github.com (repository) or raw.githubusercontent.com (file)';
export const MAX_REDIRECTS = 3;

/**
 * A fetch failure the caller caused: a URL we cannot parse or will not fetch, a
 * SKILL.md that is not there, one that is too large, or an upstream we could not
 * reach. Carries the status the route should answer with.
 */
export class SkillFetchError extends Error {
  constructor(message: string, readonly status: 400 | 404 | 413 | 502, readonly code: string) {
    super(message);
    this.name = 'SkillFetchError';
  }
}

// ── Address policy ──

// One list per family. Node's BlockList also matches IPv4 addresses against
// IPv4-mapped IPv6 rules, so ::ffff:0:0/96 in a shared list would block every
// IPv4 address; mapped addresses are refused separately below instead.
const blocked4 = new BlockList();
for (const [net, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
] as const) blocked4.addSubnet(net, bits, 'ipv4');
const blocked6 = new BlockList();
for (const [net, bits] of [
  ['::', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48],
  ['100::', 64], ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['fc00::', 7],
  ['fe80::', 10], ['fec0::', 10], ['ff00::', 8],
] as const) blocked6.addSubnet(net, bits, 'ipv6');

/** True only for a literal IP address outside every blocked range. */
export function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return !blocked4.check(address, 'ipv4');
  if (family !== 6) return false;
  // IPv4-mapped (::ffff:a.b.c.d, ::ffff:7f00:1): GitHub never answers with
  // one, so refuse them outright.
  if (/^(0{0,4}:){0,5}:?ffff:/i.test(address) || /^::ffff:/i.test(address)) return false;
  return !blocked6.check(address, 'ipv6');
}

/** Parse and check a SKILL.md URL. Throws SkillFetchError(400) unless it is allowed. */
export function parseSkillUrl(input: string): URL {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw new SkillFetchError(SKILL_URL_RULE, 400, 'invalid_url');
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.port !== ''
      || !SKILL_URL_HOSTS.includes(url.hostname)) {
    throw new SkillFetchError(SKILL_URL_RULE, 400, 'invalid_url');
  }
  return url;
}

/**
 * Owner and repository of an allowed SKILL.md URL, or null when the URL names
 * none. Read from the parsed path, so a query, a fragment or a dot segment in
 * the input does not end up in either. The characters are the ones GitHub allows.
 */
export function githubRepo(input: string): { owner: string; repo: string } | null {
  let url: URL;
  try {
    url = parseSkillUrl(input);
  } catch {
    return null;
  }
  const [, owner = '', name = ''] = url.pathname.split('/');
  const repo = name.replace(/\.git$/, '');
  if (!/^[A-Za-z0-9_-]+$/.test(owner) || !/^[A-Za-z0-9._-]+$/.test(repo) || repo === '.' || repo === '..') return null;
  return { owner, repo };
}

// ── Transport (replaceable in tests) ──

export interface ResolvedAddress { address: string; family: 4 | 6 }
export interface SendResult {
  status: number;
  location: string | null;
  /** null when the body exceeded maxBytes; reading stopped there. */
  body: string | null;
}
export interface SendOptions { signal: AbortSignal; maxBytes: number; userAgent?: string }
export interface SkillTransport {
  resolve(hostname: string): Promise<ResolvedAddress[]>;
  send(url: URL, address: ResolvedAddress, opts: SendOptions): Promise<SendResult>;
}

async function defaultResolve(hostname: string): Promise<ResolvedAddress[]> {
  // Asks the name server directly. dns.lookup() would hold one of the few threads
  // that file reads and every other lookup share, for as long as the name server
  // of a caller's domain takes to answer.
  const dns = new Resolver({ timeout: 1_500, tries: 2 });
  const [v4, v6] = await Promise.all([
    dns.resolve4(hostname).catch(() => []),
    dns.resolve6(hostname).catch(() => []),
  ]);
  return [
    ...v4.map((address) => ({ address, family: 4 as const })),
    ...v6.map((address) => ({ address, family: 6 as const })),
  ];
}

/**
 * A net/tls lookup function that answers every query with the one address that
 * was checked, whatever name it is asked for. Handles both callback forms
 * (single address, and `all: true` as used with autoSelectFamily).
 */
export function pinnedLookup(address: ResolvedAddress) {
  return (_host: string, o: any, cb?: any) => {
    if (typeof o === 'function') { cb = o; o = {}; }
    if (o?.all) cb(null, [{ address: address.address, family: address.family }]);
    else cb(null, address.address, address.family);
  };
}

function defaultSend(url: URL, address: ResolvedAddress, opts: SendOptions): Promise<SendResult> {
  // The name stays in the request for SNI, the Host header and certificate
  // checks; the socket goes to the address that was checked.
  const lookup = pinnedLookup(address);
  return new Promise((resolve, reject) => {
    const req = https.request({
      protocol: 'https:',
      hostname: url.hostname,
      servername: url.hostname,
      port: 443,
      path: url.pathname + url.search,
      method: 'GET',
      headers: { 'user-agent': opts.userAgent ?? 'MoltGuard-SkillAudit', accept: 'text/plain, text/markdown, */*' },
      lookup: lookup as any,
      agent: false,
      signal: opts.signal,
    }, (res) => {
      const status = res.statusCode ?? 0;
      const loc = res.headers.location;
      const location = typeof loc === 'string' ? loc : null;
      if (status >= 300 && status < 400) {
        res.on('error', () => {});
        res.destroy(); // the body of a redirect is not read, however long it is
        resolve({ status, location, body: '' });
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      res.on('data', (c: Buffer) => {
        size += c.length;
        if (size > opts.maxBytes) {
          res.destroy();
          resolve({ status, location, body: null });
          return;
        }
        chunks.push(c);
      });
      res.on('end', () => resolve({ status, location, body: Buffer.concat(chunks).toString('utf8') }));
      res.on('error', reject);
    });
    req.on('error', reject);
    req.end();
  });
}

let transport: SkillTransport = { resolve: defaultResolve, send: defaultSend };

/** Swap the DNS and HTTP layer (tests). Returns the previous one. */
export function setSkillTransport(next: SkillTransport): SkillTransport {
  const prev = transport;
  transport = next;
  return prev;
}

// ── Guarded GET ──

/**
 * One GET to the host of `url`, on a public address only, connected to the
 * address that was checked. A redirect is returned and not followed. The caller
 * has checked that `url` is an https URL on a host name it accepts.
 */
export async function guardedGetOnce(url: URL, opts: SendOptions): Promise<SendResult> {
  let addresses: ResolvedAddress[];
  try {
    addresses = await transport.resolve(url.hostname);
  } catch {
    throw new SkillFetchError(`could not resolve ${url.hostname}`, 502, 'upstream_unreachable');
  }
  if (addresses.length === 0) {
    throw new SkillFetchError(`could not resolve ${url.hostname}`, 502, 'upstream_unreachable');
  }
  if (!addresses.every((a) => isPublicAddress(a.address))) {
    throw new SkillFetchError(`${url.hostname} resolves to a non-public address; not fetched`, 400, 'blocked_address');
  }
  try {
    return await transport.send(url, addresses[0], opts);
  } catch {
    throw new SkillFetchError(`could not fetch from ${url.hostname}`, 502, 'upstream_unreachable');
  }
}

/**
 * GET a URL that passes parseSkillUrl, following at most MAX_REDIRECTS
 * redirects, each one checked like the first URL. Returns the final non-redirect
 * response.
 */
export async function guardedGet(start: string, opts: SendOptions): Promise<SendResult> {
  let current = start;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const url = parseSkillUrl(current);
    const res = await guardedGetOnce(url, opts);
    if (res.status >= 300 && res.status < 400 && res.status !== 304) {
      if (!res.location) throw new SkillFetchError('redirect without a location', 502, 'upstream_unreachable');
      let next: URL;
      try {
        next = new URL(res.location, url);
      } catch {
        throw new SkillFetchError(`redirect refused: ${SKILL_URL_RULE}`, 400, 'invalid_url');
      }
      try {
        parseSkillUrl(next.href);
      } catch {
        throw new SkillFetchError(`redirect refused: ${SKILL_URL_RULE}`, 400, 'invalid_url');
      }
      current = next.href;
      continue;
    }
    return res;
  }
  throw new SkillFetchError(`more than ${MAX_REDIRECTS} redirects`, 502, 'too_many_redirects');
}
