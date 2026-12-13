// SKILL.md fetch: which URLs and addresses are refused, and that a redirect is
// checked like the first URL. DNS and HTTP are replaced by a recording stub, so
// every test can assert what would have been connected to.
import http from 'node:http';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { fetchSkillMd } from './skill.js';
import {
  isPublicAddress, parseSkillUrl, pinnedLookup, setSkillTransport,
  SKILL_URL_RULE, type ResolvedAddress, type SendResult, type SkillTransport,
} from './skillFetch.js';

const GITHUB_V4: ResolvedAddress = { address: '185.199.108.133', family: 4 };

interface Sent { url: string; address: string }
let sent: Sent[];
let resolved: string[];
let prev: SkillTransport | null = null;

/**
 * dns: host name -> addresses (anything not listed resolves to GITHUB_V4).
 * reply: full URL -> response (anything not listed answers 404).
 */
function stub(dns: Record<string, ResolvedAddress[]>, reply: Record<string, SendResult>) {
  prev = setSkillTransport({
    resolve: async (host) => { resolved.push(host); return dns[host] ?? [GITHUB_V4]; },
    send: async (url, addr) => {
      sent.push({ url: url.href, address: addr.address });
      // Behave like the network would: a loopback address reaches the internal
      // service (and trips the afterEach check).
      if (addr.address === '127.0.0.1' || addr.address === '::1') {
        const body = await (await fetch(`http://127.0.0.1:${internalPort}${url.pathname}`)).text();
        return { status: 200, location: null, body };
      }
      return reply[url.href] ?? { status: 404, location: null, body: '' };
    },
  });
}
const redirect = (location: string): SendResult => ({ status: 302, location, body: '' });
const ok = (body: string): SendResult => ({ status: 200, location: null, body });

// A loopback-only service, as on the production host. No test may reach it.
let internalHits = 0;
let internalPort = 0;
const internal = http.createServer((_req, res) => {
  internalHits++;
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('# internal config\nadmin_password = "NotForTheInternet-1"\n');
});

beforeAll(async () => {
  await new Promise<void>((r) => internal.listen(0, '127.0.0.1', () => r()));
  internalPort = (internal.address() as any).port;
});
afterAll(() => { internal.close(); });

afterEach(() => {
  if (prev) setSkillTransport(prev);
  prev = null;
  expect(internalHits).toBe(0);
});

function reset() { sent = []; resolved = []; }

describe('parseSkillUrl: only https on github.com / raw.githubusercontent.com', () => {
  const refused = [
    'http://github.com/o/r',                    // not https
    'https://example.com/SKILL.md',             // other host
    'https://moltrust.ch/test/SKILL.md',        // other host, ours included
    'https://localhost/SKILL.md',
    'https://127.0.0.1/SKILL.md',
    'https://2130706433/SKILL.md',              // 127.0.0.1, decimal
    'https://0177.0.0.1/SKILL.md',              // 127.0.0.1, octal
    'https://0x7f.0.0.1/SKILL.md',              // 127.0.0.1, hex
    'https://017700000001/SKILL.md',            // 127.0.0.1, octal as one number
    'https://[::1]/SKILL.md',                   // IPv6 loopback
    'https://[::ffff:127.0.0.1]/SKILL.md',      // IPv4-mapped loopback
    'https://10.0.0.5/SKILL.md',                // private
    'https://169.254.169.254/latest/meta-data', // link-local (cloud metadata)
    'https://100.87.12.34:8080/',               // Tailnet (CGNAT)
    'https://127.0.0.1.nip.io/SKILL.md',        // DNS name that points to 127.0.0.1
    'https://github.com.evil.example/o/r',
    'https://evil.example/github.com/o/r',
    'https://user:pw@github.com/o/r',
    'https://github.com:8443/o/r',
    'not a url',
  ];
  for (const u of refused) {
    it(`refuses ${u}`, () => {
      expect(() => parseSkillUrl(u)).toThrow(expect.objectContaining({ status: 400, code: 'invalid_url', message: SKILL_URL_RULE }));
    });
  }

  it('accepts the two documented forms', () => {
    expect(parseSkillUrl('https://github.com/o/r').hostname).toBe('github.com');
    expect(parseSkillUrl('https://GitHub.com/o/r').hostname).toBe('github.com');
    expect(parseSkillUrl('https://raw.githubusercontent.com/o/r/main/SKILL.md').hostname).toBe('raw.githubusercontent.com');
  });
});

describe('isPublicAddress', () => {
  it.each([
    '127.0.0.1', '127.255.255.254', '0.0.0.0', '10.1.2.3', '172.16.0.1', '172.31.255.255',
    '192.168.1.1', '169.254.169.254', '100.64.0.1', '100.87.12.34', '224.0.0.1',
    '255.255.255.255', '198.18.0.1', '::1', '::', '::ffff:127.0.0.1', '::ffff:10.0.0.1',
    'fe80::1', 'fc00::1', 'fd7a:115c:a1e0::1', 'ff02::1', '64:ff9b::7f00:1',
    '2002:7f00:1::', 'localhost', 'not-an-ip',
  ])('%s is not public', (a) => expect(isPublicAddress(a)).toBe(false));

  it.each(['185.199.108.133', '140.82.121.4', '8.8.8.8', '2606:50c0:8000::154'])(
    '%s is public', (a) => expect(isPublicAddress(a)).toBe(true));
});

describe('fetchSkillMd: nothing is fetched from a refused URL', () => {
  it('refuses a non-GitHub URL before DNS and before any request', async () => {
    reset(); stub({}, {});
    await expect(fetchSkillMd('https://example.com/SKILL.md')).rejects.toMatchObject({ status: 400, code: 'invalid_url' });
    expect(resolved).toEqual([]);
    expect(sent).toEqual([]);
  });

  it('refuses an allowed name that resolves to 127.0.0.1, without connecting', async () => {
    reset(); stub({ 'raw.githubusercontent.com': [{ address: '127.0.0.1', family: 4 }] }, {});
    await expect(fetchSkillMd('https://raw.githubusercontent.com/o/r/main/SKILL.md'))
      .rejects.toMatchObject({ status: 400, code: 'blocked_address' });
    expect(sent).toEqual([]);
  });

  it('refuses when any one of several answers is private', async () => {
    reset(); stub({ 'raw.githubusercontent.com': [GITHUB_V4, { address: '10.0.0.7', family: 4 }] }, {});
    await expect(fetchSkillMd('https://raw.githubusercontent.com/o/r/main/SKILL.md'))
      .rejects.toMatchObject({ status: 400, code: 'blocked_address' });
    expect(sent).toEqual([]);
  });

  it('refuses an allowed name that resolves to ::1', async () => {
    reset(); stub({ 'raw.githubusercontent.com': [{ address: '::1', family: 6 }] }, {});
    await expect(fetchSkillMd('https://raw.githubusercontent.com/o/r/main/SKILL.md'))
      .rejects.toMatchObject({ status: 400, code: 'blocked_address' });
    expect(sent).toEqual([]);
  });
});

describe('fetchSkillMd: redirects are checked like the first URL', () => {
  const ENTRY = 'https://raw.githubusercontent.com/o/r/main/SKILL.md';

  // The entry host resolves to a public address (DNS stubbed) and answers 302
  // to a loopback target. The first request goes out, to the checked public
  // address; the redirect is refused, so the loopback service is never hit.
  const targets = () => [
    `http://127.0.0.1:${internalPort}/config`,
    `https://127.0.0.1:${internalPort}/config`,
    `http://localhost:${internalPort}/config`,
    `https://[::1]:${internalPort}/config`,
    `http://2130706433:${internalPort}/config`,
    `http://0177.0.0.1:${internalPort}/config`,
    'https://10.0.0.5/SKILL.md',
    'https://192.168.1.10/SKILL.md',
    'https://169.254.169.254/latest/meta-data/',
    'https://100.87.12.34:8080/v1/models',
    'https://127.0.0.1.nip.io/SKILL.md',
    'https://example.com/SKILL.md',
  ];

  it('refuses every redirect to loopback, private, IPv6 loopback, decimal, octal or foreign targets', async () => {
    for (const target of targets()) {
      reset();
      stub({}, { [ENTRY]: redirect(target) });
      await expect(fetchSkillMd(ENTRY), target).rejects.toMatchObject({ status: 400, code: 'invalid_url' });
      expect(sent, target).toEqual([{ url: ENTRY, address: GITHUB_V4.address }]);
      if (prev) { setSkillTransport(prev); prev = null; }
    }
  });

  it('refuses a redirect to an allowed name that resolves to 127.0.0.1', async () => {
    reset();
    const hop = 'https://github.com/o/r/raw/main/SKILL.md';
    stub(
      { 'raw.githubusercontent.com': [GITHUB_V4], 'github.com': [{ address: '127.0.0.1', family: 4 }] },
      { [ENTRY]: redirect(hop) },
    );
    await expect(fetchSkillMd(ENTRY)).rejects.toMatchObject({ status: 400, code: 'blocked_address' });
    expect(sent).toEqual([{ url: ENTRY, address: GITHUB_V4.address }]);
    expect(resolved).toEqual(['raw.githubusercontent.com', 'github.com']);
  });

  it('stops after three redirects', async () => {
    reset();
    const u = (n: number) => `https://raw.githubusercontent.com/o/r/main/${n}/SKILL.md`;
    stub({}, { [u(0)]: redirect(u(1)), [u(1)]: redirect(u(2)), [u(2)]: redirect(u(3)), [u(3)]: redirect(u(4)) });
    await expect(fetchSkillMd(u(0))).rejects.toMatchObject({ code: 'too_many_redirects' });
    expect(sent).toHaveLength(4);
  });
});

describe('fetchSkillMd: GitHub still works (silence)', () => {
  it('reads main/SKILL.md of a github.com repository from raw.githubusercontent.com', async () => {
    reset();
    const raw = 'https://raw.githubusercontent.com/MoltyCel/moltrust-vet/main/SKILL.md';
    stub({}, { [raw]: ok('# moltrust-vet\n\n## Version\n\n1.0.0\n') });
    const r = await fetchSkillMd('https://github.com/MoltyCel/moltrust-vet');
    expect(r.name).toBe('moltrust-vet');
    expect(sent).toEqual([{ url: raw, address: GITHUB_V4.address }]);
  });

  it('follows a redirect that stays on raw.githubusercontent.com', async () => {
    reset();
    const a = 'https://raw.githubusercontent.com/old/r/main/SKILL.md';
    const b = 'https://raw.githubusercontent.com/new/r/main/SKILL.md';
    stub({}, { [a]: { status: 301, location: b, body: '' }, [b]: ok('# moved\n') });
    expect((await fetchSkillMd(a)).name).toBe('moved');
    expect(sent.map((s) => s.url)).toEqual([a, b]);
  });

  it('falls back to HEAD when main has no SKILL.md', async () => {
    reset();
    const head = 'https://raw.githubusercontent.com/o/r/HEAD/SKILL.md';
    stub({}, { [head]: ok('# on head\n') });
    expect((await fetchSkillMd('https://github.com/o/r')).name).toBe('on head');
  });
});

describe('pinnedLookup: the socket goes to the checked address', () => {
  it('answers any name with the checked address, in both callback forms', async () => {
    const lookup = pinnedLookup({ address: '185.199.108.133', family: 4 });
    const one = await new Promise<any[]>((r) => lookup('raw.githubusercontent.com', {}, (...a: any[]) => r(a)));
    expect(one).toEqual([null, '185.199.108.133', 4]);
    const all = await new Promise<any[]>((r) => lookup('anything.example', { all: true }, (...a: any[]) => r(a)));
    expect(all).toEqual([null, [{ address: '185.199.108.133', family: 4 }]]);
    const noOpts = await new Promise<any[]>((r) => (lookup as any)('x', (...a: any[]) => r(a)));
    expect(noOpts).toEqual([null, '185.199.108.133', 4]);
  });
});
