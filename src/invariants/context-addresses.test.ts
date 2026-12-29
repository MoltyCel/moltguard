// Enforces docs/invariants/context-addresses.md: a credential names a JSON-LD
// context only if that context is published, and the context defines every field
// of the credential.
//
// config/contexts holds the published files under the path of their address.
// The credentials come from the issuing functions and go through a JSON-LD
// processor in safe mode, which refuses a field without a definition.
// The database, the score and the signing key are stubbed; no network.
import { generateKeyPairSync } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { readSources } from './verdict-revocation.js';

type Row = Record<string, any>;
const { written } = vi.hoisted(() => ({ written: [] as string[] }));

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
process.env.MOLTGUARD_SIGNING_KEY = Buffer.from(
  privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64');
process.env.MOLTGUARD_PUBLIC_KEY = Buffer.from(
  publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64');

vi.mock('../services/salesguard-db.js', () => ({
  createBrand: vi.fn(), getBrandByApiKey: vi.fn(), getBrandByDid: vi.fn(), getProduct: vi.fn(),
  getReseller: vi.fn(), getResellersByBrand: vi.fn(), skusNotOwnedByBrand: vi.fn(async () => []),
  createProduct: vi.fn(async () => ({})), createReseller: vi.fn(async () => ({})),
}));
vi.mock('../services/scoring.js', () => ({
  calculateAgentScore: vi.fn(async () => ({
    score: 72, signals: { sybilScore: 0, erc8004Registered: false, moltrustVerified: false },
  })),
}));
// The harness writes the proof into data/trust-proofs; here it goes into `written`.
vi.mock('node:fs', async (original) => ({
  ...(await original<typeof import('node:fs')>()),
  mkdirSync: vi.fn(),
  writeFileSync: vi.fn((_path: string, text: string) => { written.push(text); }),
}));

const ROOT = join(__dirname, '..', '..');
const PUBLISHED = join(ROOT, 'config', 'contexts');
const W3C = 'https://www.w3.org/2018/credentials/v1';
const readJson = (path: string): Row => JSON.parse(readFileSync(path, 'utf8'));

const files = (dir: string): string[] => readdirSync(dir).flatMap((name) => {
  const p = join(dir, name);
  return statSync(p).isDirectory() ? files(p) : [p];
});
const published = new Map((existsSync(PUBLISHED) ? files(PUBLISHED) : []).map((p): [string, Row] => [
  `https://moltrust.ch/${relative(PUBLISHED, p).split('\\').join('/')}`, readJson(p),
]));

/** Addresses of ours that end in a version, whatever the folder: `…/schemas/skill/v1`. */
const ADDRESS = /https?:\/\/(?:api\.)?moltrust\.ch\/[\w./-]*\bv\d+(?=['"`#\s])/g;
const addresses = (sources: Map<string, string>) => [...sources]
  .flatMap(([file, code]) => [...code.matchAll(ADDRESS)].map(([url]): [string, string] => [url, file]));

const FIXTURES: Record<string, string> = {
  [W3C]: 'w3c-credentials-v1.json',
  'https://www.w3.org/ns/credentials/status/v1': 'w3c-credentials-status-v1.json',
};
const documentLoader = async (url: string) => {
  const document = url in FIXTURES ? readJson(join(__dirname, 'fixtures', FIXTURES[url])) : published.get(url);
  if (!document) throw new Error(`context ${url} is not published`);
  return { contextUrl: null, documentUrl: url, document };
};
let jsonld: { expand(doc: Row, options: Row): Promise<Row[]> };
const expand = (doc: Row) => jsonld.expand(doc, { documentLoader, safe: true });

const AGENT = 'did:base:0x00000000000000000000000000000000000000a1';
const issued: Record<string, Row> = {};

beforeAll(async () => {
  jsonld = (await import('jsonld' as string)).default;
  const { issueBuyerAgentVC } = await import('../services/shopping.js');
  const { issueTravelAgentVC } = await import('../services/travel.js');
  const { issueVerifiedSkillVC } = await import('../services/skill.js');
  const { registerProduct, authorizeReseller } = await import('../services/salesguard.js');
  const { issueCredential } = await import('../services/credential.js');
  const { default: harness } = await import('../routes/harness.js');
  const brand = { id: 'b1', did: 'did:web:api.moltrust.ch:brands:b1', name: 'Example', domain: 'brand.example' };

  issued.agentTrust = await issueCredential('0x00000000000000000000000000000000000000a1');
  issued.product = (await registerProduct(brand, 'p1', 'Example product')).credential;
  issued.reseller = (await authorizeReseller(brand, 'did:web:reseller.example', 'Reseller', ['p1', 'p2'],
    new Date(Date.now() + 86_400_000).toISOString())).credential;
  const provenBrand = {
    ...brand, proven_domain: brand.domain, domain_proof_method: 'dns-txt' as const,
    domain_proven_at: new Date(), domain_proof_expires_at: new Date(Date.now() + 86_400_000),
  };
  issued.provenProduct = (await registerProduct(provenBrand, 'p1', 'Example product')).credential;
  issued.provenReseller = (await authorizeReseller(provenBrand, 'did:web:reseller.example', 'Reseller', ['p1'],
    new Date(Date.now() + 86_400_000).toISOString())).credential;
  issued.buyer = await issueBuyerAgentVC({
    agentDID: AGENT, humanDID: 'did:web:human.example', spendLimit: 300, currency: 'USDC', validDays: 7,
    categories: ['books'], merchants: ['shop.example'], maxTransactionsPerDay: 5, trustLevel: 'verified',
  });
  issued.travel = await issueTravelAgentVC({
    agentDID: AGENT, principalDID: 'did:web:company.example', delegationChain: ['did:web:b.example', 'did:web:a.example'],
    spendLimit: 5000, currency: 'USDC', validDays: 30, segments: ['hotel'], cabinClass: ['economy'],
    travelers: [{ name: 'A', passportHash: 'sha256:00', type: 'adult' }],
    allowedMerchants: ['hotel.example'], allowedDestinations: ['CH'],
  });
  const skill = await issueVerifiedSkillVC({
    authorDID: AGENT, skillName: 's', skillVersion: '1.0.0', skillHash: 'sha256:00',
    repositoryUrl: 'https://github.com/owner/repo',
    audit: { score: 95, findings: [{ id: 'F1', severity: 'low', category: 'c', description: 'd', deduction: 5, line: 3 }] },
  });
  // The route adds `anchor` next to the credential (routes/skill.ts).
  issued.skill = { ...skill, anchor: { status: 'disabled', tx: null, reason: 'r' } };
  await harness.request('/internal/harness/publish-proof', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      verticalName: 'v', passRate: 0.9, avgIntegrityScore: 4.2, testsPassed: 9, testsRun: 10,
      dimensions: [{ name: 'n', passed: true }],
    }),
  });
  issued.trustProof = JSON.parse(written[0]);
});

describe('invariant: a context address in the code is a published context', () => {
  it('for every address in the sources', () => {
    const found = addresses(readSources(ROOT));
    expect(found.length).toBeGreaterThan(5);
    expect(found.filter(([url]) => !published.has(url))).toEqual([]);
  });

  it('finds an address in a folder nobody has used yet', () => {
    const code = 'const c = ["https://moltrust.ch/new/v2", "https://moltrust.ch/verify/x"];';
    expect(addresses(new Map([['a.ts', code]]))).toEqual([['https://moltrust.ch/new/v2', 'a.ts']]);
  });

  it.each([...published])('%s defines its terms under its own address or an earlier version of it', (url, { '@context': terms }) => {
    expect(terms['@protected']).toBe(true);
    expect(terms).not.toHaveProperty('@vocab');
    const own = Object.values<any>(terms).map((t) => String(t?.['@id'] ?? t)).filter((id) => id.includes('moltrust.ch'));
    expect(own.length).toBeGreaterThan(5);
    const [folder, version] = url.split(/(?<=\/v)(?=\d+$)/);
    const versionOf = (id: string) => (id.startsWith(folder) ? parseInt(id.slice(folder.length), 10) : NaN);
    expect(own.filter((id) => !(versionOf(id) <= Number(version)))).toEqual([]);
  });
});

describe('invariant: the published contexts define every field we issue', () => {
  it('a credential below uses each published context, in its latest version', () => {
    const used = new Set(Object.values(issued).flatMap((vc) => vc['@context']));
    const next = (url: string) => url.replace(/\d+$/, (n) => String(Number(n) + 1));
    expect([...published.keys()].filter((url) => !published.has(next(url)) && !used.has(url))).toEqual([]);
  });

  it('a SalesGuard credential that names v1 can still be read', async () => {
    for (const { credentialStatus: _later, ...vc } of [issued.product, issued.reseller]) {
      const old = { ...vc, '@context': [W3C, 'https://moltrust.ch/schemas/salesguard/v1'] };
      await expect(expand(old)).resolves.toEqual(await expand(vc));
    }
  });

  it.each(['agentTrust', 'product', 'reseller', 'provenProduct', 'provenReseller', 'buyer', 'travel', 'skill', 'trustProof'])('%s', async (name) => {
    const [expanded] = await expand(issued[name]);
    expect(expanded['@type'].filter((t: string) => !t.startsWith('https://'))).toEqual([]);
    expect(expanded['https://w3id.org/security#proof'][0]['@graph'][0]['https://w3id.org/security#jws'][0]['@value'])
      .toBe(issued[name].proof.jws);
  });

  it('a proof of March 2026 with an anchorTx', async () => {
    const vc = readJson(join(ROOT, 'data', 'trust-proofs', '2026-03-06T08-24-22-383Z.json'));
    await expect(expand(vc)).resolves.toHaveLength(1);
  });

  it('a delegation chain keeps its order, an envelope and the travelers keep every field', async () => {
    const at = 'https://moltrust.ch/schemas/travel/v1#';
    const { credentialSubject } = issued.travel;
    const subject = (await expand(issued.travel))[0]['https://www.w3.org/2018/credentials#credentialSubject'][0];
    expect(subject[`${at}delegationChain`][0]['@list'].map((v: Row) => v['@value']))
      .toEqual(credentialSubject.delegationChain);
    expect(subject[`${at}authorizationEnvelope`][0]['@value']).toEqual(credentialSubject.authorizationEnvelope);
    expect(subject[`${at}authorization`][0][`${at}travel`][0][`${at}travelers`][0]['@value'])
      .toEqual(credentialSubject.authorization.travel.travelers);
  });

  it('a proven brand keeps its proof', async () => {
    const { credentialSubject } = issued.provenProduct;
    expect(credentialSubject.brandVerification.domain).toBe('brand.example');
    const subject = (await expand(issued.provenProduct))[0]['https://www.w3.org/2018/credentials#credentialSubject'][0];
    expect(subject['https://moltrust.ch/schemas/salesguard/v2#brandVerification'][0]['@value'])
      .toEqual(credentialSubject.brandVerification);
  });

  it('a field the context does not define is refused', async () => {
    const vc = structuredClone(issued.product);
    vc.credentialSubject.madeUp = 'x';
    await expect(expand(vc)).rejects.toThrow();
  });
});
