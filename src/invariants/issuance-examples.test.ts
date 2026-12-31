// Enforces docs/invariants/issuance-examples.md: the examples in the 402 of an
// issuance route show a request the route accepts and the answer it gives, and
// the OpenAPI document describes both.
//
// The example body goes to the real handler as the 402 shows it. Only the two
// values nobody can copy are filled in: the nonce and the signature over it.
// The database, the score and the SKILL.md on GitHub are stubbed.
import { generateKeyPairSync, randomBytes, sign as edSign } from 'node:crypto';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { holderProofText, MOLTRUST_AUDIENCE } from '../lib/holder-proof.js';
import { ISSUANCE_REQUESTS } from '../lib/issuance-request.js';
import { comparison, servedDocument, type Document } from './openapi-schema.js';

type Row = Record<string, any>;
const keys = vi.hoisted(() => ({ priv: '' }));
const agent = generateKeyPairSync('ed25519');
const agentHex = (agent.publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12).toString('hex');
const nonces = new Map<string, Row>();

vi.mock('../crypto/kms-signer.js', () => ({ getDecryptedSigningKey: async () => keys.priv }));
vi.mock('../services/db.js', () => ({
  default: {},
  query: vi.fn(async (sql: string, p: any[] = []) => {
    const rows = (r: Row[]) => ({ rows: r, rowCount: r.length });
    if (sql.includes('FROM vc_challenges')) return rows(nonces.has(p[0]) ? [nonces.get(p[0])!] : []);
    if (sql.includes('UPDATE vc_challenges')) { nonces.get(p[0])!.used = true; return { rows: [], rowCount: 1 }; }
    if (sql.includes('revoked_at')) return rows([]);
    if (sql.includes('FROM agents')) return rows([{ public_key_hex: agentHex }]);
    if (sql.includes('skill_credentials')) return rows([]);
    throw new Error(`unexpected query: ${sql.slice(0, 60)}`);
  }),
}));
vi.mock('../services/scoring.js', () => ({
  calculateAgentScore: vi.fn(async () => ({
    score: 72, signals: { sybilScore: 0.1, erc8004Registered: false, moltrustVerified: false },
  })),
}));

const { Hono } = await import('hono');
const { default: credential } = await import('../routes/credential.js');
const { default: skill } = await import('../routes/skill.js');
const { default: shopping } = await import('../routes/shopping.js');
const { default: travel } = await import('../routes/travel.js');
const { setSkillTransport } = await import('../services/skillFetch.js');
const { BAZAAR_ENDPOINTS } = await import('../services/x402-bazaar.js');

const app = new Hono();
for (const routes of [credential, skill, shopping, travel]) app.route('/', routes);

const ROUTES = [
  'POST /api/credential/issue', 'POST /vc/skill/issue', 'POST /vc/buyer-agent/issue', 'POST /vc/travel-agent/issue',
];
/** Compared with its handler in openapi-prediction-answers.test.ts. */
const ELSEWHERE = ['POST /vc/prediction/issue'];

const under = (at: string, key: string) => (at ? `${at}.${key}` : key);
const isObject = (v: unknown): v is Row => typeof v === 'object' && v !== null && !Array.isArray(v);
const kind = (v: unknown) => (v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v);
const DATE = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/;

/**
 * Where `example` departs from `answer`: a field only one of them has, another
 * type, another value of a text. An empty object in the example is not spelled
 * out, in a list neither. The text 'string' stands for any text, a date for any date.
 */
function departures(example: unknown, answer: unknown, at = ''): string[] {
  if (kind(example) !== kind(answer)) return [`${at}: ${kind(example)}, the route returns ${kind(answer)}`];
  if (isObject(example) && isObject(answer)) {
    if (Object.keys(example).length === 0) return [];
    return [...new Set([...Object.keys(example), ...Object.keys(answer)])].flatMap((k) => {
      const name = under(at, k);
      if (!(k in answer)) return [`${name}: the route does not return it`];
      if (!(k in example)) return [`${name}: missing in the example`];
      return departures(example[k], answer[k], name);
    });
  }
  const returned = [`${at}: the route returns ${JSON.stringify(answer)}`];
  if (Array.isArray(example) && Array.isArray(answer)) {
    if (example.length !== answer.length) return returned;
    return example.flatMap((e, i) => departures(e, answer[i], `${at}[${i}]`));
  }
  if (typeof example !== 'string' || example === 'string' || example === answer) return [];
  return DATE.test(example) && DATE.test(String(answer)) ? [] : returned;
}

const validDays = (vc: Row) => (Date.parse(vc.expirationDate) - Date.parse(vc.issuanceDate)) / 86_400_000;
const endpoint = (key: string) => BAZAAR_ENDPOINTS[key] as unknown as { body: Row; output: { example: Row } };

/** The example body, with a proof only the holder can make where the example shows one. */
function requestBody(key: string): Row {
  const { body } = endpoint(key);
  if (!body.proof) return body;
  expect(Object.keys(body.proof).sort()).toEqual(['nonce', 'signatureB64url']);
  return { ...body, proof: proofFor(key, body) };
}

/** A proof for the route; `row` changes the nonce as the database has it. */
function proofFor(key: string, body: Row, row: Row = {}): Row {
  const nonce = randomBytes(32).toString('hex');
  nonces.set(nonce, {
    id: 1, did: body.agentDID ?? body.authorDID, expires_at: new Date(Date.now() + 300_000).toISOString(), used: false, ...row,
  });
  const signatureB64url = edSign(null, Buffer.from(holderProofText({ purpose: key.split(' ')[1], audience: MOLTRUST_AUDIENCE }, body.agentDID ?? body.authorDID, nonce)), agent.privateKey).toString('base64url');
  return { nonce, signatureB64url };
}

async function send(key: string, body: Row): Promise<{ status: number; body: Row }> {
  const res = await app.request(key.split(' ')[1], {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
  return { status: res.status, body: await res.json() as Row };
}

const answers: Record<string, { status: number; body: Row }> = {};
let doc: Document;

beforeAll(async () => {
  const signer = generateKeyPairSync('ed25519');
  keys.priv = Buffer.from(signer.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64');
  (await import('../config.js')).CONFIG.publicKey =
    Buffer.from(signer.publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64');
  const skillMd = [
    '---', 'name: example', 'description: Adds two numbers.', 'version: 1.0.0', 'license: MIT',
    `author: ${endpoint('POST /vc/skill/issue').body.authorDID}`, '---', '# Example', '', 'Adds two numbers.', '',
  ].join('\n');
  doc = await servedDocument();
  setSkillTransport({
    resolve: async () => [{ address: '140.82.121.3', family: 4 }],
    send: async () => ({ status: 200, location: null, body: skillMd }),
  });
  for (const key of ROUTES) answers[key] = await send(key, requestBody(key));
});

describe('invariant: the examples in the 402 of an issuance route are its request and its answer', () => {
  it('every priced issuance route is compared', () => {
    expect(Object.keys(BAZAAR_ENDPOINTS).filter((k) => k.endsWith('/issue')).sort())
      .toEqual([...ROUTES, ...ELSEWHERE].sort());
  });

  it.each(ROUTES)('%s: the route accepts the example body', (key) => {
    const { status, body } = answers[key];
    expect(status, JSON.stringify(body)).toBeLessThan(300);
  });

  it.each(ROUTES)('%s: the example answer is the answer of the route', (key) => {
    const { example } = endpoint(key).output;
    expect(departures(example, answers[key].body)).toEqual([]);
    expect(validDays(example)).toBe(validDays(answers[key].body));
  });
});

describe('invariant: the OpenAPI document describes the request and the answer of an issuance route', () => {
  const operation = (key: string) => doc.paths[key.split(' ')[1]].post;
  const requestSchema = (key: string) => {
    const s = operation(key).requestBody!.content['application/json'].schema!;
    return s.$ref ? doc.components.schemas[s.$ref.split('/').pop()!] : s;
  };
  /** Described, and absent from the answer to the example body. */
  const NOT_IN_THE_EXAMPLE: Record<string, string[]> = {
    'POST /vc/travel-agent/issue': ['credentialSubject.authorization.travel.travelers[].passportHash'],
  };
  const PROVEN = ROUTES.filter((k) => k !== 'POST /api/credential/issue');

  it.each(ROUTES)('%s: the example body fits the request schema', (key) => {
    expect(requestSchema(key).properties).toBeDefined(); // without fields it would accept anything
    expect(comparison(doc.components.schemas).departures(requestSchema(key), requestBody(key), new Set())).toEqual([]);
  });

  it.each(ROUTES)('%s: a field is required exactly when the route refuses a request without it', async (key) => {
    const refused: string[] = [];
    for (const field of Object.keys(endpoint(key).body)) {
      const { [field]: _left, ...body } = requestBody(key);
      if ((await send(key, body)).status >= 400) refused.push(field);
    }
    expect([...(requestSchema(key).required ?? [])].sort()).toEqual(refused.sort());
  });

  it.each(PROVEN)('%s: the schema names the fields the route reads, with their defaults', (key) => {
    const { properties = {}, required = [] } = requestSchema(key);
    const read = ISSUANCE_REQUESTS[key.split(' ')[1] as keyof typeof ISSUANCE_REQUESTS](requestBody(key));
    if (!read.ok) throw new Error(read.problem.message);
    expect(Object.keys(properties).sort()).toEqual(Object.keys(read.value).sort());
    const least = Object.fromEntries(Object.entries(requestBody(key)).filter(([k]) => required.includes(k)));
    const filled = ISSUANCE_REQUESTS[key.split(' ')[1] as keyof typeof ISSUANCE_REQUESTS](least);
    if (!filled.ok) throw new Error(filled.problem.message);
    for (const [field, value] of Object.entries(filled.value)) {
      if (!(field in least)) expect(properties[field].default, field).toEqual(value);
    }
  });

  it.each(ROUTES)('%s: the answer has the status and the fields of the document', (key) => {
    const { responses } = operation(key);
    expect(Object.keys(responses).filter((s) => s.startsWith('2'))).toEqual([String(answers[key].status)]);
    const schema = responses[answers[key].status].content!['application/json'].schema!;
    const { departures: compare, described } = comparison(doc.components.schemas);
    const seen = new Set<string>();
    expect(compare(schema, answers[key].body, seen)).toEqual([]);
    expect(described(schema)).not.toEqual([]); // a schema without fields describes nothing
    expect(described(schema).filter((f) => !seen.has(f))).toEqual(NOT_IN_THE_EXAMPLE[key] ?? []);
  });

  it.each(ROUTES)('%s: the document names the refusals of the body and of the holder proof', async (key) => {
    const { responses } = operation(key);
    const { body } = endpoint(key);
    const refusals: Array<[number, string, Row]> = [[400, 'an empty body', {}]];
    if (PROVEN.includes(key)) {
      const unknown = proofFor(key, body);
      nonces.delete(unknown.nonce);
      refusals.push(
        [401, 'no proof', { ...body, proof: undefined }],
        [403, 'a nonce of another DID', { ...body, proof: proofFor(key, body, { did: 'did:moltrust:0000000000000000' }) }],
        [404, 'an unknown nonce', { ...body, proof: unknown }],
        [409, 'a used nonce', { ...body, proof: proofFor(key, body, { used: true }) }],
        [410, 'an old nonce', { ...body, proof: proofFor(key, body, { expires_at: new Date(0).toISOString() }) }],
      );
    }
    const missing: string[] = [];
    for (const [status, name, request] of refusals) {
      const answer = await send(key, request);
      expect(answer.status, name).toBe(status);
      if (!responses[status]?.description?.includes(answer.body.error)) missing.push(`${status} ${answer.body.error}`);
    }
    expect(missing).toEqual([]);
  });
});

describe('the comparison', () => {
  const answer = { a: 'x', at: '2026-12-25T08:00:00.000Z', n: 1, list: ['x'], o: { p: 1 } };
  it.each<[string, unknown, string[]]>([
    ['the same shape', { ...answer, a: 'string', at: '2026-01-01T00:00:00.000Z', n: 2 }, []],
    ['an object not spelled out', { ...answer, o: {} }, []],
    ['another text', { ...answer, a: 'y' }, ['a: the route returns "x"']],
    ['another list', { ...answer, list: [] }, ['list: the route returns ["x"]']],
    ['another type', { ...answer, o: 'p' }, ['o: string, the route returns object']],
    ['another field', { ...answer, o: { q: 1 } }, ['o.q: the route does not return it', 'o.p: missing in the example']],
  ])('%s', (_name, example, found) => { expect(departures(example, answer)).toEqual(found); });
});
