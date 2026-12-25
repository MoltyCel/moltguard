// Enforces docs/invariants/openapi-signed-answers.md: the OpenAPI document calls
// a GET answer signed when the answer carries a signature that verifies, and
// only then. The document is read as it is served, the answers come from the
// real handlers.
//
// Real Ed25519 signatures with a throwaway key; the radar store is a temp file.
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
process.env.MOLTGUARD_SIGNING_KEY = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64');
process.env.MOLTGUARD_PUBLIC_KEY = Buffer.from(publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64');

const ID = '0x' + '1'.repeat(64);
const dir = mkdtempSync(join(tmpdir(), 'openapi-signed-'));
process.env.RADAR_STORE = join(dir, 'radar_store.json');
writeFileSync(process.env.RADAR_STORE, JSON.stringify({
  generated: new Date().toISOString(), source: 't', note: 't', counts: { markets: 1, single_operator: 1 }, single_operator: [ID],
  markets: { [ID]: {
    conditionId: ID, question: 'market', slug: 'm', endDate: '2999-01-01', identifiedWallets: 6, distinctOperators: 1,
    concentration: 1, dominantOperator: '0xop', dominantWallets: 6, netDirection: 'YES', netSize: 1, currentValueUsd: 1, flag: 'SINGLE_OPERATOR',
    operators: [{ operator: '0xop', identitySource: 'erc8004:polygon:owner', walletCount: 6, wallets: [], netDirection: 'YES', netSize: 1, valueUsd: 1 }],
  } },
}));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const { Hono } = await import('hono');
const { default: openapi } = await import('../routes/openapi.js');
const { default: radar } = await import('../routes/radar.js');
const { verifyJWS } = await import('../services/credential.js');

// A GET route whose description says "signed" has to be mounted here.
const app = new Hono();
app.route('/radar', radar);

type Schema = { $ref?: string; description?: string; required?: string[]; properties?: Record<string, unknown> };
type Operation = {
  summary?: string; description?: string;
  responses: Record<string, { description?: string; content?: Record<string, { schema?: Schema }> }>;
};
const doc = await (await openapi.request('/openapi.json')).json() as {
  paths: Record<string, { get?: Operation }>; components: { schemas: Record<string, Schema> };
};

function schemaOf(op: Operation): Schema {
  const s = op.responses['200']?.content?.['application/json']?.schema ?? {};
  return s.$ref ? doc.components.schemas[s.$ref.split('/').pop()!] : s;
}

/** Whether a text says that the answer is signed. "not signed" does not. */
const saysSigned = (text: string) => /(?<!\bnot )\bsigned\b|\bJWS\b|\bEdDSA\b/i.test(text);

const claimsSignature = (op: Operation) =>
  saysSigned([op.summary, op.description, op.responses['200']?.description, schemaOf(op).description].join('\n'))
  || 'signature' in (schemaOf(op).properties ?? {});

/** Routes with a wrong claim that has its own job: the "Open" section of the invariant. */
const OPEN = ['/api/wallet/attest/{did}'];

const gets = Object.entries(doc.paths).flatMap(([path, item]) => (item.get ? [{ path, op: item.get }] : []));
const checked = gets.filter(({ path, op }) => !OPEN.includes(path) && (path.startsWith('/radar/') || claimsSignature(op)));

async function answer(path: string): Promise<Record<string, any>> {
  const res = await app.request(path.replace('{id}', ID));
  expect(res.status, `${path} has to be mounted in this test`).toBe(200);
  return await res.json() as Record<string, any>;
}

describe('invariant: the OpenAPI document calls an answer signed when it is', () => {
  it('finds the signed feed', () => {
    expect(checked.filter(({ op }) => claimsSignature(op)).map(({ path }) => path)).toContain('/radar/clusters');
  });

  it('an open route leaves the list once its description is right', () => {
    expect(gets.filter(({ path, op }) => OPEN.includes(path) && claimsSignature(op)).map(({ path }) => path)).toEqual(OPEN);
  });

  it.each(checked)('GET $path: signed in the text and signed in the answer agree', async ({ path, op }) => {
    const { signature } = await answer(path);
    expect({ signed: signature !== undefined }).toEqual({ signed: claimsSignature(op) });
    if (signature) expect(verifyJWS(signature.value).valid).toBe(true);
  });

  it.each(checked)('GET $path: the answer has every field the schema describes', async ({ path, op }) => {
    const { properties = {}, required = [] } = schemaOf(op);
    expect(Object.keys(await answer(path))).toEqual(expect.arrayContaining([...Object.keys(properties), ...required]));
  });

  it('GET /radar/operators: the schema describes every field of the answer', async () => {
    const { properties = {} } = schemaOf(doc.paths['/radar/operators'].get!);
    const body = await answer('/radar/operators');
    expect(Object.keys(properties).sort()).toEqual(Object.keys(body).sort());
    const entry = (properties.entries as { items: Schema }).items.properties!;
    expect(Object.keys(entry).sort()).toEqual(Object.keys(body.entries[0]).sort());
  });
});

describe('the reading of the text', () => {
  it.each([
    ['Operator ranking (signed)', true],
    ['Same EdDSA-JWS signing as /radar/clusters', true],
    ['Signed operator-cluster feed', true],
    ['Operator ranking', false],
    ['This answer is not signed.', false],
  ])('%s: %s', (text, signed) => expect(saysSigned(text)).toBe(signed));
});
