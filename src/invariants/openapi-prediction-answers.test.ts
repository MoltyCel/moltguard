// Enforces docs/invariants/openapi-prediction-answers.md: the OpenAPI document
// and the examples in the 402 describe the prediction answers with the fields
// and types the routes return.
//
// The real handlers answer, over a small in-memory table. Polymarket is stubbed
// with the answers recorded on 2026-12-23 and 24. The document is read as it is served.
import { generateKeyPairSync, randomBytes, sign as edSign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { holderProofText, MOLTRUST_AUDIENCE } from '../lib/holder-proof.js';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

const signer = generateKeyPairSync('ed25519');
process.env.MOLTGUARD_SIGNING_KEY = Buffer.from(signer.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64');
process.env.MOLTGUARD_PUBLIC_KEY = Buffer.from(signer.publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64');

type Row = Record<string, any>;
const DID = 'did:moltrust:owner00000000001';
const REVOKED_DID = 'did:moltrust:gone000000000001';
const agent = generateKeyPairSync('ed25519');
const agentHex = (agent.publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12).toString('hex');
const wallets = new Map<string, Row>();
const events: Row[] = [];
const nonces = new Map<string, Row>();

// Columns and defaults as in moltrust-api app/migrations/005_prediction_wallets.sql;
// numeric columns come back as strings.
vi.mock('../services/db.js', () => ({
  query: vi.fn(async (sql: string, p: any[] = []) => {
    const rows = (r: Row[]) => ({ rows: r, rowCount: r.length });
    const own = wallets.get(p[0]);
    if (sql.includes('FROM vc_challenges')) return rows(nonces.has(p[0]) ? [nonces.get(p[0])!] : []);
    if (sql.includes('UPDATE vc_challenges')) { nonces.get(p[0])!.used = true; return { rows: [], rowCount: 1 }; }
    if (sql.includes('revoked_at')) {
      return rows([p[0]].flat().includes(REVOKED_DID) ? [{ did: REVOKED_DID, revoked_at: new Date(), revocation_reason: 'key_compromise' }] : []);
    }
    if (sql.includes('FROM agents')) return rows(p[0] === DID ? [{ public_key_hex: agentHex }] : []);
    if (sql.includes('INSERT INTO prediction_market_events')) {
      // One array per column from $3 on, in the order of `AS t(...)`.
      const names = /AS t\(([^)]*)\)/.exec(sql)![1].split(',').map((n) => n.trim());
      for (const i of p[2].keys()) {
        const row: Row = Object.fromEntries(names.map((n, k) => [n, p[k + 2][i]]));
        events.push({ ...row, wallet_address: p[0], amount_in: String(row.amount_in), event_timestamp: new Date(row.event_timestamp) });
      }
      return rows([]);
    }
    if (sql.includes('JOIN prediction_wallets')) {
      return rows(events.filter((e) => e.market_id === p[0]).map((e) => ({ ...wallets.get(e.wallet_address), ...e })));
    }
    if (sql.includes('FROM prediction_market_events')) return rows(events.filter((e) => e.wallet_address === p[0]));
    if (sql.includes('INSERT INTO prediction_wallets')) {
      if (!own) {
        wallets.set(p[0], { address: p[0], platform: p[1], linked_did: null, total_bets: 0, total_volume: '0', net_pnl: '0',
          prediction_score: 0, score_breakdown: {}, last_synced: null, created_at: new Date() });
      }
      return rows([wallets.get(p[0])!]);
    }
    if (sql.includes('SET linked_did')) { Object.assign(own!, { linked_did: p[1], linked_at: new Date() }); return rows([own!]); }
    if (/UPDATE prediction_wallets SET\s+total_bets/.test(sql)) {
      Object.assign(own!, { total_bets: p[1], total_volume: String(p[2]), net_pnl: String(p[3]),
        prediction_score: p[4], score_breakdown: JSON.parse(p[5]), last_synced: new Date() });
      return rows([]);
    }
    if (sql.includes('total_bets > 0')) return rows([...wallets.values()].filter((w) => w.total_bets > 0));
    if (sql.includes('FROM prediction_wallets')) return rows(own ? [own] : []);
    throw new Error(`unexpected query: ${sql.slice(0, 60)}`);
  }),
}));

const { Hono } = await import('hono');
const { default: openapi } = await import('../routes/openapi.js');
const { default: prediction, vcPredictionRoute } = await import('../routes/prediction.js');
const { predictionWalletMessage } = await import('../services/wallet-proof.js');
const { BAZAAR_ENDPOINTS } = await import('../services/x402-bazaar.js');

const app = new Hono();
app.route('/prediction', prediction);
app.route('/vc/prediction', vcPredictionRoute);

type Schema = {
  $ref?: string; type?: string | string[]; enum?: unknown[]; format?: string;
  required?: string[]; properties?: Record<string, Schema>; items?: Schema;
};
type Operation = { responses: Record<string, { content?: Record<string, { schema?: Schema }> }> };
const doc = await (await openapi.request('/openapi.json')).json() as {
  paths: Record<string, Record<string, Operation>>; components: { schemas: Record<string, Schema> };
};

const resolve = (s: Schema): Schema => (s.$ref ? resolve(doc.components.schemas[s.$ref.split('/').pop()!]) : s);
const typeOf = (v: unknown) => (v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v);
const under = (at: string, key: string) => (at ? `${at}.${key}` : key);

/**
 * Where `value` departs from `schema`: a field the schema does not name, a
 * required field that is missing, another type. A schema without `properties`
 * leaves the fields of that object open. `seen` collects the schema fields met.
 */
function departures(schema: Schema, value: unknown, seen: Set<string>, at = ''): string[] {
  const s = resolve(schema);
  const types = [s.type ?? []].flat();
  const type = typeOf(value);
  if (!types.includes(type) && !(types.includes('integer') && Number.isInteger(value))) {
    return [`${at || 'answer'}: ${type}, described as ${types.join('|')}`];
  }
  if (value === null) return [];
  if (s.enum && !s.enum.includes(value)) return [`${at}: ${value} is not in the enum`];
  if (s.format === 'date-time' && !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/.test(String(value))) return [`${at}: not a date-time`];
  if (Array.isArray(value)) return value.flatMap((v) => departures(s.items ?? {}, v, seen, `${at}[]`));
  if (type !== 'object' || !s.properties) return [];
  const fields = value as Row;
  const found = (s.required ?? []).filter((k) => !(k in fields)).map((k) => `${under(at, k)}: required, missing`);
  for (const [k, v] of Object.entries(fields)) {
    const name = under(at, k);
    if (s.properties[k]) {
      seen.add(name);
      found.push(...departures(s.properties[k], v, seen, name));
    } else found.push(`${name}: not described`);
  }
  return found;
}

/** Every field a schema names, as a path. */
function described(schema: Schema, at = ''): string[] {
  const s = resolve(schema);
  if (s.items) return described(s.items, `${at}[]`);
  return Object.entries(s.properties ?? {}).flatMap(([k, v]) => [under(at, k), ...described(v, under(at, k))]);
}

/** Every field of a value, as a path. */
function fieldsOf(value: unknown, at = ''): string[] {
  if (Array.isArray(value)) return [...new Set(value.flatMap((v) => fieldsOf(v, `${at}[]`)))];
  if (typeOf(value) !== 'object') return [];
  return Object.entries(value as Row).flatMap(([k, v]) => [under(at, k), ...fieldsOf(v, under(at, k))]);
}

/** The objects and lists an example leaves empty, that is, does not spell out. */
function notSpelledOut(value: unknown, at = ''): string[] {
  if (Array.isArray(value)) return value.length === 0 ? [at] : value.flatMap((v) => notSpelledOut(v, `${at}[]`));
  if (typeOf(value) !== 'object') return [];
  const entries = Object.entries(value as Row);
  return entries.length === 0 ? [at] : entries.flatMap(([k, v]) => notSpelledOut(v, under(at, k)));
}

const recorded = (name: string) =>
  readFileSync(join(import.meta.dirname, '..', 'services', 'fixtures', 'polymarket', name), 'utf8');
const RECORDED_WALLET: string = JSON.parse(recorded('v2-activity.json')).data[0].proxy_wallet;
const account = privateKeyToAccount(generatePrivateKey());
const WALLET = account.address.toLowerCase();
const NEW_WALLET = '0x' + 'cd'.repeat(20);
const REVOKED_WALLET = '0x' + 'ef'.repeat(20);

const realFetch = globalThis.fetch;
/** `METHOD /path` as in the document -> answers with status 200. */
const answers: Record<string, unknown[]> = {};

async function call(operation: string, path: string, body?: Row): Promise<Row> {
  const method = operation.split(' ')[0];
  const res = await app.request(path, body
    ? { method, headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : { method });
  const answer = await res.json() as Row;
  expect(res.status, `${operation}: ${JSON.stringify(answer)}`).toBe(200);
  (answers[operation] ??= []).push(answer);
  return answer;
}

async function proofs(action: 'link' | 'issue') {
  const nonce = randomBytes(32).toString('hex');
  nonces.set(nonce, { id: 1, did: DID, expires_at: new Date(Date.now() + 300_000).toISOString(), used: false });
  const purpose = action === 'link' ? '/prediction/wallet-link' : '/vc/prediction/issue';
  const text = holderProofText({ purpose, audience: MOLTRUST_AUDIENCE }, DID, nonce);
  return {
    did: DID,
    proof: { nonce, signatureB64url: edSign(null, Buffer.from(text), agent.privateKey).toString('base64url') },
    walletSignature: await account.signMessage({ message: predictionWalletMessage(action, WALLET, DID, nonce) }),
  };
}

beforeAll(async () => {
  globalThis.fetch = (async (url: string) => {
    const { pathname, searchParams } = new URL(String(url));
    if ([NEW_WALLET, REVOKED_WALLET].includes(searchParams.get('user')!)) return Response.json({ data: [] });
    const file = pathname.slice(1).replace('/', '-') + (searchParams.get('sort_direction') === 'ASC' ? '-first' : '');
    return new Response(recorded(`${file}.json`).replaceAll(RECORDED_WALLET, WALLET));
  }) as typeof fetch;

  // One wallet without a trade, one with a record, so that both forms of an answer occur.
  // A third has a record and is bound to a revoked DID.
  await call('POST /prediction/wallet-link', '/prediction/wallet-link', { address: NEW_WALLET });
  await call('POST /prediction/wallet-link', '/prediction/wallet-link', { address: WALLET, ...(await proofs('link')) });
  await call('GET /prediction/wallet/{address}', `/prediction/wallet/${NEW_WALLET}`);
  const { recentEvents } = await call('GET /prediction/wallet/{address}', `/prediction/wallet/${WALLET}`);
  wallets.set(REVOKED_WALLET, { ...wallets.get(WALLET), address: REVOKED_WALLET, linked_did: REVOKED_DID });
  events.push({ ...events.find((e) => e.market_id === recentEvents[0].marketId)!, wallet_address: REVOKED_WALLET });
  await call('POST /prediction/wallet-link', '/prediction/wallet-link', { address: REVOKED_WALLET });
  await call('GET /prediction/wallet/{address}', `/prediction/wallet/${REVOKED_WALLET}`);
  await call('GET /prediction/leaderboard', '/prediction/leaderboard');
  await call('GET /prediction/integrity/{market_id}', `/prediction/integrity/${recentEvents[0].marketId}`);
  await call('POST /vc/prediction/issue', '/vc/prediction/issue', { address: WALLET, ...(await proofs('issue')) });
});
afterAll(() => { globalThis.fetch = realFetch; });

const operations = Object.entries(doc.paths)
  .filter(([path]) => /^\/(vc\/)?prediction\//.test(path))
  .flatMap(([path, item]) => Object.entries(item).map(([method, op]) => ({
    operation: `${method.toUpperCase()} ${path}`,
    schema: op.responses['200']?.content?.['application/json']?.schema ?? {},
  })));

describe('invariant: the OpenAPI document describes the prediction answers the routes give', () => {
  it('every prediction route in the document is called here', () => {
    expect(operations).toHaveLength(5);
    expect(operations.map(({ operation }) => operation).sort()).toEqual(Object.keys(answers).sort());
  });

  it.each(operations)('$operation: every field of the answer is described, with its type', ({ operation, schema }) => {
    expect(answers[operation].flatMap((a) => departures(schema, a, new Set()))).toEqual([]);
  });

  it.each(operations)('$operation: every field described occurs in an answer', ({ operation, schema }) => {
    const seen = new Set<string>();
    for (const a of answers[operation]) departures(schema, a, seen);
    expect(described(schema)).not.toEqual([]); // a schema without fields describes nothing
    expect(described(schema).filter((f) => !seen.has(f))).toEqual([]);
  });
});

describe('invariant: the example in the 402 has the fields of the answer', () => {
  const PRICED: Array<[string, string]> = [
    ['GET /prediction/integrity', 'GET /prediction/integrity/{market_id}'],
    ['POST /vc/prediction/issue', 'POST /vc/prediction/issue'],
  ];

  it('every priced prediction route is compared here', () => {
    expect(Object.keys(BAZAAR_ENDPOINTS).filter((k) => k.includes('/prediction/')).sort()).toEqual(PRICED.map(([k]) => k).sort());
  });

  it.each(PRICED)('%s', (key, operation) => {
    const example = BAZAAR_ENDPOINTS[key].output!.example;
    const open = notSpelledOut(example);
    const compared = (field: string) => !open.some((o) => field.startsWith(`${o}.`) || field.startsWith(`${o}[]`));
    expect(fieldsOf(example).sort()).toEqual(fieldsOf(answers[operation][0]).filter(compared).sort());
    const { schema } = operations.find((o) => o.operation === operation)!;
    expect(departures(schema, example, new Set()).filter(compared)).toEqual([]);
  });
});

describe('the comparison', () => {
  const schema: Schema = { type: 'object', required: ['a'], properties: {
    a: { type: 'integer' }, b: { type: ['string', 'null'] },
    c: { type: 'array', items: { type: 'object', properties: { d: { type: 'number' } } } },
  } };
  it.each<[unknown, string[]]>([
    [{ a: 1, b: null, c: [{ d: 0.5 }] }, []],
    [{ b: 'x' }, ['a: required, missing']],
    [{ a: 1.5 }, ['a: number, described as integer']],
    [{ a: 1, e: 1 }, ['e: not described']],
    [{ a: 1, c: [{ f: 1 }] }, ['c[].f: not described']],
    [[], ['answer: array, described as object']],
  ])('%j', (value, found) => { expect(departures(schema, value, new Set())).toEqual(found); });
});
