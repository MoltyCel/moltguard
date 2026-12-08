// Red-team lab (ops REDTEAM-1, criterion 3).
//
// Runs the real Hono app, or one route module, in this process through
// app.request(), with two things replaced and nothing else:
//
//   - the network: globalThis.fetch throws unless a test registered a stub for
//     that URL, and a raw TCP/TLS connect throws too, so pg, node:http, the AWS
//     SDK and viem's http transport cannot leave the process either;
//   - the environment: a throwaway Ed25519 signing key, a JWT secret, a
//     payment address and the rest of the configuration the app reads at load
//     time, all generated here and never written anywhere.
//
// The database is the one stand-in a test file has to name itself, because a
// module mock must be declared in the file that imports the module:
//
//   vi.mock('../services/db.js', async () => (await import('./lab.js')).dbModule());
//
// Application code is not changed. Where the code offers a seam of its own
// (setAnchorSender, fetchImpl parameters) the tests use it; everything else
// goes through the stubs below.
import { vi } from 'vitest';
import net from 'node:net';
import tls from 'node:tls';
import { generateKeyPairSync, randomBytes, sign as edSign, verify as edVerify } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import bcrypt from 'bcryptjs';

// ── network ──────────────────────────────────────────────────────────────

export class LabNetworkRefused extends Error {
  constructor(target: string) {
    super(`lab: outbound network refused (${target})`);
    this.name = 'LabNetworkRefused';
  }
}

export type StubHandler = (url: URL, init: RequestInit | undefined) => Response | Promise<Response>;
type Stub = { match: (url: URL) => boolean; handler: StubHandler };

const stubs: Stub[] = [];
/** Every outbound URL a test's code tried, stubbed or not, in order. */
export const outbound: string[] = [];

const realFetch = globalThis.fetch;
const realConnect = net.Socket.prototype.connect;
const realTlsConnect = tls.connect;

async function labFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
  outbound.push(raw);
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new LabNetworkRefused(raw);
  }
  for (let i = stubs.length - 1; i >= 0; i--) {
    if (stubs[i].match(url)) return stubs[i].handler(url, init);
  }
  throw new LabNetworkRefused(url.origin + url.pathname);
}

/** Refuse all outbound traffic. Idempotent; called by loadApp and loadModule. */
export function refuseNetwork(): void {
  globalThis.fetch = labFetch as typeof fetch;
  net.Socket.prototype.connect = function connect(this: net.Socket, ...args: any[]) {
    const first = args[0];
    const target = typeof first === 'object' && first !== null
      ? `${first.host ?? first.path ?? '?'}:${first.port ?? ''}`
      : String(first);
    throw new LabNetworkRefused(`tcp ${target}`);
  } as any;
  (tls as any).connect = (...args: any[]) => {
    throw new LabNetworkRefused(`tls ${JSON.stringify(args[0])?.slice(0, 80)}`);
  };
}

/** Undo refuseNetwork. Only the lab self-test needs this. */
export function restoreNetwork(): void {
  globalThis.fetch = realFetch;
  net.Socket.prototype.connect = realConnect;
  (tls as any).connect = realTlsConnect;
}

/** Answer requests whose URL matches. Later stubs win over earlier ones. */
export function stub(match: string | RegExp | ((u: URL) => boolean), handler: StubHandler): void {
  const fn = typeof match === 'function' ? match
    : typeof match === 'string' ? (u: URL) => u.href.startsWith(match)
    : (u: URL) => match.test(u.href);
  stubs.push({ match: fn, handler });
}

/** Drop every stub and the outbound log. */
export function resetStubs(): void {
  stubs.length = 0;
  outbound.length = 0;
}

export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

// ── chain and indexer stand-ins ──────────────────────────────────────────

const RPC_HOSTS = /^(https:\/\/rpc\.lab\.example|https:\/\/mainnet\.base\.org|https:\/\/1rpc\.io)/;
const BLOCKSCOUT = 'https://base.blockscout.com/api';

export type ChainState = {
  ethWei?: bigint;
  block?: number;
  usdcMicro?: bigint;
  erc8004Balance?: bigint;
  txs?: Array<{ hash: string; from: string; to: string; value: string; timeStamp: string }>;
};

/**
 * Base RPC and Blockscout for one wallet history. eth_call answers balanceOf
 * with usdcMicro for the USDC contract and erc8004Balance for anything else.
 */
export function stubChain(state: ChainState = {}): void {
  const word = (n: bigint) => '0x' + n.toString(16).padStart(64, '0');
  stub((u) => RPC_HOSTS.test(u.href), async (_u, init) => {
    const req = JSON.parse(String(init?.body ?? '{}'));
    const one = (r: any) => {
      let result: unknown;
      switch (r.method) {
        case 'eth_chainId': result = '0x2105'; break;
        case 'eth_blockNumber': result = '0x' + (state.block ?? 23_000_000).toString(16); break;
        case 'eth_getBalance': result = '0x' + (state.ethWei ?? 0n).toString(16); break;
        case 'eth_call': {
          const to = String(r.params?.[0]?.to ?? '').toLowerCase();
          const usdc = to === '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';
          result = word(usdc ? (state.usdcMicro ?? 0n) : (state.erc8004Balance ?? 0n));
          break;
        }
        default: return { jsonrpc: '2.0', id: r.id, error: { code: -32601, message: 'lab: no such method' } };
      }
      return { jsonrpc: '2.0', id: r.id, result };
    };
    return json(Array.isArray(req) ? req.map(one) : one(req));
  });
  stub(BLOCKSCOUT + '?', () => json({ status: '1', result: state.txs ?? [] }));
  stub(BLOCKSCOUT + '/v2/', (u) => u.pathname.endsWith('/counters')
    ? json({ transactions_count: String(state.txs?.length ?? 0) })
    : json({}));
}

/** Every upstream failing: RPC and Blockscout answer with a thrown error. */
export function failChain(): void {
  stub((u) => RPC_HOSTS.test(u.href) || u.href.startsWith(BLOCKSCOUT), () => {
    throw new TypeError('lab: upstream down');
  });
}

// ── database stand-in ────────────────────────────────────────────────────

export type QueryResult = { rows: any[]; rowCount?: number };
export type QueryHandler = (text: string, params: any[]) => QueryResult | undefined | Promise<QueryResult | undefined>;

export const db = {
  /** Every statement the code ran, in order. */
  log: [] as Array<{ text: string; params: any[] }>,
  /** When true every query and connect throws, the way a lost database does. */
  down: false,
  handlers: [] as QueryHandler[],
  /** First handler that returns a result wins; otherwise no rows. */
  on(handler: QueryHandler) { this.handlers.push(handler); },
  reset() { this.log = []; this.down = false; this.handlers = []; },
  async query(text: string, params: any[] = []): Promise<QueryResult> {
    // A real round trip yields to the event loop; so does this one.
    await new Promise((r) => setImmediate(r));
    this.log.push({ text, params });
    if (this.down) {
      const err: any = new Error('lab: database is down');
      err.code = 'ECONNREFUSED';
      throw err;
    }
    for (const h of this.handlers) {
      const r = await h(text, params);
      if (r) return { rowCount: r.rows.length, ...r };
    }
    return { rows: [], rowCount: 0 };
  },
};

/** The module that replaces src/services/db.ts. */
export function dbModule() {
  const pool = {
    query: (t: string, p?: any[]) => db.query(t, p),
    connect: async () => {
      await new Promise((r) => setImmediate(r));
      if (db.down) throw Object.assign(new Error('lab: database is down'), { code: 'ECONNREFUSED' });
      return { query: (t: string, p?: any[]) => db.query(t, p), release: () => undefined };
    },
  };
  return { query: (t: string, p?: any[]) => db.query(t, p), default: pool };
}

// ── payment stand-in ─────────────────────────────────────────────────────

/** The one payment header the lab treats as paid and verified. */
export const LAB_PAYMENT = 'lab-verified-payment';
export const payments = {
  verified: 0,
  committed: 0,
  released: 0,
  reset() { this.verified = 0; this.committed = 0; this.released = 0; },
};

/**
 * Module factory for src/services/x402-verify.ts: LAB_PAYMENT verifies, any
 * other header goes to the real verifier (whose facilitator and chain calls
 * then meet the refused network). Use as
 *   vi.mock('../services/x402-verify.js', async (io) => (await import('./lab.js')).x402VerifyModule(io));
 */
export async function x402VerifyModule(importOriginal: () => Promise<any>) {
  const actual = await importOriginal();
  // The settled outcome the real verifier would return; the tx is a lab
  // constant and never leaves the test process.
  const settled = { ok: true, txHash: '0x' + 'ab'.repeat(32), paid: 0, payer: null, block: 1 };
  async function verifyPayment(header: string, ...rest: any[]) {
    if (header !== LAB_PAYMENT) return actual.verifyPayment(header, ...rest);
    payments.verified++;
    payments.committed++;
    return settled;
  }
  async function preparePayment(header: string, ...rest: any[]) {
    if (header !== LAB_PAYMENT) return actual.preparePayment(header, ...rest);
    payments.verified++;
    return {
      ok: true,
      rail: 'eip3009',
      commit: async () => { payments.committed++; return settled; },
      release: async () => { payments.released++; },
    };
  }
  return { ...actual, verifyPayment, preparePayment };
}

// ── environment ──────────────────────────────────────────────────────────

const { publicKey, privateKey } = generateKeyPairSync('ed25519');
export const LAB_PUBLIC_KEY = publicKey;
const privPem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
const pubPem = publicKey.export({ format: 'pem', type: 'spki' }).toString();

export const LAB_HARNESS_PASSWORD = 'lab-' + randomBytes(8).toString('hex');
export const LAB_DIR = mkdtempSync(join(tmpdir(), 'moltguard-redteam-'));
export const LAB_RADAR_STORE = join(LAB_DIR, 'radar_store.json');
export const LAB_OPERATOR_DID = 'did:moltrust:00000000000000aa';
export const LAB_PAY_TO = '0x00000000000000000000000000000000000Ab123';

/** What the app reads from its environment, as throwaway stand-ins. */
export function labEnv(): Record<string, string> {
  return {
    NODE_ENV: 'test',
    MOLTGUARD_SIGNING_KEY: Buffer.from(privPem).toString('base64'),
    MOLTGUARD_PUBLIC_KEY: Buffer.from(pubPem).toString('base64'),
    JWT_SECRET: randomBytes(32).toString('hex'),
    HARNESS_PASSWORD_HASH: bcrypt.hashSync(LAB_HARNESS_PASSWORD, 4),
    BASE_ADDR: LAB_PAY_TO,
    BASE_RPC_URL: 'https://rpc.lab.example',
    FACILITATOR_URL: 'https://facilitator.lab.example',
    MOLTGUARD_DB_URL: 'postgresql://lab@127.0.0.1:1/lab',
    MOLTRUST_JWKS_PATH: join(LAB_DIR, 'no-jwks.json'),
    MOLTRUST_GATE_OPERATOR_DID: LAB_OPERATOR_DID,
    MOLTRUST_SECRETS_FILE: join(LAB_DIR, 'no-secrets'),
    RADAR_STORE: LAB_RADAR_STORE,
    MCP_SCAN_ENABLED: 'false',
    ANTHROPIC_API_KEY: 'lab',
    AWS_REGION: 'eu-central-1',
    X402_ENABLED: 'false',
  };
}

const UNSET = ['MOLTGUARD_SIGNING_KEY_ENCRYPTED', 'KMS_KEY_ID', 'SKILL_ANCHOR_ENABLED', 'BASE_WRITE_KEY',
  'ERC8004_REGISTRY', 'GITHUB_TOKEN', 'MOLCHECK_UPSTREAM_URL', 'MOLTGUARD_TRUSTED_PROXIES', 'MOLTGUARD_PUBLIC_KEY_HEX'];

/** Write the stand-ins into process.env. `undefined` in overrides unsets a variable. */
export function applyEnv(overrides: Record<string, string | undefined> = {}): void {
  for (const k of UNSET) delete process.env[k];
  for (const [k, v] of Object.entries({ ...labEnv(), ...overrides })) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
}

/** A radar store with the given markets, at the path RADAR_STORE names. */
export function writeRadarStore(markets: Record<string, unknown>, generated = new Date().toISOString()): void {
  writeFileSync(LAB_RADAR_STORE, JSON.stringify({ generated, markets }));
}

// ── app loaders ──────────────────────────────────────────────────────────

export type LabApp = { request: (path: string, init?: RequestInit) => Promise<Response> };

function mockProcessEdges(): void {
  // index.ts ends in serve(); here it hands over the fetch function instead
  // of binding a port.
  vi.doMock('@hono/node-server', () => ({
    serve: (opts: { fetch: (r: Request) => Promise<Response> }) => { captured = opts.fetch; return {}; },
  }));
}
let captured: ((r: Request) => Promise<Response>) | null = null;

/**
 * The whole app as src/index.ts builds it: CORS, logger, request log, the x402
 * middleware, every route, the 404 and error handlers. Env is applied first,
 * because config, the x402 middleware and several services read it at load.
 */
export async function loadApp(env: Record<string, string | undefined> = {}): Promise<LabApp> {
  applyEnv(env);
  refuseNetwork();
  mockProcessEdges();
  const log = console.log;
  console.log = () => undefined; // the start banner
  try {
    await import('../index.js');
  } finally {
    console.log = log;
  }
  if (!captured) throw new Error('lab: src/index.ts did not call serve()');
  const fetchFn = captured;
  return {
    request: (path, init) => fetchFn(new Request(new URL(path, 'http://lab.local'), init)),
  };
}

/** One route module mounted at `base`, without the global middleware. */
export async function loadModule(modulePath: string, base = '/', env: Record<string, string | undefined> = {}): Promise<LabApp> {
  applyEnv(env);
  refuseNetwork();
  const { Hono } = await import('hono');
  const mod = await import(/* @vite-ignore */ modulePath);
  const app = new Hono();
  app.route(base, mod.default);
  return { request: (path, init) => Promise.resolve(app.request(path, init)) };
}

// ── verdicts ─────────────────────────────────────────────────────────────

const TRUE_FLAGS = new Set(['valid', 'is_valid', 'verified', 'allowed', 'allow', 'authorized', 'passed',
  'trusted', 'eligible', 'binding_verified', 'signature_valid', 'proof_valid', 'skin_in_the_game']);
const ALLOW_FIELDS = new Set(['decision', 'verdict', 'result', 'status']);
const ALLOW_VALUES = new Set(['ALLOW', 'allow', 'allowed', 'APPROVED', 'approved', 'VALID', 'valid', 'PASS',
  'pass', 'permit', 'PERMIT', 'SAFE']);
const SCORE_FIELDS = new Set(['score', 'trust_score', 'trustScore']);

/** Every place in a JSON answer that says yes. Empty = no positive answer. */
export function positiveSignals(body: unknown, path = '$'): string[] {
  const out: string[] = [];
  if (Array.isArray(body)) {
    body.forEach((v, i) => out.push(...positiveSignals(v, `${path}[${i}]`)));
  } else if (body && typeof body === 'object') {
    for (const [k, v] of Object.entries(body as Record<string, unknown>)) {
      const p = `${path}.${k}`;
      if (TRUE_FLAGS.has(k) && v === true) out.push(`${p}=true`);
      else if (ALLOW_FIELDS.has(k) && typeof v === 'string' && ALLOW_VALUES.has(v)) out.push(`${p}=${v}`);
      else if (SCORE_FIELDS.has(k) && typeof v === 'number' && v > 0) out.push(`${p}=${v}`);
      else out.push(...positiveSignals(v, p));
    }
  }
  return out;
}

/** Does this compact JWS verify under the lab's MoltGuard key? */
export function jwsVerifies(jws: string): boolean {
  const parts = String(jws).split('.');
  if (parts.length !== 3) return false;
  try {
    return edVerify(null, Buffer.from(`${parts[0]}.${parts[1]}`), LAB_PUBLIC_KEY, Buffer.from(parts[2], 'base64url'));
  } catch {
    return false;
  }
}

export function jwsPayload(jws: string): any {
  return JSON.parse(Buffer.from(String(jws).split('.')[1], 'base64url').toString());
}

/** A JWS signed with the lab's MoltGuard key, for verifier tests. */
export function signWithLabKey(payload: object, header: object = { alg: 'EdDSA', typ: 'JWT', kid: 'did:web:moltrust.ch#moltguard-key-1' }): string {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const s = edSign(null, Buffer.from(`${h}.${p}`), privateKey).toString('base64url');
  return `${h}.${p}.${s}`;
}

