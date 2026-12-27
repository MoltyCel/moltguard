// A paid service to test against: the real x402 middleware and verifier behind a
// real HTTP server, with a real PostgreSQL. Only the network is stubbed, over
// HTTP: a facilitator that can settle and stay silent, and a Base node.
//
// Used by the invariants on paid requests: settlement-outcome-unknown,
// paid-answer-lost, payment-identifier. The database is the one named by
// MOLTGUARD_TEST_PG (CI: the service container in ci.yml). Without it they are
// skipped on a developer's machine and fail in CI, by the test below, which runs
// in each of them. The name ends in .test.ts because this is no code of the
// service, and that is how the guards that search the sources know.
import http from 'node:http';
import { readdirSync, readFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { expect, it } from 'vitest';
import pg from 'pg';
import { decodeFunctionData, encodeAbiParameters, parseAbi } from 'viem';
import { generatePrivateKey, privateKeyToAccount, type PrivateKeyAccount } from 'viem/accounts';

export const ADMIN_URL = process.env.MOLTGUARD_TEST_PG;

it('has a database to ask in CI', () => {
  if (process.env.CI) expect(ADMIN_URL, 'MOLTGUARD_TEST_PG').toBeTruthy();
});

const ROOT = join(import.meta.dirname, '..', '..');
export const WALLET = '0x00000000000000000000000000000000000Ab123';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const TRANSFER = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const USED = '0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5';
const STATE_ABI = parseAbi(['function authorizationState(address authorizer, bytes32 nonce) view returns (bool)']);

export const hex32 = () => `0x${randomBytes(32).toString('hex')}` as `0x${string}`;
export const tick = (ms: number) => new Promise((done) => setTimeout(done, ms));
const pad = (a: string) => `0x${'0'.repeat(24)}${a.slice(2).toLowerCase()}`;
const hex = (n: number | bigint) => `0x${BigInt(n).toString(16)}`;

// --- the chain ------------------------------------------------------------------
interface Transfer { tx: string; from: string; value: bigint; nonce: string; block: number }
const START = Math.floor(Date.now() / 1000);
const FIRST_BLOCK = 70_000_000;
const blockNow = () => FIRST_BLOCK + Math.floor((Date.now() / 1000 - START) * 5);

export const chain = {
  transfers: [] as Transfer[],
  /** 'down': the node answers nothing but errors. 'noReceipts': it does not know a transaction yet. */
  node: 'up' as 'up' | 'down' | 'noReceipts',
  /** The node lags: it does not know yet that a nonce is used. */
  lagging: false,
  /** Move money, as USDC does it: once per payer and nonce. */
  mine(from: string, value: bigint | string, nonce: string, secondsAgo = 0): string {
    if (this.find(from, nonce)) throw new Error('nonce already used');
    const tx = hex32();
    this.transfers.push({ tx, from: from.toLowerCase(), value: BigInt(value), nonce: nonce.toLowerCase(), block: blockNow() - secondsAgo * 5 });
    return tx;
  },
  find(from: string, nonce: string) {
    return this.transfers.find((t) => t.from === from.toLowerCase() && t.nonce === nonce.toLowerCase());
  },
  /** How often this buyer was charged. */
  charges(buyer: PrivateKeyAccount) {
    return this.transfers.filter((t) => t.from === buyer.address.toLowerCase()).length;
  },
};

function logsOf(t: Transfer) {
  const at = { address: USDC, blockNumber: hex(t.block), transactionHash: t.tx, transactionIndex: '0x0', blockHash: hex32(), removed: false };
  return [
    { ...at, logIndex: '0x0', topics: [USED, pad(t.from), t.nonce], data: '0x' },
    { ...at, logIndex: '0x1', topics: [TRANSFER, pad(t.from), pad(WALLET)], data: `0x${t.value.toString(16).padStart(64, '0')}` },
  ];
}

function rpc(method: string, params: any[]): unknown {
  switch (method) {
    case 'eth_chainId': return '0x2105';
    case 'eth_blockNumber': return hex(blockNow());
    case 'eth_getTransactionReceipt': {
      const t = chain.node === 'noReceipts' ? undefined : chain.transfers.find((x) => x.tx === params[0]);
      return t ? {
        transactionHash: t.tx, status: '0x1', blockNumber: hex(t.block), blockHash: hex32(), transactionIndex: '0x0',
        from: WALLET, to: USDC, cumulativeGasUsed: '0x1', gasUsed: '0x1', effectiveGasPrice: '0x1',
        logsBloom: `0x${'0'.repeat(512)}`, type: '0x2', contractAddress: null, logs: logsOf(t),
      } : null;
    }
    case 'eth_getBlockByNumber': {
      const n = params[0] === 'latest' ? blockNow() : Number(params[0]);
      return {
        number: hex(n), timestamp: hex(START + Math.floor((n - FIRST_BLOCK) / 5)), hash: hex32(), parentHash: hex32(),
        transactions: [], uncles: [], gasLimit: '0x1', gasUsed: '0x1', difficulty: '0x0', size: '0x1', nonce: '0x0000000000000000',
        logsBloom: `0x${'0'.repeat(512)}`, extraData: '0x', miner: WALLET, stateRoot: hex32(), receiptsRoot: hex32(),
        transactionsRoot: hex32(), sha3Uncles: hex32(), baseFeePerGas: '0x1',
      };
    }
    case 'eth_call': {
      const { args } = decodeFunctionData({ abi: STATE_ABI, data: params[0].data });
      return encodeAbiParameters([{ type: 'bool' }], [!chain.lagging && Boolean(chain.find(args[0], args[1]))]);
    }
    case 'eth_getLogs': {
      const [{ topics, fromBlock, toBlock }] = params;
      if (Number(toBlock) - Number(fromBlock) >= 2000) throw new Error('block range too large');
      return chain.transfers
        .filter((t) => t.block >= Number(fromBlock) && t.block <= Number(toBlock))
        .flatMap(logsOf)
        .filter((l) => (topics as (string | null)[]).every((x, i) => x === null || x.toLowerCase() === l.topics[i]?.toLowerCase()));
    }
    default: throw new Error(`not stubbed: ${method}`);
  }
}

// --- the facilitator --------------------------------------------------------------
type FacilitatorMode =
  | 'settle'
  /** It settles, and its answer never comes / stops in the middle / is a 500 / names the transaction and calls it a failure. */
  | 'settleThenHang' | 'settleThenStall' | 'settleThen500' | 'settleThenTimedOut'
  /** Nothing moves, and no answer comes / it says no. */
  | 'hang' | 'refuse';
export const facilitator = {
  mode: 'settle' as FacilitatorMode,
  calls: 0,
  /** Runs while a settlement is under way, before the facilitator does anything. */
  during: async () => {},
};

async function settleRequest(raw: string, res: http.ServerResponse) {
  const { from, value, nonce } = JSON.parse(raw).paymentPayload.payload.authorization;
  const say = (status: number, body: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  };
  const { mode } = facilitator;
  facilitator.calls += 1;
  await facilitator.during();
  if (mode === 'hang') return;
  if (mode === 'refuse') return say(200, { success: false, errorReason: 'insufficient_funds', transaction: '' });
  if (chain.find(from, nonce)) return say(200, { success: false, errorReason: 'invalid_exact_evm_nonce_already_used', transaction: '' });
  const transaction = chain.mine(from, value, nonce);
  if (mode === 'settleThenHang') return;
  if (mode === 'settleThenStall') {
    res.writeHead(200, { 'content-type': 'application/json' });
    return void res.write('{"success":');
  }
  if (mode === 'settleThen500') return say(500, {});
  if (mode === 'settleThenTimedOut') return say(200, { success: false, errorReason: 'transaction_confirmation_timed_out', transaction });
  return say(200, { success: true, transaction, payer: from });
}

const stub = http.createServer((req, res) => {
  let raw = '';
  req.on('data', (d) => { raw += d; });
  req.on('end', () => {
    if (req.url === '/settle') return void settleRequest(raw, res);
    const { id, method, params } = JSON.parse(raw);
    let body: object;
    try {
      if (chain.node === 'down') throw new Error('node is down');
      body = { result: rpc(method, params ?? []) };
    } catch (err) {
      body = { error: { code: -32000, message: (err as Error).message } };
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id, ...body }));
  });
});

// --- database and environment -------------------------------------------------------
export let db: pg.Pool;

/**
 * Start the stubs, create the database and point the service at both. Call it
 * before the first import of the service: config.ts reads the environment once.
 */
export async function preparePaidService(database: string): Promise<void> {
  await new Promise<void>((up) => stub.listen(0, '127.0.0.1', up));
  const base = `http://127.0.0.1:${(stub.address() as AddressInfo).port}`;
  Object.assign(process.env, {
    X402_ENABLED: 'true', BASE_ADDR: WALLET, MOLTRUST_JWKS_PATH: '/nonexistent/jwks.json',
    MOLTRUST_GATE_OPERATOR_DID: 'did:moltrust:214298170282752d',
    // Long enough for the stub to answer on a busy machine: it runs in this process.
    FACILITATOR_URL: base, FACILITATOR_TIMEOUT_MS: '1500', BASE_RPC_URL: `${base}/rpc`,
  });
  if (!ADMIN_URL) return;
  const url = new URL(ADMIN_URL);
  const server = new pg.Client({ connectionString: url.href });
  await server.connect();
  await server.query(`DROP DATABASE IF EXISTS ${database}`);
  await server.query(`CREATE DATABASE ${database}`);
  await server.end();
  url.pathname = `/${database}`;
  process.env.MOLTGUARD_DB_URL = url.href;
  db = new pg.Pool({ connectionString: url.href, max: 3 });
  // Who owns a table is the subject of db-role.test.ts, which creates that role.
  const schema = readFileSync(join(ROOT, 'src/invariants/fixtures/shared-schema.sql'), 'utf8');
  await db.query(schema.replace('SET ROLE moltstack;', ''));
  for (const f of readdirSync(join(ROOT, 'migrations')).sort()) {
    if (/moltguard_tables|x402/.test(f)) await db.query(readFileSync(join(ROOT, 'migrations', f), 'utf8'));
  }
}

export async function stopPaidService(): Promise<void> {
  stub.closeAllConnections();
  stub.close();
  await db?.end();
}

export async function resetPaidService(): Promise<void> {
  chain.transfers.length = 0;
  chain.node = 'up';
  chain.lagging = false;
  facilitator.mode = 'settle';
  facilitator.calls = 0;
  facilitator.during = async () => {};
  await db.query('DELETE FROM x402_authorizations; DELETE FROM x402_receipts; DELETE FROM payment_events');
}

/** Let `seconds` pass for the rows of the payment tables. */
export async function pass(seconds: number): Promise<void> {
  const { rows } = await db.query(`SELECT table_name, column_name FROM information_schema.columns
    WHERE table_name IN ('x402_authorizations', 'x402_receipts') AND data_type = 'timestamp with time zone'`);
  for (const { table_name: t, column_name: c } of rows) {
    await db.query(`UPDATE ${t} SET ${c} = ${c} - INTERVAL '${seconds} seconds'`);
  }
}

/**
 * What the database holds when the process is killed at this moment: call it
 * while a request is under way, let that request end, then call the function it
 * returns.
 */
export async function crashHere(): Promise<() => Promise<void>> {
  await db.query('DROP TABLE IF EXISTS crash_a, crash_r');
  await db.query('CREATE TABLE crash_a AS SELECT * FROM x402_authorizations');
  await db.query('CREATE TABLE crash_r AS SELECT * FROM x402_receipts');
  return async () => {
    await db.query(`DELETE FROM x402_authorizations; DELETE FROM x402_receipts;
      INSERT INTO x402_authorizations SELECT * FROM crash_a; INSERT INTO x402_receipts SELECT * FROM crash_r`);
  };
}

// --- the routes -----------------------------------------------------------------------
export interface Target { method: string; path: string; price: number; body?: string }
const address = () => `0x${randomBytes(20).toString('hex')}`;
const PARAM: Record<string, () => string> = {
  'GET /api/agent/score': address,
  'GET /api/agent/detail': address,
  'GET /api/sybil/scan': address,
  'GET /api/market/check': () => String(1_000_000 + randomBytes(3).readUIntBE(0, 3)),
  'GET /prediction/integrity': hex32,
  'GET /radar/market': hex32,
};
const bodyOf = (key: string, n: number): object => (key === 'POST /api/molcheck/check'
  ? { mandate: {}, transaction: { amount: n } }
  : key === 'POST /api/credential/issue' ? { address: `0x${String(n).padStart(40, '0')}` }
    : { agentDID: 'did:moltrust:00000000000000aa', spendLimit: n, proof: { nonce: 'a', signatureB64url: 'b' } });

/** A request to a priced route, and the same with other content. */
export function targetsOf(key: string, price: number): { request: Target; changed: Target } {
  const [method, path] = key.split(' ');
  const make = (n: number): Target => (method === 'GET'
    ? { method, path: `${path}/${PARAM[key]()}`, price }
    : { method, path, price, body: JSON.stringify(bodyOf(key, n)) });
  return { request: make(300), changed: make(90_000) };
}

/** Good for the receipt of both settle-after-answer routes. `run` tells one answer from another. */
export const paidAnswer = (run: number) => ({
  answer: 'paid', run, score: 37, breakdown: { walletAge: 15 }, _meta: { version: '1.1.0', chain: 'base-70499700' },
  verdict: 'PERMIT', record: { core_digest: `sha256:${'a'.repeat(64)}`, core: { enforce_version: '1' } },
});

// --- the buyer ----------------------------------------------------------------------------
export const newBuyer = () => privateKeyToAccount(generatePrivateKey());
export const paymentId = () => `pay_${randomBytes(16).toString('hex')}`;

/** A signed payment header. */
export async function pay(
  buyer: PrivateKeyAccount, price: number,
  { id, validSeconds = 3600, nonce = hex32(), from = buyer.address as string }: {
    id?: string; validSeconds?: number; nonce?: string; from?: string;
  } = {},
): Promise<string> {
  const value = BigInt(Math.round(price * 1e6));
  const validBefore = BigInt(Math.floor(Date.now() / 1000) + validSeconds);
  const signature = await buyer.signTypedData({
    domain: { name: 'USD Coin', version: '2', chainId: 8453, verifyingContract: USDC },
    types: {
      TransferWithAuthorization: [
        { name: 'from', type: 'address' }, { name: 'to', type: 'address' }, { name: 'value', type: 'uint256' },
        { name: 'validAfter', type: 'uint256' }, { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' },
      ],
    },
    primaryType: 'TransferWithAuthorization',
    message: {
      from: from.toLowerCase() as `0x${string}`, to: WALLET.toLowerCase() as `0x${string}`, value,
      validAfter: 0n, validBefore, nonce: nonce as `0x${string}`,
    },
  });
  return Buffer.from(JSON.stringify({
    x402Version: 2,
    accepted: { scheme: 'exact', network: 'eip155:8453', asset: USDC },
    payload: {
      signature,
      authorization: { from, to: WALLET, value: String(value), validAfter: '0', validBefore: String(validBefore), nonce },
    },
    ...(id === undefined ? {} : { extensions: { 'payment-identifier': { info: { required: false, id } } } }),
  })).toString('base64');
}
export const nonceOf = (header: string): string =>
  JSON.parse(Buffer.from(header, 'base64').toString()).payload.authorization.nonce;

export interface Reply { status: number; headers: http.IncomingHttpHeaders; text: string; body: any }

export function send(port: number, to: Target, header?: string): { request: http.ClientRequest; reply: Promise<Reply | null> } {
  const request = http.request({
    host: '127.0.0.1', port, method: to.method, path: to.path, agent: false,
    headers: { ...(header ? { 'PAYMENT-SIGNATURE': header } : {}), 'content-type': 'application/json' },
  });
  const reply = new Promise<Reply | null>((done) => {
    request.on('error', () => done(null));
    request.on('response', (res) => {
      let text = '';
      res.on('data', (part) => { text += part; });
      res.on('error', () => done(null));
      res.on('end', () => {
        let body: any = null;
        try { body = JSON.parse(text); } catch { /* not JSON */ }
        done({ status: res.statusCode ?? 0, headers: res.headers, text, body });
      });
    });
  });
  request.end(to.body);
  return { request, reply };
}

/** An answer that invites the buyer to sign another payment. */
export const offersPayment = (r: Reply) => Boolean(r.headers['payment-required'] || r.body?.accepts || r.body?.x402);
