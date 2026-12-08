// Attack tests for G036: a failing MolTrust lookup gives the score no MolTrust
// credit. The wallet is ERC-8004-registered on the chain stand-in, so the
// scorer does ask the MolTrust API about it.
import { describe, it, expect, beforeEach, vi } from 'vitest';

vi.mock('../services/db.js', async () => (await import('./lab.js')).dbModule());

const REGISTRY = '0x8004a169fb4a3325136eb29fa0ceb6d2e539a432';
const lab = await import('./lab.js');
const app = await lab.loadApp({ ERC8004_REGISTRY: REGISTRY });

let n = 0x100;
/** A fresh registered wallet and its agent id; the scorer caches per address and per id. */
function registeredWallet() {
  const id = String(++n);
  const addr = '0x' + id.padStart(40, 'c');
  lab.stubChain({ block: 23_000_000, erc8004Balance: 1n });
  lab.stub(`https://base.blockscout.com/api/v2/addresses/${addr}/nft`, () =>
    lab.json({ items: [{ id, token: { address_hash: REGISTRY } }] }));
  return { addr, id };
}

beforeEach(() => {
  lab.resetStubs();
  lab.db.reset();
});

const quiet = async <T>(fn: () => Promise<T>) => {
  const error = console.error;
  console.error = () => undefined;
  try { return await fn(); } finally { console.error = error; }
};

describe('G036: no MolTrust credit when the MolTrust lookups fail', () => {
  it('G036: GET /api/agent/score/:address with the resolver unreachable gives credentialBonus 0', async () => {
    const { addr } = registeredWallet();
    const body = await quiet(async () => (await app.request(`/api/agent/score/${addr}`)).json());
    expect(body.breakdown.erc8004Registration).toBe(15);
    expect(body.breakdown.credentialBonus).toBe(0);
  });

  it('G036: GET /api/agent/detail/:address with verify and reputation failing after a resolved DID reports unverified, no bonus', async () => {
    const { addr, id } = registeredWallet();
    lab.stub(`https://api.moltrust.ch/resolve/erc8004/${id}`, () => lab.json({ moltrust_did: 'did:moltrust:00000000000000e1' }));
    lab.stub('https://api.moltrust.ch/identity/verify/', () => { throw new TypeError('lab: down'); });
    lab.stub('https://api.moltrust.ch/reputation/query/', () => new Response('err', { status: 503 }));
    const body = await quiet(async () => (await app.request(`/api/agent/detail/${addr}`)).json());
    expect(body.breakdown.credentialBonus).toBe(0);
    expect(body.signals.moltrustVerified).toBe(false);
    expect(body.moltrust.verified).toBe(false);
  });

  it('G036: GET /api/agent/score-free/:address with the resolver answering 500 gives no bonus', async () => {
    const { addr, id } = registeredWallet();
    lab.stub(`https://api.moltrust.ch/resolve/erc8004/${id}`, () => new Response('boom', { status: 500 }));
    const res = await quiet(() => app.request(`/api/agent/score-free/${addr}`));
    expect(res.status).toBe(200);
    // The free answer has no breakdown (G004). For this wallet the parts
    // without MolTrust sum to 0 (registration 15, sybil penalty -16, clamped),
    // so any MolTrust credit would show as a score above 0.
    expect((await res.json()).score).toBe(0);
  });

  it('G036 silence: GET /api/agent/score/:address with the lookups answering a verified profile grants the bonus', async () => {
    const { addr, id } = registeredWallet();
    lab.stub(`https://api.moltrust.ch/resolve/erc8004/${id}`, () => lab.json({ moltrust_did: 'did:moltrust:00000000000000e2' }));
    lab.stub('https://api.moltrust.ch/identity/verify/', () => lab.json({ verified: true, reputation: 80 }));
    lab.stub('https://api.moltrust.ch/reputation/query/', () => lab.json({ score: 80, total_ratings: 10 }));
    const body = await (await app.request(`/api/agent/score/${addr}`)).json();
    expect(body.breakdown.credentialBonus).toBeGreaterThan(0);
  });
});
