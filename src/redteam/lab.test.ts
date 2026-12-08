// Self-test of the red-team lab: outbound traffic is refused, and the real app
// still answers in-process.
import { describe, it, expect, beforeEach, vi } from 'vitest';
import net from 'node:net';

vi.mock('../services/db.js', async () => (await import('./lab.js')).dbModule());

const lab = await import('./lab.js');
const app = await lab.loadApp();

beforeEach(() => {
  lab.resetStubs();
  lab.db.reset();
});

describe('lab: outbound network is refused', () => {
  it('fetch to an outside host throws', async () => {
    await expect(fetch('https://example.com/')).rejects.toThrow(lab.LabNetworkRefused);
  });

  it('a raw TCP connect throws (pg, node:http, AWS SDK)', () => {
    expect(() => new net.Socket().connect(5432, '127.0.0.1')).toThrow(lab.LabNetworkRefused);
  });

  it('viem with an http transport cannot reach an RPC', async () => {
    const { createPublicClient, http } = await import('viem');
    const { base } = await import('viem/chains');
    const client = createPublicClient({ chain: base, transport: http('https://mainnet.base.org', { retryCount: 0 }) });
    await expect(client.getBlockNumber()).rejects.toThrow(/outbound network refused/);
  });

  it('a stub answers only the URLs it names', async () => {
    lab.stub('https://stubbed.lab.example/', () => lab.json({ ok: true }));
    expect(await (await fetch('https://stubbed.lab.example/x')).json()).toEqual({ ok: true });
    await expect(fetch('https://other.lab.example/x')).rejects.toThrow(lab.LabNetworkRefused);
  });
});

describe('lab: the real app answers in-process', () => {
  it('GET /health answers 200', async () => {
    const res = await app.request('/health');
    expect(res.status).toBe(200);
    expect((await res.json()).status).toBe('ok');
  });

  it('a route that calls out meets the refusal, not the internet', async () => {
    const res = await app.request('/api/agent/score-free/0x' + '1'.repeat(40));
    expect(res.status).toBe(500);
    expect(lab.outbound.length).toBeGreaterThan(0);
  });

  it('the database stand-in sees the query', async () => {
    lab.db.on((text) => (text.includes('FROM wallet_attestations') ? { rows: [] } : undefined));
    const res = await app.request('/api/wallet/attest/did:moltrust:00000000000000bb');
    expect(res.status).toBe(404);
    expect(lab.db.log.some((q) => q.text.includes('wallet_attestations'))).toBe(true);
  });
});
