// MG-402-ADDRESS: /guard/mcp sent clients a bare 404. It now points them at the
// MCP server, keeping method and body for those that follow.
import { describe, it, expect } from 'vitest';
import app, { MCP_ENDPOINT, MCP_SERVER_CARD } from './openapi.js';
import { isUnderPricedPrefix, matchPriceKey } from '../middleware/x402-prices.js';

const INIT = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });

describe('/mcp under /guard points at the MCP server', () => {
  it('POST, as MCP clients send it: 308 to the MCP endpoint', async () => {
    const res = await app.request('/mcp', {
      method: 'POST', body: INIT, headers: { 'content-type': 'application/json' },
    });
    expect(res.status).toBe(308);
    expect(res.headers.get('Location')).toBe('https://api.moltrust.ch/mcp');
    const body = await res.json();
    expect(body.mcp_endpoint).toBe(MCP_ENDPOINT);
    expect(body.server_card).toBe(MCP_SERVER_CARD);
  });

  it.each(['GET', 'DELETE', 'HEAD', 'OPTIONS'])('%s too', async (method) => {
    const res = await app.request('/mcp', { method });
    expect(res.status).toBe(308);
    expect(res.headers.get('Location')).toBe(MCP_ENDPOINT);
  });

  it('is free: the x402 middleware never asks for money here', () => {
    expect(isUnderPricedPrefix('/mcp')).toBe(false);
    expect(matchPriceKey('POST', '/mcp')).toBeNull();
  });

  it('leaves /openapi.json as it was', async () => {
    const res = await app.request('/openapi.json');
    expect(res.status).toBe(200);
    expect((await res.json()).openapi).toMatch(/^3\.1/);
  });

  it('does not catch other paths', async () => {
    expect((await app.request('/mcp/v1', { method: 'POST' })).status).toBe(404);
  });
});
