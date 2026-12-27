// Discovery surface for /guard/*.
// /openapi.json: OpenAPI 3.1, spec content in src/openapi/spec.ts (hand-curated,
// see SPEC §9.1 Variante III), market id examples from src/openapi/market-examples.ts,
// payment answers of the priced routes from src/openapi/payment-answers.ts.
// /mcp: a pointer to the MCP server, which is not here.

import { Hono } from 'hono';
import { withMarketExamples } from '../openapi/market-examples.js';
import { withPaymentAnswers } from '../openapi/payment-answers.js';
import { spec } from '../openapi/spec.js';

const app = new Hono();

app.get('/openapi.json', (c) => c.json(withPaymentAnswers(withMarketExamples(spec))));

/** Where the MolTrust MCP server answers (streamable HTTP), and its card. */
export const MCP_ENDPOINT = 'https://api.moltrust.ch/mcp';
export const MCP_SERVER_CARD = 'https://api.moltrust.ch/.well-known/mcp/server-card.json';

// MoltGuard has no MCP server. Clients that know https://api.moltrust.ch/guard/
// from an x402 catalogue append /mcp to it: 649 POSTs to /guard//mcp and
// /guard/mcp between 2026-11-29 and 2026-12-13, 647 of them from one client
// that reached /mcp on the same host 102 times in the same window
// (MG-402-ADDRESS). None of our own publications names /guard as an MCP base.
//
// 308, not 301: an MCP request is a POST with a JSON-RPC body, and 308 keeps
// method and body, so a client that follows redirects lands on the server it
// was looking for. One that does not reads the same address in the body.
app.all('/mcp', (c) => {
  c.header('Location', MCP_ENDPOINT);
  return c.json({
    error: 'moved',
    message: 'The MolTrust MCP server is at https://api.moltrust.ch/mcp, not under /guard.',
    mcp_endpoint: MCP_ENDPOINT,
    server_card: MCP_SERVER_CARD,
  }, 308);
});

export default app;
