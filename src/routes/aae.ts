import { Hono } from 'hono';
import { lookupEnvelope } from '../services/envelope-lookup.js';
import { evaluate } from '@moltrust/aae';
import type { AAE, EvaluationContext } from '@moltrust/aae';

const app = new Hono();

// evaluate() compares `amount > limit` and `score < minimum`. Both are false for
// NaN, which reads as permitted, so any other text is refused.
const DECIMAL = /^\d+(?:\.\d+)?$/;

// GET /vc/aae/evaluate — evaluate the envelope of a stored credential against an action.
// `did` is the agent that presents the credential. Without it the verdict could come
// from the credential of another agent (docs/invariants/envelope-lookup-bound.md).
app.get('/evaluate', async (c) => {
  c.header('Cache-Control', 'no-store');
  const credentialId = c.req.query('credentialId');
  const did = c.req.query('did');
  const action = c.req.query('action');
  const resource = c.req.query('resource');
  const amount = c.req.query('amount');
  const jurisdiction = c.req.query('jurisdiction');
  const counterpartyScore = c.req.query('counterpartyScore');

  if (!credentialId) {
    return c.json({ error: 'missing_param', message: 'credentialId query parameter is required' }, 400);
  }
  if (!did) {
    return c.json({ error: 'missing_param', message: 'did query parameter is required: the DID of the agent that presents the credential' }, 400);
  }
  if (!action) {
    return c.json({ error: 'missing_param', message: 'action query parameter is required' }, 400);
  }
  if (amount !== undefined && !DECIMAL.test(amount)) {
    return c.json({ error: 'invalid_param', message: 'amount must be a decimal number, 0 or more' }, 400);
  }
  if (counterpartyScore !== undefined && !(DECIMAL.test(counterpartyScore) && Number(counterpartyScore) <= 100)) {
    return c.json({ error: 'invalid_param', message: 'counterpartyScore must be a number from 0 to 100' }, 400);
  }

  let found;
  try {
    found = await lookupEnvelope(credentialId, did);
  } catch (e: any) {
    console.error('[aae] envelope lookup failed:', e?.message);
    return c.json({ error: 'lookup_unavailable', message: 'The credential store could not be read. Try again.' }, 503);
  }
  if (!found.ok) {
    return c.json({ error: found.error, message: found.message }, found.status);
  }

  const ctx: EvaluationContext = {
    action,
    resource: resource || undefined,
    amount: amount !== undefined ? Number(amount) : undefined,
    jurisdiction: jurisdiction || undefined,
    counterpartyScore: counterpartyScore !== undefined ? Number(counterpartyScore) : undefined,
  };

  const result = evaluate(found.authorizationEnvelope, ctx);
  return c.json(result);
});

// POST /vc/aae/evaluate — evaluate an inline AAE (no DB lookup)
app.post('/evaluate', async (c) => {
  const body = await c.req.json().catch(() => ({} as any));
  const { authorizationEnvelope, action, resource, amount, jurisdiction, counterpartyScore } = body;

  if (!authorizationEnvelope) {
    return c.json({ error: 'missing_field', message: 'authorizationEnvelope is required' }, 400);
  }
  if (!action) {
    return c.json({ error: 'missing_field', message: 'action is required' }, 400);
  }

  const ctx: EvaluationContext = {
    action,
    resource,
    amount: amount !== undefined ? parseFloat(amount) : undefined,
    jurisdiction,
    counterpartyScore: counterpartyScore !== undefined ? parseInt(counterpartyScore) : undefined,
  };

  const result = evaluate(authorizationEnvelope as AAE, ctx);
  return c.json(result);
});

// GET /vc/aae/envelope — the envelope of a credential, for the DID it was issued to.
// docs/invariants/envelope-lookup-bound.md: every answer goes through lookupEnvelope().
app.get('/envelope', async (c) => {
  // A revocation has to count on the next request.
  c.header('Cache-Control', 'no-store');
  const credentialId = c.req.query('credentialId');
  const did = c.req.query('did');
  if (!credentialId || !did) {
    return c.json({ error: 'missing_param', message: 'credentialId and did query parameters are required' }, 400);
  }
  let found;
  try {
    found = await lookupEnvelope(credentialId, did);
  } catch (e: any) {
    console.error('[aae] envelope lookup failed:', e?.message);
    return c.json({ error: 'lookup_unavailable', message: 'The credential store could not be read. Try again.' }, 503);
  }
  if (!found.ok) {
    return c.json({ error: found.error, message: found.message }, found.status);
  }
  return c.json({
    credentialId: found.credentialId,
    did: found.did,
    holderBinding: found.authorizationEnvelope.validity.holderBinding,
    authorizationEnvelope: found.authorizationEnvelope,
  });
});

// GET /vc/aae/info — AAE endpoint documentation
app.get('/info', (c) => {
  return c.json({
    service: 'AAE Evaluation',
    version: '1.0.0',
    description: 'Evaluate Agent Authorization Envelopes against action contexts',
    endpoints: [
      'GET /vc/aae/evaluate?credentialId=&did=&action=&resource=&amount=&jurisdiction=&counterpartyScore= — Evaluate the envelope of a stored credential, only for the DID it was issued to',
      'POST /vc/aae/evaluate — Evaluate inline AAE (body: { authorizationEnvelope, action, ... })',
      'GET /vc/aae/envelope?credentialId=&did= — Envelope of a stored credential, only for the DID it was issued to',
      'GET /vc/aae/info — This endpoint',
    ],
  });
});

export default app;
