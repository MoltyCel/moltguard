import { Hono } from 'hono';
import { lookupEnvelope } from '../services/envelope-lookup.js';
import type { Context } from 'hono';
import { evaluateAAE, EvaluationInputError } from '../lib/aae.js';
import type { AAE, EvaluationContext } from '../lib/aae.js';
import { finiteNumber } from '../lib/request-values.js';

const app = new Hono();

// amount and counterpartyScore decide the verdict: evaluate() computes
// `amount > threshold` and `score < min`. A NaN makes both false, which reads
// as "permitted", so a value that is not a finite number in range is a 400.
// Strings are accepted for both because the GET form only has strings. An empty
// string is not a number either, so only an absent parameter is left out.
function evaluationNumbers(amount: unknown, counterpartyScore: unknown) {
  const a = amount === undefined ? undefined
    : finiteNumber('amount', amount, { min: 0, fromString: true });
  const s = counterpartyScore === undefined ? undefined
    : finiteNumber('counterpartyScore', counterpartyScore, { min: 0, max: 100, fromString: true });
  for (const r of [a, s]) {
    if (r && !r.ok) return { error: r.message };
  }
  return {
    amount: a && a.ok ? a.value : undefined,
    counterpartyScore: s && s.ok ? s.value : undefined,
  };
}

function verdict(c: Context, error: string, aae: AAE, ctx: EvaluationContext) {
  try {
    return c.json(evaluateAAE(aae, ctx));
  } catch (e) {
    if (e instanceof EvaluationInputError) return c.json({ error, message: e.message }, 400);
    throw e;
  }
}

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
  const nums = evaluationNumbers(amount, counterpartyScore);
  if ('error' in nums) {
    return c.json({ error: 'invalid_param', message: nums.error }, 400);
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
    amount: nums.amount,
    jurisdiction: jurisdiction || undefined,
    counterpartyScore: nums.counterpartyScore,
  };

  return verdict(c, 'invalid_param', found.authorizationEnvelope, ctx);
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
  const nums = evaluationNumbers(amount, counterpartyScore);
  if ('error' in nums) {
    return c.json({ error: 'invalid_field', message: nums.error }, 400);
  }

  const ctx: EvaluationContext = {
    action,
    resource,
    amount: nums.amount,
    jurisdiction,
    counterpartyScore: nums.counterpartyScore,
  };

  return verdict(c, 'invalid_field', authorizationEnvelope as AAE, ctx);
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
