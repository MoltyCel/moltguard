import { Hono } from 'hono';
import { lookupEnvelope } from '../services/envelope-lookup.js';
import { evaluate } from '@moltrust/aae';
import type { AAE, EvaluationContext } from '@moltrust/aae';
import { query } from '../services/db.js';
import { finiteNumber } from '../lib/request-values.js';

const app = new Hono();

// amount and counterpartyScore decide the verdict: evaluate() computes
// `amount > threshold` and `score < min`. A NaN makes both false, which reads
// as "permitted", so a value that is not a finite number in range is a 400.
// Strings are accepted for both because the GET form only has strings.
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

// GET /vc/aae/evaluate — evaluate an AAE against an action context
app.get('/evaluate', async (c) => {
  const credentialId = c.req.query('credentialId');
  const action = c.req.query('action');
  const resource = c.req.query('resource');
  const amount = c.req.query('amount');
  const jurisdiction = c.req.query('jurisdiction');
  const counterpartyScore = c.req.query('counterpartyScore');

  if (!credentialId) {
    return c.json({ error: 'missing_param', message: 'credentialId query parameter is required' }, 400);
  }
  if (!action) {
    return c.json({ error: 'missing_param', message: 'action query parameter is required' }, 400);
  }
  const nums = evaluationNumbers(amount || undefined, counterpartyScore || undefined);
  if ('error' in nums) {
    return c.json({ error: 'invalid_param', message: nums.error }, 400);
  }

  // Look up credential in both tables
  let aae: AAE | null = null;

  // Try credentials table first
  const credResult = await query(
    'SELECT authorization_envelope FROM credentials WHERE id = $1',
    [credentialId],
  );
  if (credResult.rows.length > 0 && credResult.rows[0].authorization_envelope) {
    aae = credResult.rows[0].authorization_envelope as AAE;
  }

  // Try skill_credentials table
  if (!aae) {
    const skillResult = await query(
      'SELECT authorization_envelope FROM skill_credentials WHERE id = $1',
      [credentialId],
    );
    if (skillResult.rows.length > 0 && skillResult.rows[0].authorization_envelope) {
      aae = skillResult.rows[0].authorization_envelope as AAE;
    }
  }

  if (!aae) {
    return c.json({ error: 'no_aae_found', message: 'No AAE found for this credential' }, 404);
  }

  const ctx: EvaluationContext = {
    action,
    resource: resource || undefined,
    amount: nums.amount,
    jurisdiction: jurisdiction || undefined,
    counterpartyScore: nums.counterpartyScore,
  };

  const result = evaluate(aae, ctx);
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
      'GET /vc/aae/evaluate?credentialId=&action=&resource=&amount=&jurisdiction=&counterpartyScore= — Evaluate AAE from DB',
      'POST /vc/aae/evaluate — Evaluate inline AAE (body: { authorizationEnvelope, action, ... })',
      'GET /vc/aae/envelope?credentialId=&did= — Envelope of a stored credential, only for the DID it was issued to',
      'GET /vc/aae/info — This endpoint',
    ],
  });
});

export default app;
