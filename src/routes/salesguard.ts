// MT Salesguard — Routes
import { internalError } from '../lib/internal-error.js';
import { Hono } from 'hono';
import { getBrandByApiKey, skusNotOwnedByBrand } from '../services/salesguard-db.js';
import {
  registerBrand, registerProduct, authorizeReseller,
  verifyProduct, verifyReseller, challengeDomain, verifyDomain,
} from '../services/salesguard.js';
import { CHECK_INTERVAL_SECONDS, PROOF_METHODS, hostName } from '../services/brand-proof.js';
import { WideningError } from '../lib/aae.js';
import { resellerTerms } from '../lib/request-values.js';

const app = new Hono();

// ── Helper: Extract brand from Bearer token ──

async function authenticateBrand(c: any): Promise<any | null> {
  const auth = c.req.header('Authorization') || '';
  const match = auth.match(/^Bearer\s+(sg_.+)$/);
  if (!match) return null;
  return getBrandByApiKey(match[1]);
}

// ── POST /salesguard/brand/register ──

app.post('/salesguard/brand/register', async (c) => {
  try {
    const body = await c.req.json().catch(() => ({}));
    const { name, domain, contact_email } = body;

    if (!name || typeof name !== 'string') {
      return c.json({ error: 'missing_field', message: 'name is required' }, 400);
    }
    if (!domain || typeof domain !== 'string') {
      return c.json({ error: 'missing_field', message: 'domain is required' }, 400);
    }
    // Both come back in the public answers.
    if (name.length > 256 || domain.length > 256) {
      return c.json({ error: 'invalid_field', message: 'name and domain may have 256 characters' }, 400);
    }

    const result = await registerBrand(name, domain, contact_email);
    return c.json(result, 201);
  } catch (e: any) {
    return internalError(c, 'salesguard/brand/register', e);
  }
});

// ── Proof of the domain ──

const NOT_A_HOST = {
  error: 'invalid_domain',
  message: 'The brand is registered with a domain that is not a host name like example.com. '
    + 'Register the brand again with the host name alone.',
};

app.post('/salesguard/brand/domain/challenge', async (c) => {
  try {
    const brand = await authenticateBrand(c);
    if (!brand) {
      return c.json({ error: 'unauthorized', message: 'Valid Bearer sg_xxx API key required' }, 401);
    }
    const host = hostName(brand.domain);
    if (!host) return c.json(NOT_A_HOST, 400);
    return c.json(await challengeDomain(brand, host), 201);
  } catch (e: any) {
    return internalError(c, 'salesguard/brand/domain/challenge', e);
  }
});

app.post('/salesguard/brand/domain/verify', async (c) => {
  try {
    const brand = await authenticateBrand(c);
    if (!brand) {
      return c.json({ error: 'unauthorized', message: 'Valid Bearer sg_xxx API key required' }, 401);
    }
    const body = await c.req.json().catch(() => ({}));
    const method = PROOF_METHODS.find((m) => m === body?.method);
    if (!method) {
      return c.json({ error: 'invalid_field', message: `method must be one of ${PROOF_METHODS.join(', ')}` }, 400);
    }
    const host = hostName(brand.domain);
    if (!host) return c.json(NOT_A_HOST, 400);

    const check = await verifyDomain(brand, host, method);
    if (check.ok) return c.json(check.answer);
    if (check.status === 429) c.header('Retry-After', String(CHECK_INTERVAL_SECONDS));
    return c.json({ error: check.error, message: check.message }, check.status);
  } catch (e: any) {
    return internalError(c, 'salesguard/brand/domain/verify', e);
  }
});

// ── POST /salesguard/product/register ──

app.post('/salesguard/product/register', async (c) => {
  try {
    const brand = await authenticateBrand(c);
    if (!brand) {
      return c.json({ error: 'unauthorized', message: 'Valid Bearer sg_xxx API key required' }, 401);
    }

    const body = await c.req.json().catch(() => ({}));
    const { product_id, name, authorizationEnvelope } = body;

    if (!product_id || typeof product_id !== 'string') {
      return c.json({ error: 'missing_field', message: 'product_id is required' }, 400);
    }
    if (!name || typeof name !== 'string') {
      return c.json({ error: 'missing_field', message: 'name is required' }, 400);
    }

    const result = await registerProduct(brand, product_id, name, authorizationEnvelope);
    return c.json(result, 201);
  } catch (e: any) {
    if (e.code === '23505') {
      return c.json({ error: 'duplicate', message: 'This brand has already registered this product ID' }, 409);
    }
    if (e instanceof WideningError) {
      // The caller's authorizationEnvelope asked for more than we grant, or for
      // a value of the wrong type. That is the caller's request, not our fault.
      return c.json({ error: 'envelope_refused', field: e.field, message: e.message }, 400);
    }
    return internalError(c, 'salesguard/product/register', e);
  }
});

// ── POST /salesguard/reseller/authorize ──

app.post('/salesguard/reseller/authorize', async (c) => {
  try {
    const brand = await authenticateBrand(c);
    if (!brand) {
      return c.json({ error: 'unauthorized', message: 'Valid Bearer sg_xxx API key required' }, 401);
    }

    const body = await c.req.json().catch(() => ({}));
    const { reseller_did, reseller_name, authorized_skus, expires_at, authorizationEnvelope } = body;

    if (!reseller_did || typeof reseller_did !== 'string') {
      return c.json({ error: 'missing_field', message: 'reseller_did is required' }, 400);
    }
    if (!reseller_name || typeof reseller_name !== 'string') {
      return c.json({ error: 'missing_field', message: 'reseller_name is required' }, 400);
    }
    // SKUs as strings, expires_at as an RFC 3339 instant within the maximum
    // horizon; both go into the signed credential (class K4).
    const terms = resellerTerms(authorized_skus, expires_at, new Date());
    if (!terms.ok) {
      return c.json({ error: 'invalid_field', message: terms.message }, 400);
    }
    if (!authorized_skus.every((s: unknown) => typeof s === 'string' && s.length > 0)) {
      return c.json({ error: 'invalid_field', message: 'authorized_skus must be product IDs (strings)' }, 400);
    }
    // The credential names the SKUs; a brand authorizes only its own products.
    const notOwned = await skusNotOwnedByBrand(brand.id, authorized_skus);
    if (notOwned.length > 0) {
      return c.json({
        error: 'sku_not_owned',
        message: 'authorized_skus must be products registered by this brand',
        skus: notOwned,
      }, 403);
    }

    const result = await authorizeReseller(brand, reseller_did, reseller_name, authorized_skus, expires_at, authorizationEnvelope);
    return c.json(result, 201);
  } catch (e: any) {
    if (e instanceof WideningError) {
      // The caller's authorizationEnvelope asked for more than we grant, or for
      // a value of the wrong type. That is the caller's request, not our fault.
      return c.json({ error: 'envelope_refused', field: e.field, message: e.message }, 400);
    }
    return internalError(c, 'salesguard/reseller/authorize', e);
  }
});

// ── GET /salesguard/verify/:product_id ──

app.get('/salesguard/verify/:product_id', async (c) => {
  try {
    const productId = c.req.param('product_id');
    if (!productId) {
      return c.json({ error: 'missing_field', message: 'product_id is required' }, 400);
    }
    const asked = c.req.query('domain');
    const domain = asked === undefined ? undefined : hostName(asked);
    if (domain === null) {
      return c.json({ error: 'invalid_field', message: 'domain must be a host name like example.com' }, 400);
    }
    const result = await verifyProduct(productId, domain);
    return c.json(result, result.verified === null ? 503 : 200);
  } catch (e: any) {
    console.error('[Salesguard] verify error:', e);
    return c.json({ error: 'internal_error', message: 'Verification failed' }, 500);
  }
});

// ── GET /salesguard/reseller/verify/:reseller_did ──

app.get('/salesguard/reseller/verify/:reseller_did', async (c) => {
  try {
    const resellerDid = decodeURIComponent(c.req.param('reseller_did'));
    if (!resellerDid) {
      return c.json({ error: 'missing_field', message: 'reseller_did is required' }, 400);
    }
    const brandDid = c.req.query('brand');
    if (brandDid !== undefined && (brandDid.length === 0 || brandDid.length > 256)) {
      return c.json({ error: 'invalid_field', message: 'brand must be the DID of a brand' }, 400);
    }
    const result = await verifyReseller(resellerDid, brandDid);
    return c.json(result, result.authorized === null ? 503 : 200);
  } catch (e: any) {
    console.error('[Salesguard] reseller/verify error:', e);
    return c.json({ error: 'internal_error', message: 'Verification failed' }, 500);
  }
});

export default app;
