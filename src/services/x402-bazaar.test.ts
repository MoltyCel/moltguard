import { describe, it, expect } from 'vitest';
import {
  BAZAAR_ENDPOINTS,
  buildBazaarExtension,
  buildExtensions,
  extractPathParams,
  isValidRouteTemplate,
  SERVICE_NAME,
  SERVICE_TAGS,
  SERVICE_ICON_URL,
  SERVICE_DESCRIPTION,
  GUARD_PREFIX,
  maskAddresses,
  EXAMPLE_WALLET,
  EXAMPLE_DID,
  EXAMPLE_CONDITION_ID,
} from './x402-bazaar.js';
import { X402_PRICES, X402_FREE_PATHS, matchPriceKey, addressParamProblem, idParamProblem } from '../middleware/x402-prices.js';
import { buildResourceInfo, buildPaymentRequirements } from './x402-authorization.js';
import { extractDiscoveryInfo } from '@x402/extensions/bazaar';

describe('the catalogue covers exactly what we charge for', () => {
  it('every priced endpoint has an entry', () => {
    const missing = Object.keys(X402_PRICES).filter((k) => !BAZAAR_ENDPOINTS[k]);
    expect(missing, 'priced endpoints that cannot be found in a catalogue').toEqual([]);
  });

  it('every entry is for something we actually sell', () => {
    const extra = Object.keys(BAZAAR_ENDPOINTS).filter((k) => X402_PRICES[k] === undefined);
    expect(extra, 'catalogue listings with no price behind them').toEqual([]);
  });

  it('the entry method matches the key it is filed under', () => {
    for (const [key, entry] of Object.entries(BAZAAR_ENDPOINTS)) {
      expect(key.split(' ')[0], key).toBe(entry.method);
    }
  });
});

describe('routeTemplate', () => {
  it('every declared template passes the rules a facilitator applies', () => {
    for (const [key, entry] of Object.entries(BAZAAR_ENDPOINTS)) {
      if (entry.method !== 'GET' || !entry.routeTemplate) continue;
      expect(isValidRouteTemplate(entry.routeTemplate), key).toBe(true);
    }
  });

  it('every declared template starts at the mount prefix and names its price key', () => {
    for (const [key, entry] of Object.entries(BAZAAR_ENDPOINTS)) {
      if (entry.method !== 'GET' || !entry.routeTemplate) continue;
      const path = key.split(' ')[1];
      expect(entry.routeTemplate.startsWith(GUARD_PREFIX + path), key).toBe(true);
    }
  });

  it('rejects traversal, scheme injection and percent-encoded traversal', () => {
    expect(isValidRouteTemplate('/guard/users/:id')).toBe(true);
    expect(isValidRouteTemplate('')).toBe(false);
    expect(isValidRouteTemplate('guard/users')).toBe(false);
    expect(isValidRouteTemplate('/guard/../admin')).toBe(false);
    // The literal `..` test alone would let this through; the rule says decode first.
    expect(isValidRouteTemplate('/guard/%2e%2e/admin')).toBe(false);
    expect(isValidRouteTemplate('/guard/a?b=1')).toBe(false);
  });

  it('is absent for static paths', () => {
    const ext = buildBazaarExtension('POST', '/vc/skill/issue');
    expect(ext?.routeTemplate).toBeUndefined();
  });
});

describe('pathParams come from the table, never from the request', () => {
  it('advertises the fixed example and not the address that paid', () => {
    const paid = '0x380238347e58435f40B4da1F1A045A271D5838F5';
    const ext = buildBazaarExtension('GET', `/api/agent/score/${paid}`);
    expect(ext?.routeTemplate).toBe('/guard/api/agent/score/:address');
    expect((ext?.info.input as any).pathParams).toEqual({ address: EXAMPLE_WALLET });
    // This assertion is the whole point. Until 2026-10-05 the field carried
    // the caller's address, and the first caller was us, so our own test
    // wallet stood in the public catalogue entry for twelve days.
    expect(JSON.stringify(ext)).not.toContain(paid);
  });

  it('omits them rather than guessing when the path does not fit the template', () => {
    // The bare prefix still matches a price, but there is no :address in it.
    const ext = buildBazaarExtension('GET', '/api/agent/score');
    expect(ext).not.toBeNull();
    expect((ext?.info.input as any).pathParams).toBeUndefined();
  });

  it('returns null for a path with the wrong number of segments', () => {
    expect(extractPathParams('/guard/api/agent/score/:address', '/api/agent/score/a/b')).toBeNull();
    expect(extractPathParams('/guard/api/agent/score/:address', '/api/sybil/scan/0xabc')).toBeNull();
  });
});

describe('the extension a facilitator receives', () => {
  it('describes a query endpoint with the discriminator it expects', () => {
    const ext = buildBazaarExtension('GET', '/api/sybil/scan/0xabc');
    const input = ext!.info.input as any;
    expect(input.type).toBe('http');
    expect(input.method).toBe('GET');
    expect(input.bodyType).toBeUndefined();
    expect(ext!.schema.$schema).toBe('https://json-schema.org/draft/2020-12/schema');
    expect((ext!.schema as any).required).toContain('input');
  });

  it('describes a body endpoint with bodyType and a body example', () => {
    const ext = buildBazaarExtension('POST', '/vc/skill/issue');
    const input = ext!.info.input as any;
    expect(input.type).toBe('http');
    expect(input.method).toBe('POST');
    expect(input.bodyType).toBe('json');
    expect(input.body.repositoryUrl).toMatch(/^https:\/\//);
    // The discriminator for a body method is the presence of bodyType, so the
    // schema has to require it or a facilitator validates the wrong branch.
    expect((ext!.schema as any).properties.input.required).toContain('bodyType');
  });

  it('narrows the method enum to the operation class', () => {
    const get = buildBazaarExtension('GET', '/radar/market/0xabc')!;
    const post = buildBazaarExtension('POST', '/api/credential/issue')!;
    expect((get.schema as any).properties.input.properties.method.enum).toEqual(['GET', 'HEAD', 'DELETE']);
    expect((post.schema as any).properties.input.properties.method.enum).toEqual(['POST', 'PUT', 'PATCH']);
  });

  it('says nothing about endpoints that are free', () => {
    for (const free of X402_FREE_PATHS) {
      expect(buildExtensions('GET', free), free).toBeUndefined();
    }
    expect(buildExtensions('GET', '/api/agent/score-free/0xabc')).toBeUndefined();
    expect(buildExtensions('GET', '/api/market/check-free/123456')).toBeUndefined();
  });

  it('uses the same matcher as the price, so the two cannot disagree', () => {
    const path = '/api/market/check/0xdeadbeefcafe';
    expect(matchPriceKey('GET', path)).toBe('GET /api/market/check');
    expect(buildBazaarExtension('GET', path)!.routeTemplate).toBe('/guard/api/market/check/:marketId');
  });
});

describe('service metadata stays inside what a facilitator will keep', () => {
  it('serviceName is printable ASCII and at most 32 characters', () => {
    expect(SERVICE_NAME.length).toBeGreaterThan(0);
    expect(SERVICE_NAME.length).toBeLessThanOrEqual(32);
    expect(SERVICE_NAME).toMatch(/^[\x20-\x7e]+$/);
  });

  it('at most five tags, each printable ASCII and at most 32 characters', () => {
    expect(SERVICE_TAGS.length).toBeLessThanOrEqual(5);
    const seen = new Set<string>();
    for (const tag of SERVICE_TAGS) {
      expect(tag.length).toBeGreaterThan(0);
      expect(tag.length).toBeLessThanOrEqual(32);
      expect(tag).toMatch(/^[\x20-\x7e]+$/);
      // Deduplicated case-insensitively: a duplicate is silently dropped there.
      expect(seen.has(tag.toLowerCase())).toBe(false);
      seen.add(tag.toLowerCase());
    }
  });

  it('iconUrl is an absolute https URL with no userinfo and a real hostname', () => {
    const u = new URL(SERVICE_ICON_URL);
    expect(u.protocol).toBe('https:');
    expect(u.username).toBe('');
    expect(SERVICE_ICON_URL.length).toBeLessThanOrEqual(2048);
    // Not an IP literal, not a loopback name, not an all-digit or hex host.
    expect(u.hostname).not.toMatch(/^\d+$/);
    expect(u.hostname).not.toMatch(/^0x/i);
    expect(u.hostname).not.toMatch(/^\d+\.\d+\.\d+\.\d+$/);
    expect(['localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback']).not.toContain(u.hostname);
  });

  it('rides on resource, where clients echo it, and does not disturb the v2 fields', () => {
    const r = buildResourceInfo('GET', '/api/agent/score/0xabc') as any;
    // The URL that was called (MG-402-ADDRESS). The catalogue key comes from
    // the extension's routeTemplate, see the block on catalogue entries below.
    expect(r.url).toBe('https://api.moltrust.ch/guard/api/agent/score/0xabc');
    expect(r.description).toBe(BAZAAR_ENDPOINTS['GET /api/agent/score'].description);
    expect(r.mimeType).toBe('application/json');
    expect(r.serviceName).toBe(SERVICE_NAME);
    expect(r.tags).toEqual([...SERVICE_TAGS]);
    expect(r.iconUrl).toBe(SERVICE_ICON_URL);
  });

  it('describes the endpoint without quoting the path or the caller', () => {
    const paid = '0xd8f5bB747f7459BF3e1cc1aD041E2cA57B946C38';
    const r = buildResourceInfo('GET', `/api/agent/detail/${paid}`) as any;
    expect(r.description).not.toContain(paid);
    expect(r.description).not.toContain('/api/agent/detail');
    // The caller's own address, sent back to the caller: the URL they called.
    expect(r.url).toBe(`https://api.moltrust.ch/guard/api/agent/detail/${paid}`);
  });

  it('masks an address even on a priced path the table does not describe', () => {
    const paid = '0xd8f5bB747f7459BF3e1cc1aD041E2cA57B946C38';
    expect(maskAddresses(`/nothing/here/${paid}`)).toBe('/nothing/here/0x…');
    const r = buildResourceInfo('GET', `/nothing/here/${paid}`) as any;
    expect(r.url).not.toContain(paid);
    expect(r.description).toBe(SERVICE_DESCRIPTION);
  });
});

// An address is allowed to leave the process in the fields that exist to carry
// one: the USDC contract, the wallet that gets paid, and in the 402 the URL the
// caller called (their own path, sent back to them). Anywhere else in an
// outward payload it is something about a caller or about us that nobody asked
// us to publish — and the catalogue entry is permanent and public.
describe('no 20-byte address in an outward field, except where one belongs', () => {
  const ADDRESS = /0x[0-9a-fA-F]{40}/;
  const ALLOWED = new Set(['asset', 'payTo']);
  const calledUrl = (path: string) => `https://api.moltrust.ch${GUARD_PREFIX}${path}`;
  // The published example values (X402-FIX): our documented test wallet and a
  // public Polymarket condition id. Allowed by value, so a caller's address in
  // the same field is still caught.
  const EXAMPLES = new Set([EXAMPLE_WALLET, EXAMPLE_DID, EXAMPLE_CONDITION_ID]);

  /** Every field of the 402 body, as `path -> value`, flattened. */
  function fields(value: unknown, at = ''): Array<[string, string]> {
    if (typeof value === 'string') return [[at, value]];
    if (Array.isArray(value)) return value.flatMap((v, i) => fields(v, `${at}[${i}]`));
    if (value && typeof value === 'object') {
      return Object.entries(value).flatMap(([k, v]) => fields(v, at ? `${at}.${k}` : k));
    }
    return [];
  }

  // The same object the middleware sends, assembled from the same builders.
  function outwardBody(method: string, path: string) {
    const extensions = buildExtensions(method, path);
    return {
      x402Version: 2,
      resource: buildResourceInfo(method, path),
      accepts: [buildPaymentRequirements(
        path, 0.05, 'eip155:8453', '0x380238347e58435f40B4da1F1A045A271D5838F5',
      )],
      ...(extensions ? { extensions } : {}),
    };
  }

  // One case per priced endpoint, called the way a real caller calls it: with
  // a concrete address in the path. Not the example wallet, so a caller's
  // address that leaks into an example field is not excused as the example.
  const PAID = '0x1a2B3c4D5e6F7a8B9c0D1e2F3a4B5c6D7e8F9a0B';
  for (const key of Object.keys(X402_PRICES)) {
    const [method, route] = key.split(' ');
    const entry = BAZAAR_ENDPOINTS[key];
    const takesParam = entry && 'routeTemplate' in entry && entry.routeTemplate;
    const path = takesParam ? `${route}/${PAID}` : route;

    it(`${key} publishes no address outside asset, payTo and the called URL`, () => {
      const offenders = fields(outwardBody(method, path))
        .filter(([, v]) => ADDRESS.test(v))
        .filter(([at]) => !ALLOWED.has(at.split('.').pop() ?? ''))
        .filter(([at, v]) => !(at === 'resource.url' && v === calledUrl(path)))
        .filter(([, v]) => !EXAMPLES.has(v));
      expect(offenders, `fields carrying an address: ${JSON.stringify(offenders)}`).toEqual([]);
    });

    // The catalogue entry, as the facilitator writes it from our settle
    // payload: @x402/extensions' own extractDiscoveryInfo, not a copy of it.
    // This is what the 2026-10-05 fix protected, and it must still hold with
    // the concrete URL in resource.url.
    it(`${key} catalogue entry carries no caller address`, () => {
      const body = outwardBody(method, path);
      const entryOut = extractDiscoveryInfo(
        body as any, body.accepts[0] as any,
      ) as Record<string, unknown> | null;
      expect(entryOut, 'the facilitator would not catalogue this endpoint at all').not.toBeNull();
      expect(entryOut!.resourceUrl).toBe(
        `https://api.moltrust.ch${(entry as any).routeTemplate ?? `${GUARD_PREFIX}${route}`}`,
      );
      const offenders = fields(entryOut)
        .filter(([, v]) => v.includes(PAID));
      expect(offenders, `catalogue fields carrying the caller: ${JSON.stringify(offenders)}`).toEqual([]);
    });
  }

  it('fails when an address is put back, so the rule is not vacuous', () => {
    const body: any = outwardBody('GET', `/api/agent/score/${PAID}`);
    body.resource.description = `MolTrust API — /api/agent/score/${PAID}`;
    const offenders = fields(body)
      .filter(([, v]) => ADDRESS.test(v))
      .filter(([at]) => !ALLOWED.has(at.split('.').pop() ?? ''))
      .filter(([at, v]) => !(at === 'resource.url' && v === calledUrl(`/api/agent/score/${PAID}`)))
      .filter(([, v]) => !EXAMPLES.has(v));
    expect(offenders.map(([at]) => at)).toEqual(['resource.description']);
  });

  it('the catalogue check is not vacuous: without routeTemplate the caller is in the key', () => {
    const body: any = outwardBody('GET', `/api/agent/score/${PAID}`);
    delete body.extensions.bazaar.routeTemplate;
    const entryOut = extractDiscoveryInfo(body, body.accepts[0]) as any;
    expect(entryOut.resourceUrl).toContain(PAID);
  });
});

// MG-402-ADDRESS (2026-12-13): the 402 named the route template as the URL to
// pay for. One case per priced route: resource.url is the URL that was called,
// in the PAYMENT-REQUIRED header and in the body alike (both come from here).
describe('resource.url is the URL that was called', () => {
  const VALUE: Record<string, string> = {
    address: '0x1a2B3c4D5e6F7a8B9c0D1e2F3a4B5c6D7e8F9a0B',
    marketId: '1339767',
    market_id: EXAMPLE_CONDITION_ID,
    id: EXAMPLE_CONDITION_ID,
  };
  for (const key of Object.keys(X402_PRICES)) {
    const [method, route] = key.split(' ');
    const tpl = (BAZAAR_ENDPOINTS[key] as any)?.routeTemplate as string | undefined;
    if (tpl) {
      const path = tpl.slice(GUARD_PREFIX.length).replace(/:([A-Za-z_]+)/g, (_m, n) => VALUE[n]);
      it(`${key}: ${path}`, () => {
        expect(path).not.toContain(':');
        expect(buildResourceInfo(method, path).url).toBe(`https://api.moltrust.ch${GUARD_PREFIX}${path}`);
      });
      // A literal placeholder is what that caller called; it is not filled in.
      it(`${key}: the bare template answers with itself`, () => {
        expect(buildResourceInfo(method, tpl.slice(GUARD_PREFIX.length)).url).toBe(`https://api.moltrust.ch${tpl}`);
      });
    } else {
      // Silence check: a route without a placeholder reads as it did before.
      it(`${key}: unchanged, no placeholder`, () => {
        expect(buildResourceInfo(method, route).url).toBe(`https://api.moltrust.ch${GUARD_PREFIX}${route}`);
      });
    }
  }

  it('origin and prefix are fixed, whatever the path holds', () => {
    const r = buildResourceInfo('GET', '/api/agent/score/a b');
    expect(r.url).toBe('https://api.moltrust.ch/guard/api/agent/score/a%20b');
  });
});

// X402-FIX (2026-12-01): the example a catalogue shows is the one a buyer
// copies. Every path example must pass the same checks the middleware runs
// before it quotes, and none may be the "0x…" placeholder.
describe('path examples are real values the middleware accepts', () => {
  const withPath = Object.entries(BAZAAR_ENDPOINTS).filter(([, e]) => (e as any).pathParamExample);
  it('there are six of them', () => {
    expect(withPath.length).toBe(6);
  });
  it.each(withPath)('%s', (key, entry) => {
    const ex = (entry as any).pathParamExample as Record<string, string>;
    const value = Object.values(ex)[0];
    expect(value).not.toContain('…');
    const prefix = key.split(' ')[1];
    const path = `${prefix}/${value}`;
    const check = addressParamProblem(key, path) !== 'not_applicable'
      ? addressParamProblem(key, path) : idParamProblem(key, path);
    expect(check).toBe('ok');
  });
  it('the wallet example is the documented test wallet, not a productive or legacy address', () => {
    expect(EXAMPLE_WALLET).toBe('0xd8f5bB747f7459BF3e1cc1aD041E2cA57B946C38');
    expect(EXAMPLE_WALLET.toLowerCase()).not.toBe('0xd63f988201a0bd184deab7d4e97b1717b25a5800');
    expect(EXAMPLE_WALLET.toLowerCase()).not.toBe('0x380238347e58435f40b4da1f1a045a271d5838f5');
  });
});
