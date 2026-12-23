// Invariant (docs/invariants/api-key-lookup.md): a key is found in api_keys
// whether its row holds the digest or the key, and the content of a row is no key.
//
// The database is an in-memory api_keys that answers a lookup the way Postgres
// does: a row matches when its value is among the parameters.
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { describe, it, expect, beforeEach, vi } from 'vitest';

const KEY = 'mt_00112233445566778899aabbccddeeff';
// The same vector stands in moltrust-api tests/test_api_key_storage.py.
const DIGEST = 'sha256:bGNriV0KNdtlRr7x7iwsyU1eeVGekf_xnIV__x5rnYU';
const DID = 'did:moltrust:0123456789abcdef';

let rowKey = '';
vi.mock('../services/db.js', () => ({
  query: async (text: string, params: unknown[] = []) => {
    if (!text.includes('FROM api_keys')) return { rows: [{ calls: '1' }], rowCount: 1 };
    const wanted = ([] as unknown[]).concat(params[0]);
    return { rows: wanted.includes(rowKey) ? [{ owner_did: DID, payer_ref: 'pyr_1' }] : [] };
  },
  default: {},
}));

const { planCovers } = await import('../services/plan-coverage.js');
const { apiKeyIdentity } = await import('../services/free-tier.js');

describe.each([['a digest', DIGEST], ['the key itself', KEY]])('a row that holds %s', (_name, value) => {
  beforeEach(() => { rowKey = value; });

  it('is found by its key', async () => {
    expect((await planCovers(KEY)).covered).toBe(true);
    expect((await apiKeyIdentity(KEY))?.id).toBe(DID);
  });

  it('is not found by another key', async () => {
    const other = KEY.replace('00', 'ff');
    expect(await planCovers(other)).toEqual({ covered: false, reason: 'no_plan' });
    expect(await apiKeyIdentity(other)).toBeNull();
  });
});

describe('the content of a converted row', () => {
  it('is no key', async () => {
    rowKey = DIGEST;
    expect(await planCovers(DIGEST)).toEqual({ covered: false, reason: 'no_plan' });
    expect(await apiKeyIdentity(DIGEST)).toBeNull();
  });
});

describe('every statement on api_keys', () => {
  const root = join(import.meta.dirname, '..');
  const sources = (readdirSync(root, { recursive: true }) as string[])
    .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
    .map((f) => [f, readFileSync(join(root, f), 'utf8')] as const)
    .filter(([, text]) => /\b(FROM|JOIN|INTO|UPDATE)\s+api_keys\b/i.test(text));

  it('is in one of the two files that are known to read the table', () => {
    expect(sources.map(([f]) => f).sort()).toEqual(['services/free-tier.ts', 'services/plan-coverage.ts']);
  });

  it.each(sources)('%s compares the key through lookupForms', (_file, text) => {
    expect(text).not.toMatch(/\bk\.key\s*(=|IN)\s*\(?\s*\$/i);
    expect(text).toMatch(/\bk\.key = ANY\(\$1::text\[\]\)/);
    expect(text).toMatch(/\[lookupForms\(apiKey\)\]/);
    expect(text).not.toMatch(/\b(INTO|UPDATE)\s+api_keys\b/i);
  });
});

it('the shared vector is what it says', () => {
  expect('sha256:' + createHash('sha256').update(KEY).digest('base64url')).toBe(DIGEST);
});
