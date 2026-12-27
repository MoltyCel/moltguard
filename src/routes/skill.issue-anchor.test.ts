// POST /vc/skill/issue through the real handler: MoltGuard holds no wallet key
// and moltrust-api sends the anchor transaction (docs/invariants/skill-anchor-by-api.md).
// The answer says that the anchor is still to come, and only when the credential
// was stored, because the API anchors what it finds in skill_credentials.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const AUTHOR = vi.hoisted(() => 'did:base:0x' + '1'.repeat(40));
const db = vi.hoisted(() => ({ fail: false, stored: [] as unknown[] }));

vi.mock('../services/db.js', () => ({
  query: vi.fn(async (sql: string, params: unknown[]) => {
    if (sql.includes('INSERT INTO skill_credentials')) {
      if (db.fail) throw new Error('db down');
      db.stored.push(params[0]);
    }
    return { rows: [] };
  }),
}));
// Holder binding has its own test (skill.holder-binding.test.ts); here it passes.
vi.mock('../services/challenge.js', () => ({ requireHolderBinding: vi.fn(async () => ({ ok: true })) }));
vi.mock('../services/credential.js', async (orig) => ({
  ...(await orig<typeof import('../services/credential.js')>()),
  createJWS: vi.fn(async () => 'header.payload.signature'),
}));
let version = 0;
vi.mock('../services/skill.js', async (orig) => ({
  ...(await orig<typeof import('../services/skill.js')>()),
  // A new version each time, because there is one credential per hash.
  fetchSkillMd: vi.fn(async () => {
    version += 1;
    return { content: `---\nauthor: ${AUTHOR}\nversion: 1.0.${version}\n---\n# skill\n`, name: 'demo', version: `1.0.${version}` };
  }),
  auditSkill: vi.fn(async () => ({ score: 95, findings: [], hard_fail: false })),
}));

import app from './skill.js';

const saved = { ...process.env };

beforeEach(() => {
  db.fail = false;
  db.stored = [];
  // As in production since 2026-12-24 21:17Z: anchoring on, no key to be found.
  process.env.SKILL_ANCHOR_ENABLED = '1';
  delete process.env.BASE_WRITE_KEY;
  process.env.MOLTRUST_SECRETS_FILE = '/nonexistent';
});

afterEach(() => {
  process.env = { ...saved };
  vi.restoreAllMocks();
});

async function issue() {
  const r = await app.request('/vc/skill/issue', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ authorDID: AUTHOR, repositoryUrl: 'https://github.com/example/skill' }),
  });
  return { status: r.status, body: (await r.json()) as any };
}

describe('POST /vc/skill/issue reports the anchor', () => {
  it('is pending once the credential is stored, and names where to read it', async () => {
    const { status, body } = await issue();
    expect(status).toBe(201);
    const hash = body.credentialSubject.skillHash;
    expect(body.anchor).toEqual({ status: 'pending', tx: null, reason: expect.stringContaining(`GET /skill/anchor/${hash}`) });
    expect(db.stored).toEqual([hash]);
    expect(body.credentialSubject.anchorTx).toBeUndefined();
    expect(JSON.stringify(body)).not.toMatch(/0x[0-9a-fA-F]{64}/);
  });

  it('promises no anchor for a credential that was not stored', async () => {
    db.fail = true;
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const { status, body } = await issue();
    expect(status).toBe(201);
    expect(body.anchor).toEqual({ status: 'failed', tx: null, reason: expect.stringContaining('not stored') });
    expect(JSON.stringify(body)).not.toContain('db down');
  });
});
