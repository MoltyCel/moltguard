// POST /vc/skill/issue signs a credential only for a DID the caller holds the
// key for, and only for the author the SKILL.md itself names.
//
// Real Ed25519 signatures through the production verifyBinding path; the
// database, the GitHub fetch, the audit and the JWS signer are stubbed.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync, randomBytes, sign as edSign } from 'node:crypto';
import { holderProofText, MOLTRUST_AUDIENCE } from '../lib/holder-proof.js';

type Challenge = { did: string | null; expires_at: string; used: boolean };
const agents = new Map<string, string>();          // did -> public_key_hex
const challenges = new Map<string, Challenge>();   // nonce -> row

vi.mock('../services/db.js', () => ({
  query: vi.fn(async (text: string, params: any[] = []) => {
    if (text.includes('FROM vc_challenges WHERE nonce')) {
      const row = challenges.get(params[0]);
      return { rows: row ? [{ id: 1, ...row }] : [], rowCount: row ? 1 : 0 };
    }
    if (text.includes('UPDATE vc_challenges SET used')) {
      const row = challenges.get(params[0]);
      if (!row || row.used) return { rows: [], rowCount: 0 };
      row.used = true;
      return { rows: [], rowCount: 1 };
    }
    if (text.includes('SELECT public_key_hex FROM agents')) {
      const key = agents.get(params[0]);
      return { rows: key ? [{ public_key_hex: key }] : [], rowCount: key ? 1 : 0 };
    }
    return { rows: [], rowCount: 0 };
  }),
}));

const signed: any[] = [];
vi.mock('../services/credential.js', async (orig) => ({
  ...(await orig<typeof import('../services/credential.js')>()),
  createJWS: vi.fn(async (payload: any) => { signed.push(payload); return 'header.payload.signature'; }),
}));

let skillContent = '';
const issued = new Map<string, any>();
const fetchSkillMd = vi.fn(async () => ({ content: skillContent, name: 'demo', version: '1.0.0' }));
vi.mock('../services/skill.js', async (orig) => {
  const actual = await orig<typeof import('../services/skill.js')>();
  return {
    ...actual,
    fetchSkillMd: (...a: any[]) => (fetchSkillMd as any)(...a),
    auditSkill: vi.fn(async () => ({ score: 95, findings: [], hard_fail: false })),
    getVCByHash: vi.fn(async (h: string) => issued.get(h) ?? null),
    storeVC: vi.fn(async (vc: any) => { issued.set(vc.credentialSubject.skillHash, vc); }),
    anchorSkillVC: vi.fn(async () => ({ status: 'disabled', tx: null, reason: 'test' })),
  };
});

const { default: app } = await import('./skill.js');

function keypair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const hex = (publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12).toString('hex');
  return { privateKey, hex };
}

const AUTHOR = 'did:moltrust:author0000000001';
const OTHER = 'did:moltrust:other00000000001';
const author = keypair();
const other = keypair();

function challengeFor(did: string): string {
  const nonce = randomBytes(32).toString('hex');
  challenges.set(nonce, { did, expires_at: new Date(Date.now() + 300_000).toISOString(), used: false });
  return nonce;
}

function proofFor(did: string, key: ReturnType<typeof keypair>) {
  const nonce = challengeFor(did);
  return { nonce, signatureB64url: edSign(null, Buffer.from(holderProofText({ purpose: '/vc/skill/issue', audience: MOLTRUST_AUDIENCE }, did, nonce)), key.privateKey).toString('base64url') };
}

const skillBy = (did: string) => `---\nname: demo\nversion: 1.0.0\nauthor: ${did}\n---\n# demo\n`;

async function issue(body: Record<string, unknown>) {
  const r = await app.request('/vc/skill/issue', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ repositoryUrl: 'https://github.com/example/skill', ...body }),
  });
  return { status: r.status, body: (await r.json()) as any };
}

beforeEach(() => {
  agents.clear();
  challenges.clear();
  issued.clear();
  signed.length = 0;
  fetchSkillMd.mockClear();
  agents.set(AUTHOR, author.hex);
  agents.set(OTHER, other.hex);
  skillContent = skillBy(AUTHOR);
});

describe('POST /vc/skill/issue: holder binding', () => {
  it('without proof: 401 proof_required, nothing fetched, nothing signed', async () => {
    const r = await issue({ authorDID: AUTHOR });
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('proof_required');
    expect(fetchSkillMd).not.toHaveBeenCalled();
    expect(signed).toHaveLength(0);
  });

  it('with proof from the declared author: 201, subject is that DID (no false refusal)', async () => {
    const r = await issue({ authorDID: AUTHOR, proof: proofFor(AUTHOR, author) });
    expect(r.status).toBe(201);
    expect(r.body.credentialSubject.id).toBe(AUTHOR);
    expect(signed).toHaveLength(1);
    expect(signed[0].sub).toBe(AUTHOR);
  });

  it('foreign DID: a proof signed with another key is refused, nothing signed', async () => {
    const r = await issue({ authorDID: AUTHOR, proof: proofFor(AUTHOR, other) });
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('invalid_signature');
    expect(signed).toHaveLength(0);
  });

  it('foreign DID: a nonce issued for another DID is refused', async () => {
    const p = proofFor(OTHER, other);
    const r = await issue({ authorDID: AUTHOR, proof: p });
    expect(r.status).toBe(403);
    expect(r.body.error).toBe('did_mismatch');
    expect(signed).toHaveLength(0);
  });

  it('a proof is single-use', async () => {
    const p = proofFor(AUTHOR, author);
    expect((await issue({ authorDID: AUTHOR, proof: p })).status).toBe(201);
    issued.clear();
    const again = await issue({ authorDID: AUTHOR, proof: p });
    expect(again.status).toBe(409);
    expect(again.body.error).toBe('nonce_already_used');
  });
});

describe('POST /vc/skill/issue: first issuance per skill hash', () => {
  it('a first payer who is not the declared author is refused, and the hash stays free for the author', async () => {
    const first = await issue({ authorDID: OTHER, proof: proofFor(OTHER, other) });
    expect(first.status).toBe(403);
    expect(first.body.error).toBe('author_mismatch');
    expect(issued.size).toBe(0);

    const real = await issue({ authorDID: AUTHOR, proof: proofFor(AUTHOR, author) });
    expect(real.status).toBe(201);
    expect(real.body.credentialSubject.id).toBe(AUTHOR);
  });

  it('a SKILL.md saved with CRLF line endings still names its author', async () => {
    skillContent = skillBy(AUTHOR).replace(/\n/g, '\r\n');
    const r = await issue({ authorDID: AUTHOR, proof: proofFor(AUTHOR, author) });
    expect(r.status).toBe(201);
    expect(r.body.credentialSubject.id).toBe(AUTHOR);
  });

  it('a skill whose frontmatter names no author gets no credential', async () => {
    skillContent = '---\nname: demo\nversion: 1.0.0\n---\n# demo\n';
    const r = await issue({ authorDID: AUTHOR, proof: proofFor(AUTHOR, author) });
    expect(r.status).toBe(422);
    expect(r.body.error).toBe('author_not_declared');
    expect(signed).toHaveLength(0);
  });

  it('once the author holds the credential, a second request for the hash is 409 already_issued', async () => {
    expect((await issue({ authorDID: AUTHOR, proof: proofFor(AUTHOR, author) })).status).toBe(201);
    const again = await issue({ authorDID: AUTHOR, proof: proofFor(AUTHOR, author) });
    expect(again.status).toBe(409);
    expect(again.body.error).toBe('already_issued');
    expect(again.body.credential.credentialSubject.id).toBe(AUTHOR);
  });
});
