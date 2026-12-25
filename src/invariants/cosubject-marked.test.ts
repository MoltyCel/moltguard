// Enforces docs/invariants/cosubject-marked.md: a DID in a signed subject that is
// not the holder says beside it whether anything established it.
import { describe, expect, it, vi } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { stripComments } from './verdict-revocation.js';

const keys = vi.hoisted(() => ({ priv: '' }));
vi.mock('../crypto/kms-signer.js', () => ({ getDecryptedSigningKey: async () => keys.priv }));
vi.mock('../services/db.js', () => ({ default: { connect: vi.fn() }, query: vi.fn(async () => ({ rows: [] })) }));

const { issueTravelAgentVC } = await import('../services/travel.js');
const { issueBuyerAgentVC } = await import('../services/shopping.js');

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
keys.priv = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64');
(await import('../config.js')).CONFIG.publicKey =
  Buffer.from(publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64');

const DID = 'did:moltrust:c05b9ec700000001';
const OTHER = 'did:web:somebody.example';
const signed = (vc: any) => JSON.parse(Buffer.from(vc.proof.jws.split('.')[1], 'base64url').toString()).vc;

/** `Interface.field` for every DID field of a *CredentialSubject type without `<field>Verification`. */
function unmarked(source: string): string[] {
  const out: string[] = [];
  for (const m of stripComments(source).matchAll(/interface\s+(\w*CredentialSubject)\s*(?:extends[^{]*)?\{([\s\S]*?)\n\}/g)) {
    const fields = [...m[2].matchAll(/^ {2}(\w+)\??\s*:/gm)].map((f) => f[1]);
    out.push(...fields.filter((f) => /DID$/.test(f) && !fields.includes(`${f}Verification`)).map((f) => `${m[1]}.${f}`));
  }
  return out;
}

describe('invariant: a second DID in a signed subject carries its mark', () => {
  it('every credential subject type', () => {
    const dir = join(__dirname, '..', 'schemas');
    const sources = readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
      .map((f) => readFileSync(join(dir, f), 'utf8'));
    expect(sources.join('\n').match(/interface \w*CredentialSubject\b/g)?.length).toBeGreaterThanOrEqual(5);
    expect(sources.flatMap(unmarked)).toEqual([]);
  });

  it('the principal of a travel credential, inside the signature', async () => {
    const vc = await issueTravelAgentVC({
      agentDID: DID, principalDID: OTHER, spendLimit: 1, currency: 'USDC', validDays: 1,
      segments: null, cabinClass: null, travelers: [],
    });
    expect(signed(vc)).toMatchObject({
      principalDID: OTHER, principalDIDVerification: { verified: false, method: null },
    });
    expect(vc.credentialSubject.principalDIDVerification).toEqual(signed(vc).principalDIDVerification);
  });

  it('the human of a buyer credential, inside the signature', async () => {
    const vc: any = await issueBuyerAgentVC({
      agentDID: DID, humanDID: OTHER, spendLimit: 1, currency: 'USDC', validDays: 1,
      categories: null, merchants: null,
    } as any);
    expect(signed(vc)).toMatchObject({ humanDID: OTHER, humanDIDVerification: { verified: false } });
  });
});

describe('the check itself', () => {
  const type = (body: string) => `export interface NewCredentialSubject {\n${body}\n}`;
  it('names a DID field without a mark', () => {
    expect(unmarked(type('  id: string;\n  ownerDID: string;'))).toEqual(['NewCredentialSubject.ownerDID']);
    expect(unmarked(type('  ownerDID?: string;\n  // ownerDIDVerification: X;'))).toEqual(['NewCredentialSubject.ownerDID']);
  });
  it('is silent about a marked field, the holder and other types', () => {
    expect(unmarked(type('  id: string;\n  ownerDID: string;\n  ownerDIDVerification: X;'))).toEqual([]);
    expect(unmarked('export interface Receipt {\n  agentDID: string;\n}')).toEqual([]);
  });
});
