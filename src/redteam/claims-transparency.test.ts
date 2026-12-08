// Attack tests for the TrustProof claims: G037 (what /transparency/verify/:hash
// accepts) and G038 (a published proof carries no anchor). The proof store is
// data/trust-proofs under the working directory, so this file runs in a
// temporary directory of its own and never touches the repository's store.
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

vi.mock('../services/db.js', async () => (await import('./lab.js')).dbModule());

const cwd = mkdtempSync(join(tmpdir(), 'moltguard-proofs-'));
const STORE = join(cwd, 'data', 'trust-proofs');
mkdirSync(STORE, { recursive: true });
const HASH = 'c0ffee'.padEnd(64, '1');
writeFileSync(join(STORE, '2026-12-01T00-00-00-000Z.json'), JSON.stringify({
  type: ['VerifiableCredential', 'TrustProof'], issuanceDate: '2026-12-01T00:00:00.000Z',
  expirationDate: '2026-12-08T00:00:00.000Z',
  credentialSubject: { vertical: 'lab', proofHash: `sha256:${HASH}`, evaluationSummary: { passRate: 1, testsRun: 1 } },
}));

const home = process.cwd();
process.chdir(cwd);
const lab = await import('./lab.js');
const app = await lab.loadApp();
process.chdir(home);

beforeEach(() => {
  lab.resetStubs();
  lab.db.reset();
});

describe('G037: GET /transparency/verify/:hash verifies only a published proof hash', () => {
  for (const [name, h] of [
    ['a prefix of the hash', HASH.slice(0, 32)],
    ['the hash in upper case', HASH.toUpperCase()],
    ['the hash with one more character', HASH + '1'],
    ['sha256:undefined', 'sha256:undefined'],
    ['the literal undefined', 'undefined'],
    ['an unknown hash', 'ab'.repeat(32)],
    ['the hash with a doubled prefix', `sha256:sha256:${HASH}`],
  ]) {
    it(`G037: GET /transparency/verify/:hash with ${name} is 404 verified:false`, async () => {
      const res = await app.request(`/transparency/verify/${encodeURIComponent(h)}`);
      expect(res.status).toBe(404);
      expect((await res.json()).verified).toBe(false);
    });
  }

  it('G037 silence: GET /transparency/verify/:hash with the exact hash verifies, bare and prefixed', async () => {
    for (const h of [HASH, `sha256:${HASH}`]) {
      const res = await app.request(`/transparency/verify/${h}`);
      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({ verified: true, vertical: 'lab' });
    }
  });
});

describe('G038: POST /internal/harness/publish-proof publishes no anchor', () => {
  async function token(): Promise<string> {
    const res = await app.request('/internal/auth/login', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: lab.LAB_HARNESS_PASSWORD }),
    });
    expect(res.status).toBe(200);
    return (await res.json()).token;
  }
  const publish = (auth?: string) => app.request('/internal/harness/publish-proof', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(auth ? { Authorization: `Bearer ${auth}` } : {}) },
    body: JSON.stringify({ verticalName: 'lab-vertical', passRate: '1', avgIntegrityScore: '90', testsPassed: 3, testsRun: 3,
      dimensions: [{ name: 'd', passed: true }], anchorTx: '0x' + 'ff'.repeat(32), network: 'base' }),
  });

  it('G038: POST /internal/harness/publish-proof stores a proof, and the public answers show one, without anchor field or tx hash', async () => {
    const res = await publish(await token());
    expect(res.status).toBe(200);
    const { filename, proofHash } = await res.json();
    const stored = readFileSync(join(STORE, filename), 'utf-8');
    expect(stored).not.toMatch(/anchorTx|anchor_tx|"anchor"/i);
    expect(stored).not.toMatch(/0x[0-9a-fA-F]{64}/);
    for (const path of ['/transparency/latest', '/transparency/history', `/transparency/verify/${proofHash}`]) {
      const text = await (await app.request(path)).text();
      expect(text).not.toMatch(/anchorTx|anchor_tx/i);
      expect(text).not.toMatch(/0x[0-9a-fA-F]{64}/);
    }
  });

  it('G038: POST /internal/harness/publish-proof without a token is 401 and writes nothing', async () => {
    const before = readdirSync(STORE).length;
    expect((await publish()).status).toBe(401);
    expect((await publish('not.a.token')).status).toBe(401);
    expect(readdirSync(STORE).length).toBe(before);
  });

  it('G038 silence: POST /internal/harness/publish-proof publishes its proofHash with a JWS by the MoltGuard key', async () => {
    const { filename, proofHash } = await (await publish(await token())).json();
    const proof = JSON.parse(readFileSync(join(STORE, filename), 'utf-8'));
    expect(proof.credentialSubject.proofHash).toBe(proofHash);
    expect(lab.jwsVerifies(proof.proof.jws)).toBe(true);
    expect(`sha256:${lab.jwsPayload(proof.proof.jws).hash}`).toBe(proofHash);
  });
});
