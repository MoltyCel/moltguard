// Class K6 (ops KLASSEN-SWEEP-1219): every verifier is registered, and every
// input field it trusts is bound. Same rule as moltrust-api
// scripts/check_verifier_registry.py.
//
// A verifier checks a signature or a proof and then hands on fields of its
// input as if they had been checked. A field neither covered by the signature
// nor compared to something the verifier already holds is trusted for free.
//
// REGISTRY below declares each verifier: file, function, the fields its
// signature or proof covers (`signed`), and one binding per trusted field:
//   signed              the field is in `signed`
//   compared:<where>    compared to a value the verifier already holds
//   leave:<reason>      deliberately not bound, with the reason
//
// The scan reads src/ with the TypeScript compiler API and finds every
// function that calls a signature or proof primitive (PRIMITIVES, `.verify`,
// `verify` imported from node:crypto) or a registered wrapper. A route handler
// is named "<METHOD> <path>". This test fails on
//   (a) a verifier that is not in REGISTRY,
//   (b) a trusted field without a binding, or `signed` for a field not in `signed`,
//   (c) an entry whose file or function no longer exists.
// It does not check cryptography; the tests per verifier do that.
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const ROOT = join(__dirname, '..', '..');
const OFF_ROUTE = 'leave:the route is switched off (disabled.ts); bind it to the signed payload before it is switched on';

type Entry = {
  id: string;
  file: string;
  fn: string;
  signed: string[];
  trusted: Record<string, string>;
  /** Callers of this function are verifiers too and must be listed (matched by name). */
  wrapper?: boolean;
};

const WALLET_MESSAGE = ['action', 'address', 'did', 'nonce'];
const EIP3009 = ['from', 'to', 'value', 'validAfter', 'validBefore', 'nonce'];

export const REGISTRY: Entry[] = [
  // --- MolTrust gate (discount) ---------------------------------------------------------
  {
    id: 'gate-attestation', file: 'src/middleware/moltrust-gate.ts', fn: 'verifyAttestation', wrapper: true,
    signed: ['header', 'did', 'public_key', 'trust_score', 'withheld', 'credential_types', 'valid_until', 'track_record', 'v'],
    trusted: {
      did: 'signed', public_key: 'signed', trust_score: 'signed', withheld: 'signed',
      credential_types: 'signed', valid_until: 'signed', track_record: 'signed', v: 'signed',
      kid: 'compared:JWKS key for the header kid (keyForKid)',
    },
  },
  {
    id: 'gate-proof', file: 'src/middleware/moltrust-gate.ts', fn: 'verifyProof', wrapper: true,
    signed: ['method', 'path', 'did', 'timestamp'],
    trusted: { method: 'signed', path: 'signed', did: 'signed', timestamp: 'signed', proof: 'leave:valid for 300 s on its method and path; a free call counts it once (services/free-tier.ts)' },
  },
  {
    id: 'gate-decide', file: 'src/middleware/moltrust-gate.ts', fn: 'decide',
    signed: [],
    trusted: {
      attestation: 'compared:verifyAttestation (JWKS, expiry)',
      proof: 'compared:verifyProof (method, path, did, timestamp under the attested key)',
    },
  },

  // --- x402 payment ---------------------------------------------------------------------
  {
    id: 'x402-usdc-paid', file: 'src/services/x402-verify.ts', fn: 'usdcPaidTo', wrapper: true,
    signed: [],
    trusted: {
      status: 'compared:receipt.status success',
      token: 'compared:USDC contract (log address)',
      to: 'compared:recipient (Transfer log to)',
      amount: 'compared:sum of Transfer values to the recipient',
    },
  },
  {
    id: 'x402-wait-settlement', file: 'src/services/x402-verify.ts', fn: 'waitForSettlement',
    signed: [],
    trusted: { settlement: 'compared:usdcPaidTo' },
  },
  {
    id: 'x402-transfer', file: 'src/services/x402-verify.ts', fn: 'verifyTransfer',
    signed: [],
    trusted: {
      txHash: 'compared:x402_receipts, single use (claimTxHash)',
      network: 'compared:Base chain id',
      amount: 'compared:asking price',
      recipient: 'compared:usdcPaidTo',
      age: 'compared:block timestamp within TRANSFER_MAX_AGE_SECONDS',
      payer: 'compared:Transfer from, when the receipt names a payer or the route expects one',
      requester: 'leave:the chain names the payer, not the HTTP caller; one transfer pays for one request',
      purpose: 'leave:a transfer carries no purpose; x402_receipts makes it single use across deposit and x402',
    },
  },
  {
    id: 'x402-authorization-signature', file: 'src/services/x402-verify.ts', fn: 'authorizationSignatureValid', wrapper: true,
    signed: EIP3009,
    trusted: { from: 'signed', to: 'signed', value: 'signed', validAfter: 'signed', validBefore: 'signed', nonce: 'signed' },
  },
  {
    id: 'x402-authorization-open', file: 'src/services/x402-verify.ts', fn: 'openPayment',
    signed: EIP3009,
    trusted: {
      from: 'signed',
      to: 'compared:recipient (checkAuthorization)',
      value: 'compared:asking price (checkAuthorization)',
      validBefore: 'compared:now (checkAuthorization)',
      nonce: 'compared:x402_authorizations, single use',
    },
  },
  {
    id: 'x402-repeat', file: 'src/services/x402-verify.ts', fn: 'findRepeat',
    signed: EIP3009,
    trusted: {
      from: 'signed',
      to: 'compared:recipient (checkAuthorization)',
      nonce: 'compared:x402_authorizations, same payer and same request',
      // Not signed, and not on the chain either.
      paymentId: 'compared:x402_authorizations, scoped to payer and route',
    },
  },

  // --- free tier ------------------------------------------------------------------------
  {
    id: 'free-tier-wallet', file: 'src/services/free-tier.ts', fn: 'walletIdentity', wrapper: true,
    signed: ['method', 'path', 'address', 'timestamp'],
    trusted: { method: 'signed', path: 'signed', address: 'signed', timestamp: 'signed' },
  },
  {
    id: 'x402-decide-free', file: 'src/middleware/x402.ts', fn: 'decideFree',
    signed: [],
    trusted: { identity: 'compared:walletIdentity, gate attestation or API key owner' },
  },

  // --- credentials ----------------------------------------------------------------------
  {
    id: 'credential-jws', file: 'src/services/credential.ts', fn: 'verifyJWS', wrapper: true,
    signed: ['header', 'payload'],
    trusted: { payload: 'signed' },
  },
  {
    id: 'credential-attestation', file: 'src/services/credential.ts', fn: 'verifyAttestation',
    signed: ['header', 'payload'],
    trusted: { header: 'signed', payload: 'signed' },
  },
  {
    id: 'credential-verify-route', file: 'src/routes/credential.ts', fn: 'POST /api/credential/verify',
    signed: ['payload', 'exp'],
    trusted: { payload: 'signed', exp: 'signed', type: 'leave:the answer says that MoltGuard signed it; the reader looks at the type' },
  },
  {
    // No primitive call of its own: the payment is verified by the x402 middleware.
    id: 'credential-issue-route', file: 'src/routes/credential.ts', fn: 'POST /api/credential/issue',
    signed: [],
    trusted: {
      address: 'compared:x402 payer (x402_payer, set by the x402 middleware)',
      authorizationEnvelope: 'compared:resolveAAE (a caller may only narrow the base envelope)',
    },
  },
  {
    id: 'envelope-lookup-skill', file: 'src/services/envelope-lookup.ts', fn: 'findSkillCredential',
    signed: ['payload', 'sub', 'exp', 'authorizationEnvelope'],
    trusted: {
      authorizationEnvelope: 'signed',
      exp: 'signed',
      sub: 'compared:skill_credentials.agent_did (sub and vc.id), then the requested DID (lookupEnvelope)',
    },
  },
  {
    id: 'shopping-transaction', file: 'src/services/shopping.ts', fn: 'verifyShoppingTransaction',
    signed: ['jws'],
    trusted: { credentialSubject: OFF_ROUTE, agentDID: OFF_ROUTE },
  },
  {
    id: 'travel-transaction', file: 'src/services/travel.ts', fn: 'verifyTravelTransaction',
    signed: ['jws'],
    trusted: { credentialSubject: OFF_ROUTE, agentDID: OFF_ROUTE },
  },

  // --- holder binding -------------------------------------------------------------------
  {
    id: 'challenge-binding', file: 'src/services/challenge.ts', fn: 'verifyBinding', wrapper: true,
    signed: ['nonce'],
    trusted: {
      nonce: 'signed',
      did: 'compared:vc_challenges.did and agents.public_key_hex',
    },
  },
  {
    id: 'challenge-holder-binding', file: 'src/services/challenge.ts', fn: 'requireHolderBinding',
    signed: ['nonce'],
    trusted: { did: 'compared:verifyBinding', request: 'leave:the nonce is issued to the DID; naming the request is ops FIX-NONCE-ZWECK-1224' },
  },
  {
    id: 'challenge-verify-route', file: 'src/routes/challenge.ts', fn: 'POST /verify-binding',
    signed: ['nonce'],
    trusted: { did: 'compared:verifyBinding' },
  },

  {
    // Runs before settlement and does not consume the nonce; the handler verifies again.
    id: 'issuance-holder-proof', file: 'src/middleware/issuance-proof.ts', fn: 'checkHolderProof', wrapper: true,
    signed: ['nonce'],
    trusted: {
      nonce: 'signed',
      did: 'compared:vc_challenges.did and agents.public_key_hex',
    },
  },
  {
    id: 'issuance-precheck', file: 'src/middleware/issuance-proof.ts', fn: 'issuanceProofPrecheck',
    signed: WALLET_MESSAGE,
    trusted: {
      did: 'compared:checkHolderProof (key on record for the subject DID)',
      address: 'signed',
      nonce: 'compared:checkHolderProof (unused challenge of this DID)',
    },
  },
  {
    // The same proof once more, after the SKILL.md has been read and before settlement.
    id: 'issuance-skill-file', file: 'src/middleware/issuance-proof.ts', fn: 'issueForSkillFile',
    signed: [],
    trusted: {
      did: 'compared:checkHolderProof (key on record for the subject DID) and the author the SKILL.md names',
      nonce: 'compared:checkHolderProof (unused challenge of this DID)',
    },
  },

  // --- wallet proofs --------------------------------------------------------------------
  {
    id: 'prediction-wallet', file: 'src/services/wallet-proof.ts', fn: 'verifyPredictionWalletSignature', wrapper: true,
    signed: WALLET_MESSAGE,
    trusted: { action: 'signed', address: 'signed', did: 'signed', nonce: 'signed' },
  },
  {
    id: 'prediction-wallet-link', file: 'src/routes/prediction.ts', fn: 'POST /wallet-link',
    signed: WALLET_MESSAGE,
    trusted: { address: 'signed', did: 'signed', nonce: 'compared:requireHolderBinding (single-use challenge)' },
  },
  {
    id: 'prediction-issue', file: 'src/routes/prediction.ts', fn: 'POST /issue',
    signed: WALLET_MESSAGE,
    trusted: { address: 'signed', did: 'signed', nonce: 'compared:requireHolderBinding (single-use challenge)' },
  },
  {
    id: 'wallet-attest', file: 'src/routes/wallet.ts', fn: 'POST /api/wallet/attest',
    signed: WALLET_MESSAGE,
    trusted: { address: 'signed', did: 'signed', nonce: 'compared:requireHolderBinding (single-use challenge)' },
  },

  // --- webhooks -------------------------------------------------------------------------
  {
    id: 'aeoess-signature', file: 'src/services/aeoess-verify.ts', fn: 'verifyAeoessSignature', wrapper: true,
    signed: ['payload'],
    trusted: { payload: 'signed', key: 'compared:aeoess JWKS key gateway-v1' },
  },
  {
    id: 'aeoess-webhook', file: 'src/routes/webhooks.ts', fn: 'POST /api/webhooks/aeoess',
    signed: ['event', 'agent_id', 'timestamp', 'new_tier', 'cascade'],
    trusted: {
      event: 'signed', agent_id: 'signed', new_tier: 'signed', cascade: 'signed',
      timestamp: 'compared:own clock (MAX_SKEW_MS) and aeoess_webhook_seen, single use',
    },
  },
];

// --- the scan ------------------------------------------------------------------------

/** Calls that check a signature, recover a signer, or read a payment proof from the chain. */
const PRIMITIVES = new Set([
  'verifyTypedData',
  'verifyMessage',
  'verifyHash',
  'recoverMessageAddress',
  'recoverTypedDataAddress',
  'recoverAddress',
  'recoverPublicKey',
  'getTransactionReceipt',
  'jwtVerify',
]);
const CRYPTO_MODULES = new Set(['crypto', 'node:crypto']);
const ROUTE_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'all']);
export const MODULE = '<module>';

type Found = { file: string; fn: string; line: number; callee: string };

function calleeName(expr: ts.Expression): { name: string; member: boolean } | null {
  if (ts.isIdentifier(expr)) return { name: expr.text, member: false };
  if (ts.isPropertyAccessExpression(expr)) return { name: expr.name.text, member: true };
  return null;
}

/** Names bound by `import { verify } from 'node:crypto'` (and aliases). */
function cryptoVerifyNames(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>();
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue;
    if (!CRYPTO_MODULES.has(st.moduleSpecifier.text)) continue;
    const nb = st.importClause?.namedBindings;
    if (nb && ts.isNamedImports(nb)) {
      for (const el of nb.elements) if ((el.propertyName ?? el.name).text === 'verify') names.add(el.name.text);
    }
  }
  return names;
}

/** The name a function-like node is known by, or null for an anonymous callback. */
function functionName(node: ts.Node): string | null {
  if ((ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node)) && node.name) {
    return node.name.getText();
  }
  if (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) {
    if (ts.isFunctionExpression(node) && node.name) return node.name.text;
    const p = node.parent;
    if (ts.isVariableDeclaration(p) && ts.isIdentifier(p.name)) return p.name.text;
    if (ts.isPropertyAssignment(p)) return p.name.getText();
    if (ts.isCallExpression(p) && ts.isPropertyAccessExpression(p.expression)
        && ROUTE_METHODS.has(p.expression.name.text)
        && p.arguments.length > 0 && ts.isStringLiteralLike(p.arguments[0])) {
      return `${p.expression.name.text.toUpperCase()} ${p.arguments[0].text}`;
    }
  }
  return null;
}

function isFunctionLike(node: ts.Node): boolean {
  return ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node)
    || ts.isArrowFunction(node) || ts.isFunctionExpression(node);
}

/** The innermost named function around `node`; anonymous callbacks are climbed through. */
function enclosing(node: ts.Node): string {
  for (let n: ts.Node | undefined = node.parent; n; n = n.parent) {
    if (isFunctionLike(n)) {
      const name = functionName(n);
      if (name) return name;
    }
  }
  return MODULE;
}

export function discoverSource(file: string, source: string, wrappers: Set<string> = new Set()): Found[] {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const cryptoVerify = cryptoVerifyNames(sf);
  const out: Found[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node)) {
      const c = calleeName(node.expression);
      if (c) {
        const isPrimitive = PRIMITIVES.has(c.name)
          // `.verify(...)` on any object; a bare `verify(...)` only when it is node:crypto's.
          || (c.name === 'verify' && (c.member || cryptoVerify.has(c.name)));
        if (isPrimitive || wrappers.has(c.name)) {
          const fn = enclosing(node);
          // A wrapper calling itself is no new verifier.
          if (fn !== c.name) {
            out.push({ file, fn, line: sf.getLineAndCharacterOfPosition(node.getStart()).line + 1, callee: c.name });
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

/** Every name a file defines: functions, function-valued consts, methods, routes. */
export function definedNames(file: string, source: string): Set<string> {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const names = new Set<string>();
  const visit = (node: ts.Node) => {
    if (isFunctionLike(node)) {
      const name = functionName(node);
      if (name) names.add(name);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return names;
}

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...sourceFiles(p));
    else if (p.endsWith('.ts') && !p.endsWith('.test.ts') && !p.endsWith('.d.ts')) out.push(p);
  }
  return out;
}

const BINDING = /^(signed|compared:\S.*|leave:\S.*)$/;

export function checkEntries(entries: Entry[]): string[] {
  const findings: string[] = [];
  const ids = new Set<string>();
  const keys = new Set<string>();
  for (const e of entries) {
    const where = `${e.id} (${e.file}:${e.fn})`;
    if (ids.has(e.id)) findings.push(`${where}: duplicate id`);
    if (keys.has(`${e.file}\0${e.fn}`)) findings.push(`${where}: duplicate file/function`);
    ids.add(e.id);
    keys.add(`${e.file}\0${e.fn}`);
    for (const [field, binding] of Object.entries(e.trusted)) {
      if (typeof binding !== 'string' || !BINDING.test(binding.trim())) {
        findings.push(`${where}: trusted field '${field}' has no binding (signed | compared:<where> | leave:<reason>), got ${JSON.stringify(binding)}`);
      } else if (binding.trim() === 'signed' && !e.signed.includes(field)) {
        findings.push(`${where}: trusted field '${field}' says signed, but \`signed\` does not list it`);
      }
    }
  }
  return findings;
}

export function checkStale(root: string, entries: Entry[]): string[] {
  const findings: string[] = [];
  for (const e of entries) {
    const full = join(root, e.file);
    if (!existsSync(full)) {
      findings.push(`${e.id}: stale entry, file ${e.file} does not exist`);
    } else if (!definedNames(e.file, readFileSync(full, 'utf8')).has(e.fn)) {
      findings.push(`${e.id}: stale entry, ${e.file} defines no ${e.fn}`);
    }
  }
  return findings;
}

export function checkRegistered(found: Found[], entries: Entry[]): string[] {
  const keys = new Set(entries.map((e) => `${e.file}\0${e.fn}`));
  const reported = new Set<string>();
  const findings: string[] = [];
  for (const f of found) {
    const k = `${f.file}\0${f.fn}`;
    if (keys.has(k) || reported.has(k)) continue;
    reported.add(k);
    findings.push(`${f.file}:${f.line} ${f.fn} calls ${f.callee} and is not in REGISTRY`);
  }
  return findings;
}

function wrappersOf(entries: Entry[]): Set<string> {
  return new Set(entries.filter((e) => e.wrapper).map((e) => e.fn));
}

function discoverTree(root: string, wrappers: Set<string>): Found[] {
  const files = sourceFiles(join(root, 'src'));
  if (files.length === 0) throw new Error('no source file under src/');
  return files.flatMap((p) => discoverSource(relative(root, p).split('\\').join('/'), readFileSync(p, 'utf8'), wrappers));
}

// --- the tree -------------------------------------------------------------------------------

describe('invariant: every verifier is registered and binds what it trusts', () => {
  const found = discoverTree(ROOT, wrappersOf(REGISTRY));

  it('(a) every verifier in src/ is in REGISTRY', () => {
    expect(checkRegistered(found, REGISTRY)).toEqual([]);
  });

  it('(b) every trusted field has a binding', () => {
    expect(checkEntries(REGISTRY)).toEqual([]);
  });

  it('(c) no entry is stale', () => {
    expect(checkStale(ROOT, REGISTRY)).toEqual([]);
  });

  it('the scan sees the known verifiers', () => {
    // Schweigeprobe against a scan that finds nothing.
    const keys = new Set(found.map((f) => `${f.file} ${f.fn}`));
    for (const k of [
      'src/services/x402-verify.ts usdcPaidTo',
      'src/services/x402-verify.ts verifyTransfer',
      'src/services/credential.ts verifyJWS',
      'src/middleware/moltrust-gate.ts verifyAttestation',
    ]) expect(keys, k).toContain(k);
  });
});

// --- the rule on synthetic sources -----------------------------------------------------------

const names = (src: string, wrappers: string[] = []) =>
  discoverSource('src/new.ts', src, new Set(wrappers)).map((f) => f.fn);

describe('verifier registry: positive cases', () => {
  it('finds an unregistered verifier for each primitive form', () => {
    expect(names(`import { verify } from 'node:crypto';
      export function verifyThing(k: any, m: Buffer, s: Buffer) { return verify(null, m, k, s); }`)).toEqual(['verifyThing']);
    expect(names(`import crypto from 'node:crypto';
      export const verifyThing = (k: any, m: Buffer, s: Buffer) => crypto.verify(null, m, k, s);`)).toEqual(['verifyThing']);
    expect(names(`import { recoverMessageAddress } from 'viem';
      async function verifyThing(message: string, signature: any) { return recoverMessageAddress({ message, signature }); }`)).toEqual(['verifyThing']);
    expect(names(`async function readPayment(client: any, hash: any) { return client.getTransactionReceipt({ hash }); }`)).toEqual(['readPayment']);
    const unregistered = discoverSource('src/new.ts', `import { verify } from 'node:crypto';
      function verifyThing(k: any, m: Buffer, s: Buffer) { return verify(null, m, k, s); }`);
    expect(checkRegistered(unregistered, REGISTRY)).toHaveLength(1);
  });

  it('names a route handler by method and path, and climbs through anonymous callbacks', () => {
    expect(names(`app.post('/api/thing/issue', async (c: any) => {
        const ok = [1].map(() => verifyJWS(c.req.header('x')));
        return c.json(ok);
      });`, ['verifyJWS'])).toEqual(['POST /api/thing/issue']);
  });

  it('a caller of a registered wrapper is a verifier too', () => {
    const src = `function newRoute(x: string) { return verifyJWS(x).valid; }`;
    expect(names(src, ['verifyJWS'])).toEqual(['newRoute']);
    expect(names(src)).toEqual([]);
  });

  it('a registered verifier with an unbound field is red', () => {
    const e: Entry = { id: 'x', file: 'src/new.ts', fn: 'verifyThing', signed: ['did'], trusted: { did: 'signed', address: '' } };
    expect(checkEntries([e])).toHaveLength(1);
    expect(checkEntries([{ ...e, trusted: { address: 'trusted' } }])).toHaveLength(1);
    expect(checkEntries([{ ...e, trusted: { address: 'compared:' } }])).toHaveLength(1);
  });

  it('`signed` for a field the signature does not cover is red', () => {
    const e: Entry = { id: 'x', file: 'src/new.ts', fn: 'verifyThing', signed: ['txHash'], trusted: { payer: 'signed' } };
    expect(checkEntries([e])[0]).toMatch(/'payer' says signed/);
  });

  it('a stale entry is red', () => {
    expect(checkStale(ROOT, [{ id: 'gone', file: 'src/nope.ts', fn: 'f', signed: [], trusted: {} }])).toHaveLength(1);
    expect(checkStale(ROOT, [{ id: 'gone', file: 'src/services/credential.ts', fn: 'verifyRemoved', signed: [], trusted: {} }])).toHaveLength(1);
  });
});

describe('verifier registry: negative cases', () => {
  it('mentions and look-alikes are not verifiers', () => {
    expect(names(`
      // key.verify(sig, msg) in a comment
      const NOTE = 'crypto.verify and recoverMessageAddress in a string';
      function verify(x: string) { return x.length > 0; }
      export function check(x: string) { return verify(x) && NOTE.length > 0; }
      export function opts() { return { verify: false }; }
    `)).toEqual([]);
  });

  it('a wrapper calling itself is no new verifier', () => {
    expect(names(`function verifyJWS(x: string, d = 0): boolean { return d < 1 ? verifyJWS(x, d + 1) : true; }`, ['verifyJWS'])).toEqual([]);
  });

  it('bound fields pass', () => {
    expect(checkEntries([{
      id: 'x', file: 'src/new.ts', fn: 'verifyThing', signed: ['did'],
      trusted: { did: 'signed', amount: 'compared:the asking price', note: 'leave:a reason' },
    }])).toEqual([]);
  });
});
