// Invariant (docs/invariants/key-register.md): every key MoltGuard reads, and
// every file that signs with one, is in config/key_purposes.json.
import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const REGISTER = 'config/key_purposes.json';

interface Purpose {
  description: string;
  algorithm: string;
  storage: string;
  variables: Record<string, Record<string, string>>;
  signs_in: string[];
  not_for: string;
  rotation: {
    months?: number;
    set_on?: Record<string, string>;
    undated?: Record<string, string>;
    register?: string;
    how: string;
  };
}
const text = readFileSync(join(ROOT, REGISTER), 'utf8');
const purposes = (JSON.parse(text) as { purposes: Record<string, Purpose> }).purposes;

// --- what the code does ------------------------------------------------------

/** An environment variable whose name says it holds a key or a credential. */
const VARIABLE = /^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$/;
const KEY_WORD =
  /(^|_)([A-Z0-9]*KEY|SECRET|TOKEN|PASSWORD|PASSWD|PASS|HASH|AUTH|CREDENTIAL|SEED|MNEMONIC|PRIVATE|SALT|PEPPER)S?(_|$)/;
/** The path of the secrets file, set by tests. It holds no key itself. */
const NOT_A_KEY = new Set(['MOLTRUST_SECRETS_FILE']);
const isKeyName = (name: string) => VARIABLE.test(name) && KEY_WORD.test(name) && !NOT_A_KEY.has(name);

/** Calls that make a signature or a MAC, or turn a secret into a signing key. */
const SIGNING = new Set([
  'createHmac', 'createSign', 'createPrivateKey', 'createSecretKey', 'sign',
  'generateKeyPair', 'generateKeyPairSync',
  'privateKeyToAccount', 'mnemonicToAccount', 'hdKeyToAccount', 'SignJWT',
]);

/**
 * Key names and signing calls in one source file. Read from the syntax tree, so
 * comments do not count. A name counts as `env.NAME`, as a destructured `NAME`
 * and as a string that is exactly the name, which covers `env['NAME']`,
 * `envOrSecretsFile('NAME')` and a constant holding the name.
 */
function scan(path: string, source: string): { keys: Set<string>; signs: boolean } {
  const keys = new Set<string>();
  let signs = false;
  const visit = (node: ts.Node): void => {
    if (ts.isPropertyAccessExpression(node) && /\benv$/.test(node.expression.getText()) && isKeyName(node.name.text)) {
      keys.add(node.name.text);
    }
    if (ts.isStringLiteralLike(node) && isKeyName(node.text)) keys.add(node.text);
    if (ts.isBindingElement(node)) {
      const name = (node.propertyName ?? node.name).getText();
      if (isKeyName(name)) keys.add(name);
    }
    if (ts.isIdentifier(node) && SIGNING.has(node.text)) signs = true;
    ts.forEachChild(node, visit);
  };
  visit(ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true));
  return { keys, signs };
}

const files = ['src', 'scripts'].flatMap((dir) =>
  readdirSync(join(ROOT, dir), { recursive: true, encoding: 'utf8' })
    .filter((f) => /\.(ts|js|mjs|cjs)$/.test(f) && !f.endsWith('.test.ts'))
    .map((f) => `${dir}/${f}`));

const readers = new Map<string, string[]>();
const signers: string[] = [];
for (const path of files.sort()) {
  const { keys, signs } = scan(path, readFileSync(join(ROOT, path), 'utf8'));
  for (const key of keys) readers.set(key, [...(readers.get(key) ?? []), path]);
  if (signs) signers.push(path);
}

// --- against the register ----------------------------------------------------

describe('key register', () => {
  const registered = new Map<string, string[]>();
  for (const p of Object.values(purposes)) {
    for (const [name, where] of Object.entries(p.variables)) {
      registered.set(name, [...(registered.get(name) ?? []), ...Object.keys(where)].sort());
    }
  }

  it('names every key variable with the files that read it, and no others', () => {
    expect(Object.fromEntries(readers)).toEqual(
      // A variable without a file is read by a library, not by this code.
      Object.fromEntries([...registered].filter(([, where]) => where.length > 0)),
    );
  });

  it('names every file that signs, and no others', () => {
    expect(Object.values(purposes).flatMap((p) => p.signs_in).sort()).toEqual(signers);
  });

  it('covers the four keys the finding named', () => {
    for (const name of ['MOLTGUARD_SIGNING_KEY_ENCRYPTED', 'JWT_SECRET', 'CDP_API_KEY_SECRET', 'MOLTRUST_INTERNAL_QUOTA_TOKEN']) {
      expect(registered.has(name), name).toBe(true);
    }
  });

  it.each(Object.entries(purposes))('%s has every field', (_name, p) => {
    for (const field of ['description', 'algorithm', 'storage', 'not_for'] as const) {
      expect(p[field], field).toMatch(/\w{3}/);
    }
    expect(Object.keys(p.variables).length).toBeGreaterThan(0);
    expect(p.rotation.how).toMatch(/\w{3}/);
    // An interval, or the register of the repository that sets it.
    if (p.rotation.register) expect(p.rotation.register).toMatch(/^MoltyCel\/[\w-]+:/);
    else expect(p.rotation.months).toBeGreaterThan(0);
    for (const file of p.signs_in) expect(existsSync(join(ROOT, file)), file).toBe(true);
  });

  // The daily check in moltrust-api computes the due date from these.
  it.each(Object.entries(purposes).filter(([, p]) => !p.rotation.register))(
    '%s says for each variable when it was set, or why it has no date', (_name, p) => {
      const { set_on = {}, undated = {} } = p.rotation;
      expect([...Object.keys(set_on), ...Object.keys(undated)].sort()).toEqual(Object.keys(p.variables).sort());
      const today = new Date().toISOString().slice(0, 10);
      for (const [name, day] of Object.entries(set_on)) {
        expect(day, name).toMatch(/^\d{4}-\d{2}-\d{2}$/);
        expect(new Date(`${day}T00:00:00Z`).toISOString().slice(0, 10), name).toBe(day);
        expect(day <= today, `${name} is set in the future`).toBe(true);
      }
      for (const [name, reason] of Object.entries(undated)) expect(reason, name).toMatch(/\w{3}/);
    });

  it('holds names, never values', () => {
    expect(text).not.toMatch(/[0-9a-fA-F]{32,}|[A-Za-z0-9+/]{40,}|BEGIN [A-Z ]*KEY/);
  });
});

describe('the scan', () => {
  it.each([
    ['process.env', 'const a = process.env.NEW_SIGNING_KEY;'],
    ['an index', "const a = process.env['NEW_SIGNING_KEY'];"],
    ['an env parameter', 'const f = (env: NodeJS.ProcessEnv) => env.NEW_SIGNING_KEY;'],
    ['the secrets file', "const a = envOrSecretsFile('NEW_SIGNING_KEY');"],
    ['a constant', "const VAR = 'NEW_SIGNING_KEY'; const a = process.env[VAR];"],
    ['destructuring', 'const { NEW_SIGNING_KEY } = process.env;'],
    ['renamed destructuring', 'const { NEW_SIGNING_KEY: k } = process.env;'],
  ])('finds a key read through %s', (_name, source) => {
    expect([...scan('x.ts', source).keys]).toEqual(['NEW_SIGNING_KEY']);
  });

  it.each(['WEBHOOK_SECRET', 'X_TOKEN', 'ADMIN_KEY', 'DB_PASSWORD', 'PASSWORD_HASH', 'OPENAI_APIKEY', 'API_KEYS'])(
    'takes %s for a key', (name) => expect(isKeyName(name)).toBe(true));

  it.each(['PORT', 'BASE_RPC_URL', 'X402_ENABLED', 'MOLTRUST_JWKS_PATH'])(
    'leaves %s alone', (name) => expect(isKeyName(name)).toBe(false));

  it('does not count a comment', () => {
    expect(scan('x.ts', '// process.env.NEW_SIGNING_KEY and createHmac()\nexport {};')).toEqual({ keys: new Set(), signs: false });
  });

  it.each([
    ['an HMAC', "import { createHmac } from 'node:crypto';"],
    ['a renamed import', "import { sign as s } from 'node:crypto';"],
    ['a namespace', "import * as crypto from 'node:crypto'; crypto.sign(null, d, k);"],
    ['a wallet', "const { privateKeyToAccount } = await import('viem/accounts');"],
  ])('finds signing through %s', (_name, source) => {
    expect(scan('x.ts', source).signs).toBe(true);
  });
});
