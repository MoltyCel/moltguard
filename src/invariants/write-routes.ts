// Inventory of every write route (POST/PUT/PATCH/DELETE/ALL) mounted in
// src/index.ts, and the static scanner that checks it. Enforced by
// write-routes.test.ts. Same classes as moltrust-api config/write_routes.json:
//
//   A         authenticated caller, writes only what it owns or proves
//   C-public  open by intent; needs a reason, and `evidence` names the check
//             in the handler that bounds it where there is one
//   D         admin / internal credential
//   R         no persistent write of caller-controlled state; needs a reason
//
// A and D entries name the helpers that authenticate the route. Each name must
// be a recognised helper of its class and must appear in the handler (or, for
// `internal-jwt`, the route must sit under /internal/* mounted after
// app.use('/internal/*', authMiddleware) in index.ts).

import { stripComments } from './verdict-revocation.js';

export type WriteClass = 'A' | 'C-public' | 'D' | 'R';
export type WriteEntry = { class: WriteClass; auth?: string[]; reason?: string; evidence?: string[] };

/** Helpers that authenticate the caller as the owner of what it writes. */
export const OWNER_HELPERS = [
  'requireHolderBinding',            // services/challenge.ts: Ed25519 proof over a fresh nonce
  'verifyPredictionWalletSignature', // services/wallet-proof.ts: EIP-191 proof of the wallet
  'authenticateBrand',               // routes/salesguard.ts: Bearer sg_ brand key
  'skusNotOwnedByBrand',             // services/salesguard-db.ts: SKUs belong to that brand
];

/** Internal / admin credentials. */
export const ADMIN_HELPERS = [
  'authMiddleware', // middleware/auth.ts: internal HS256 JWT, applied on the route
  'internal-jwt',   // the same middleware via app.use('/internal/*') in index.ts
];

export const WRITE_ROUTES: Record<string, WriteEntry> = {
  // A
  'POST /api/action/check': { class: 'A', auth: ['requireHolderBinding'] },
  'POST /prediction/wallet-link': { class: 'A', auth: ['verifyPredictionWalletSignature', 'requireHolderBinding'] },
  'POST /vc/prediction/issue': { class: 'A', auth: ['verifyPredictionWalletSignature', 'requireHolderBinding'] },
  'POST /api/wallet/attest': { class: 'A', auth: ['verifyPredictionWalletSignature', 'requireHolderBinding'] },
  'POST /vc/buyer-agent/issue': { class: 'A', auth: ['requireHolderBinding'] },
  'POST /vc/skill/issue': { class: 'A', auth: ['requireHolderBinding'] },
  'POST /vc/travel-agent/issue': { class: 'A', auth: ['requireHolderBinding'] },
  'POST /salesguard/brand/domain/challenge': { class: 'A', auth: ['authenticateBrand'] },
  'POST /salesguard/brand/domain/verify': { class: 'A', auth: ['authenticateBrand'] },
  'POST /salesguard/reseller/authorize': { class: 'A', auth: ['authenticateBrand', 'skusNotOwnedByBrand'] },

  // C-public
  'POST /salesguard/brand/register': {
    class: 'C-public',
    reason: 'self-registration of a brand name; credentials and answers say brandVerified false until the domain is proven (docs/invariants/salesguard-brand-mark.md)',
  },
  'POST /salesguard/product/register': {
    class: 'C-public', evidence: ['authenticateBrand'],
    reason: 'behind the brand key; each brand has its own IDs, and the credential says whether the brand is proven',
  },
  'POST /hackathon/register': {
    class: 'C-public', evidence: ['hackathonRegistrationEnabled'],
    reason: 'self-service event keys; off unless HACKATHON_REGISTRATION_ENABLED is set',
  },
  'POST /internal/auth/login': {
    class: 'C-public', evidence: ['loginHandler'],
    reason: 'issues the internal JWT after the bcrypt password check',
  },
  'POST /vc/verify-binding': {
    class: 'C-public', evidence: ['verifyBinding'],
    reason: 'consumes a challenge nonce only on a valid signature of the registered key',
  },
  'POST /api/webhooks/aeoess': {
    class: 'C-public', evidence: ['verifyAeoessSignature'],
    reason: 'webhook receiver; writes only events signed by the sender',
  },

  // D
  'POST /api/flags/record': { class: 'D', auth: ['authMiddleware'] },
  'POST /internal/harness/run': { class: 'D', auth: ['internal-jwt'] },
  'POST /internal/harness/grade': { class: 'D', auth: ['internal-jwt'] },
  'POST /internal/harness/generate-case': { class: 'D', auth: ['internal-jwt'] },
  'POST /internal/harness/publish-proof': { class: 'D', auth: ['internal-jwt'] },

  // R
  'POST /vc/register-key': {
    class: 'R', evidence: ['keyRegistrationRefusal'], reason: 'closed: every request is refused, no key is stored',
  },
  'POST /vc/aae/evaluate': { class: 'R', reason: 'evaluates an envelope and returns the decision; stores nothing' },
  'POST /api/credential/issue': {
    class: 'R', reason: 'paid issuance; stores nothing; its signer row is in docs/invariants/holder-binding-before-signing.md',
  },
  'POST /api/credential/verify': { class: 'R', reason: 'verifies a credential; stores nothing' },
  'POST /api/molcheck/check': { class: 'R', reason: 'computes a check result; stores nothing' },
  'ALL /mcp': { class: 'R', reason: 'redirect (308) to the MCP endpoint' },
  'POST /governance/validate-capabilities': { class: 'R', evidence: ['disabled'], reason: 'disabled (OFF switch)' },
  'POST /shopping/verify': { class: 'R', evidence: ['disabled'], reason: 'disabled (OFF switch)' },
  'POST /travel/verify': { class: 'R', evidence: ['disabled'], reason: 'disabled (OFF switch)' },
};

// ── Scanner ──

export type ScannedRoute = { key: string; file: string; path: string; handler: string; underInternalAuth: boolean };

const WRITE = ['post', 'put', 'patch', 'delete', 'all'];

function joinPath(prefix: string, path: string): string {
  const p = (prefix.replace(/\/+$/, '') + '/' + path.replace(/^\/+/, '')).replace(/\/+$/, '');
  return p === '' ? '/' : p;
}

/**
 * Write routes of index.ts. `readRoute('health')` returns the source of
 * src/routes/health.ts. Only routers imported from ./routes/ and mounted with
 * app.route(prefix, router) count.
 */
export function scanWriteRoutes(indexSrc: string, readRoute: (name: string) => string): ScannedRoute[] {
  const index = stripComments(indexSrc);
  const idents = new Map<string, { file: string; exported: string }>();
  const imp = /import\s+(\w+)?\s*,?\s*(?:\{([^}]*)\})?\s*from\s*['"]\.\/routes\/([\w.-]+?)(?:\.js)?['"]/g;
  for (const m of index.matchAll(imp)) {
    if (m[1]) idents.set(m[1], { file: m[3], exported: 'default' });
    for (const part of (m[2] ?? '').split(',').map((s) => s.trim()).filter(Boolean)) {
      const [name, alias] = part.split(/\s+as\s+/).map((s) => s.trim());
      idents.set(alias ?? name, { file: m[3], exported: name });
    }
  }
  const internalUse = index.search(/app\.use\(\s*['"]\/internal\/\*['"]\s*,\s*authMiddleware\s*\)/);

  const out: ScannedRoute[] = [];
  const mount = /app\.route\(\s*['"]([^'"]*)['"]\s*,\s*(\w+)\s*\)/g;
  for (const m of index.matchAll(mount)) {
    const ref = idents.get(m[2]);
    if (!ref) continue;
    const src = stripComments(readRoute(ref.file));
    const routerVar = ref.exported === 'default'
      ? /export\s+default\s+(\w+)/.exec(src)?.[1]
      : ref.exported;
    if (!routerVar) continue;
    const routers = [...src.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*new\s+Hono\b/g)].map((x) => x[1]);
    const any = routers.length ? routers.join('|') : routerVar;
    const reg = new RegExp(`\\b(${any})\\.(get|post|put|patch|delete|all|use|route|on)\\(\\s*['"\`]([^'"\`]*)['"\`]`, 'g');
    const regs = [...src.matchAll(reg)];
    regs.forEach((r, i) => {
      if (r[1] !== routerVar || !WRITE.includes(r[2])) return;
      const end = i + 1 < regs.length ? regs[i + 1].index! : src.length;
      const path = joinPath(m[1], r[3]);
      out.push({
        key: `${r[2].toUpperCase()} ${path}`,
        file: `src/routes/${ref.file}.ts`,
        path,
        handler: src.slice(r.index!, end),
        underInternalAuth: path.startsWith('/internal/') && internalUse >= 0 && internalUse < m.index!,
      });
    });
  }
  return out;
}

const CLASSES: WriteClass[] = ['A', 'C-public', 'D', 'R'];
const mentions = (text: string, name: string) =>
  new RegExp(`(^|[^\\w$])${name.replace(/[$]/g, '\\$')}([^\\w$]|$)`).test(text);

/** Problems with the inventory against the scanned routes; empty means green. */
export function checkWriteRoutes(routes: ScannedRoute[], inventory: Record<string, WriteEntry>): string[] {
  const problems: string[] = [];
  const seen = new Map<string, ScannedRoute>();
  for (const r of routes) {
    if (seen.has(r.key)) problems.push(`${r.key}: registered twice (${seen.get(r.key)!.file}, ${r.file})`);
    seen.set(r.key, r);
    if (!inventory[r.key]) problems.push(`${r.key} (${r.file}): write route without classification in src/invariants/write-routes.ts`);
  }
  for (const [key, e] of Object.entries(inventory)) {
    const r = seen.get(key);
    if (!r) { problems.push(`${key}: stale entry, index.ts mounts no such route`); continue; }
    if (!CLASSES.includes(e.class)) { problems.push(`${key}: unknown class ${e.class}`); continue; }
    const auth = e.auth ?? [];
    if (e.class === 'A' || e.class === 'D') {
      if (auth.length === 0) problems.push(`${key}: class ${e.class} names no auth helper`);
      const known = e.class === 'A' ? OWNER_HELPERS : ADMIN_HELPERS;
      for (const h of auth) {
        if (!known.includes(h)) { problems.push(`${key}: ${h} is not a recognised class ${e.class} helper`); continue; }
        if (h === 'internal-jwt') {
          if (!r.underInternalAuth) problems.push(`${key}: internal-jwt, but the route is not under /internal/* behind authMiddleware`);
        } else if (!mentions(r.handler, h)) {
          problems.push(`${key}: ${h} is not called in the handler (${r.file})`);
        }
      }
    } else {
      if (auth.length) problems.push(`${key}: class ${e.class} lists auth helpers; it is A or D then`);
      if (!e.reason || e.reason.trim().length < 10) problems.push(`${key}: class ${e.class} needs a reason`);
    }
    for (const ev of e.evidence ?? []) {
      if (e.class === 'A' || e.class === 'D') problems.push(`${key}: evidence is for C-public and R entries`);
      else if (!mentions(r.handler, ev)) problems.push(`${key}: evidence ${ev} is not in the handler (${r.file})`);
    }
  }
  return problems;
}
