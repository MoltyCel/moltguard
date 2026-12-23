// Enforces docs/invariants/envelope-read-paths.md: every envelope path that
// MoltGuard code reads exists in an envelope built by resolveAAE().
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../services/db.js', () => ({ default: { connect: vi.fn() } }));
vi.mock('../services/credential.js', () => ({ createJWS: vi.fn(async () => 'jws') }));

const { resolveAAE } = await import('../lib/aae.js');
const { ENVELOPE_READS } = await import('../routes/governance.js');

const ROOT = join(__dirname, '..', '..');
const SRC = join(ROOT, 'src');

/** An envelope with every optional part the caller may supply filled in. */
function fullEnvelope(): any {
  return JSON.parse(JSON.stringify(resolveAAE('did:web:moltrust.ch', 'did:moltrust:invariant01', {
    mandate: {
      purpose: ['general'],
      allowedActions: ['*'],
      deniedActions: ['x'],
      resources: ['r'],
      delegation: { allowed: false, maxSubAgents: 0, maxDepth: 0, attenuationOnly: true },
    },
    constraints: {
      duration: { ttl: 60, maxSessionDuration: 60, allowedDays: [1], allowedHours: { start: 0, end: 24 },
                  timezone: 'UTC' },
      limits: { autonomousThreshold: 1, stepUpThreshold: 1, approvalThreshold: 1,
                maxTransactionsPerHour: 1, currency: 'USDC' },
      scope: { jurisdictions: ['CH'], counterpartyMinScore: 1 },
      obligations: { requireHumanApprovalAbove: 1, toolAllowlist: ['t'] },
    },
  } as any)));
}

function has(obj: any, path: readonly string[]): boolean {
  let v = obj;
  for (const k of path) {
    if (v === null || typeof v !== 'object' || !(k in v)) return false;
    v = v[k];
  }
  return v !== undefined;
}

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return sources(p);
    return p.endsWith('.ts') && !p.endsWith('.test.ts') ? [p] : [];
  });
}

// `x.mandate.allowedActions`, `aae?.constraints?.limits?.currency`, … The
// chain is cut at the first call or index, since what follows is not a field.
const CHAIN = /\??\.(mandate|constraints)((?:\??\.[A-Za-z_$][\w$]*)*)/g;

describe('envelope read paths', () => {
  const env = fullEnvelope();

  it('every path in ENVELOPE_READS exists in the envelope', () => {
    for (const [name, path] of Object.entries(ENVELOPE_READS)) {
      expect(has(env, path), `${name}: ${path.join('.')}`).toBe(true);
    }
  });

  it('every .mandate./.constraints. chain in src names a path the envelope has', () => {
    const misses: string[] = [];
    for (const file of sources(SRC)) {
      const rel = relative(ROOT, file);
      if (rel === join('src', 'lib', 'aae.ts')) continue; // builds the envelope
      readFileSync(file, 'utf8').split('\n').forEach((line, i) => {
        const code = line.replace(/\/\/.*$/, '');
        for (const m of code.matchAll(CHAIN)) {
          const path = [m[1], ...m[2].split('.').map((s) => s.replace(/\?$/, '')).filter(Boolean)];
          // Drop a trailing method name such as `.includes` or `.some`.
          while (path.length > 1 && !has(env, path) && typeof (Array.prototype as any)[path[path.length - 1]] === 'function') {
            path.pop();
          }
          if (!has(env, path)) misses.push(`${rel}:${i + 1} ${path.join('.')}`);
        }
      });
    }
    expect(misses).toEqual([]);
  });

  it('the scan sees the reads it is meant to see', () => {
    // Guards the guard: the two paths read wrongly until 2026-12-21 are misses.
    expect(has(env, ['constraints', 'autonomousThreshold'])).toBe(false);
    expect(has(env, ['constraints', 'deniedActions'])).toBe(false);
    const hits = [...'aae?.constraints?.autonomousThreshold'.matchAll(CHAIN)];
    expect(hits.map((m) => m[2])).toEqual(['?.autonomousThreshold']);
  });
});
