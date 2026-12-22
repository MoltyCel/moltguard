// Enforces docs/invariants/aae-amount-bands.md: every envelope MoltGuard builds
// with resolveAAE() is evaluated by the installed @moltrust/aae into the amount
// band its own limits name, and package.json does not allow an @moltrust/aae
// below 1.1.1, the first version that reads autonomousThreshold.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { evaluate } from '@moltrust/aae';

vi.mock('../services/db.js', () => ({ default: { connect: vi.fn() } }));
vi.mock('../services/credential.js', () => ({ createJWS: vi.fn(async () => 'jws') }));

const { resolveAAE } = await import('../lib/aae.js');

const ROOT = join(__dirname, '..', '..');

// Small deterministic generator (mulberry32), so a failure is reproducible.
function rng(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

type Band = 'auto' | 'stepup' | 'human';

function expected(env: any, amount: number): Band {
  const l = env.constraints.limits;
  const humanAbove = env.constraints.obligations?.requireHumanApprovalAbove;
  if (humanAbove !== undefined && amount > humanAbove) return 'human';
  if (amount > l.approvalThreshold) return 'human';
  if (amount > l.autonomousThreshold) return 'stepup';
  return 'auto';
}

function got(r: any): string {
  if (!r.allowed) return `deny:${r.reason}`;
  if (r.requiresHumanApproval) return 'human';
  if (r.requiresStepUp) return 'stepup';
  return 'auto';
}

describe('aae amount bands', () => {
  it('package.json requires @moltrust/aae >= 1.1.1', () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
    const range: string = pkg.dependencies['@moltrust/aae'];
    const m = /^[\^~]?(\d+)\.(\d+)\.(\d+)$/.exec(range);
    expect(m, `unexpected range ${range}`).not.toBeNull();
    const [maj, min, pat] = m!.slice(1).map(Number);
    expect(maj > 1 || (maj === 1 && (min > 1 || (min === 1 && pat >= 1))),
           `@moltrust/aae ${range} allows a version that ignores autonomousThreshold`).toBe(true);
  });

  it('every envelope from resolveAAE() lands in the band its limits name', () => {
    const base = resolveAAE('did:web:moltrust.ch', 'did:moltrust:bands0001', undefined) as any;
    const b = base.constraints.limits;
    const next = rng(20261221);
    const pick = (max: number) => Math.floor(next() * (max + 1));
    const failures: string[] = [];
    let cases = 0;

    for (let i = 0; i < 300; i++) {
      const limits: Record<string, number> = {};
      if (i > 0) {
        limits.autonomousThreshold = pick(b.autonomousThreshold);
        limits.stepUpThreshold = pick(b.stepUpThreshold);
        limits.approvalThreshold = pick(b.approvalThreshold);
      }
      const env = resolveAAE('did:web:moltrust.ch', 'did:moltrust:bands0001',
                             { constraints: { limits } } as any) as any;
      const l = env.constraints.limits;
      const amounts = new Set([0, l.autonomousThreshold, l.autonomousThreshold + 1,
                               l.stepUpThreshold, l.stepUpThreshold + 1,
                               l.approvalThreshold, l.approvalThreshold + 1,
                               pick(b.approvalThreshold * 2)]);
      for (const amount of amounts) {
        cases++;
        const want = expected(env, amount);
        const have = got(evaluate(env, { action: 'transfer', amount }));
        if (want !== have) failures.push(`${JSON.stringify(l)} amount=${amount} want=${want} got=${have}`);
      }
    }
    expect(cases).toBeGreaterThan(1500);
    expect(failures.slice(0, 20)).toEqual([]);
  });
});
