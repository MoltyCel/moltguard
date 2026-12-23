// Invariant (docs/invariants/stored-address.md): the address of a caller is cut
// to its network in the same expression that reads it, or never leaves memory.
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it, expect } from 'vitest';

const ROOT = join(import.meta.dirname, '..');
// The one place that reads the headers and the socket.
const SOURCE = 'middleware/clientIp.ts';

const READS = /\bgetClientIp\(|\bgetConnInfo\(|['"`](?:x-real-ip|x-forwarded-for|cf-connecting-ip)['"`]/gi;
// The first two return a network, the third a key of the in-memory login limit.
const CUTS = /\b(anonymizeIp|networkOf|clientKey)\(\s*$/;

// Reviewed. An entry that matches nothing any more fails below.
const REVIEWED: Record<string, string> = {
  'middleware/rateLimit.ts': 'key of an in-memory limit, dropped when its window ends',
  'routes/skill.ts': 'key of the in-memory audit limit',
  'routes/hackathon.ts': 'key of the in-memory registration limit',
};

function findings(file: string, text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(READS)) {
    const before = text.slice(0, m.index);
    const row = before.split('\n').length;
    const line = text.split('\n')[row - 1].trim();
    if (line.startsWith('//') || line.startsWith('*')) continue;
    if (m[0] === 'getClientIp(' && CUTS.test(before)) continue;
    out.push(`${file}:${row}: ${line}`);
  }
  return out;
}

const all = (readdirSync(ROOT, { recursive: true }) as string[])
  .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts') && f !== SOURCE)
  .flatMap((f) => findings(f, readFileSync(join(ROOT, f), 'utf8')));

describe('the address of a caller', () => {
  it('is cut where it is read, outside the reviewed files', () => {
    expect(all.filter((f) => !(f.split(':')[0] in REVIEWED))).toEqual([]);
  });

  it('is still read in every reviewed file', () => {
    expect(Object.keys(REVIEWED).filter((f) => !all.some((x) => x.startsWith(`${f}:`)))).toEqual([]);
  });

  it('is found when it is read uncut, and passes when it is cut', () => {
    expect(findings('a.ts', 'const ip = getClientIp(c);')).toHaveLength(1);
    expect(findings('a.ts', "const ip = c.req.header('X-Real-IP');")).toHaveLength(1);
    expect(findings('a.ts', 'const ip = getConnInfo(c).remote.address;')).toHaveLength(1);
    expect(findings('a.ts', 'const ip = anonymizeIp(getClientIp(c));')).toEqual([]);
    expect(findings('a.ts', '// getClientIp(c) reads the headers')).toEqual([]);
  });
});
