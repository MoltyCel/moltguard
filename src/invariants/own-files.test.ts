// Enforces docs/invariants/own-files.md: MoltGuard reads and writes files in its
// own directory. Of /home the service on the server sees nothing else.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { readSources } from './verdict-revocation.js';

const HOME = mkdtempSync(join(tmpdir(), 'own-files-'));
const OWN = join(HOME, 'moltguard');
const API = join(HOME, 'moltstack');
mkdirSync(join(OWN, 'data'), { recursive: true });
mkdirSync(join(API, 'data'), { recursive: true });
afterAll(() => {
  vi.restoreAllMocks();
  rmSync(HOME, { recursive: true, force: true });
});

vi.spyOn(process, 'cwd').mockReturnValue(OWN);
const { default: events } = await import('../routes/events.js');

const scan = (last_scan: string) => JSON.stringify({
  last_scan, total_events_scanned: 2, anomaly_count: 1, multi_outcome_count: 0, events: [{ slug: 'e' }],
});

describe('GET /events/feed', () => {
  it('does not depend on a file in the directory of moltrust-api', async () => {
    writeFileSync(join(API, 'data', 'moltguard_events.json'), scan('2026-12-24T18:30:00+00:00'));
    expect((await events.request('/events/feed')).status).toBe(404);
  });

  it('answers from data/ of MoltGuard', async () => {
    writeFileSync(join(OWN, 'data', 'moltguard_events.json'), scan('2026-12-25T00:30:00+00:00'));
    const res = await events.request('/events/feed');
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ last_scan: '2026-12-25T00:30:00+00:00', events: [{ slug: 'e' }] });
  });
});

/** Ways a source can name a place outside MoltGuard's directory. */
const OUTSIDE: [string, RegExp][] = [
  ['a parent of the working directory', /process\.cwd\(\)\s*,\s*['"`]\.\.|process\.cwd\(\)\s*\+\s*['"`]\/?\.\./],
  ['the home directory', /\bhomedir\(|process\.env\.HOME\b|process\.env\[['"]HOME['"]\]/],
  ['a path below /home', /['"`]\/home\//],
];
/** secretsFile.ts asks for the home directory only when MOLTRUST_SECRETS_FILE is not set. */
const ALLOWED = ['src/secretsFile.ts: the home directory'];

const outside = (sources: Map<string, string>) => [...sources]
  .flatMap(([file, code]) => OUTSIDE.filter(([, re]) => re.test(code)).map(([what]) => `${file}: ${what}`));

describe('no source names a place outside', () => {
  it('in all of src/', () => {
    const sources = readSources(join(__dirname, '..', '..'));
    expect(sources.size).toBeGreaterThan(50);
    expect(outside(sources)).toEqual(ALLOWED);
  });

  it.each([
    [`join(process.cwd(), '..', 'moltstack', 'data', 'x.json')`],
    ['process.cwd() + "/../moltstack/x.json"'],
    [`join(homedir(), '.aws', 'config')`],
    ['`${process.env.HOME}/x`'],
    [`readFileSync('/home/moltstack/x')`],
  ])('finds %s', (code) => {
    expect(outside(new Map([['src/x.ts', code]]))).toHaveLength(1);
  });

  it('silence: data/ of the working directory is fine', () => {
    expect(outside(new Map([['src/x.ts', `join(process.cwd(), 'data', 'trust-proofs')`]]))).toEqual([]);
  });
});
