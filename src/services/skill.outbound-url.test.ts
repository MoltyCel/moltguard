// The GitHub lookups of a skill audit ask about the repository the SKILL.md came
// from. Owner and repo are read from the parsed URL, never from its raw text.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('./db.js', () => ({ query: vi.fn(async () => ({ rows: [] })) }));

import { auditSkill, fetchSkillMd } from './skill.js';
import { setSkillTransport, type SkillTransport } from './skillFetch.js';

// No license in the frontmatter, so the audit asks GitHub for a LICENSE file.
const SKILL = '---\nname: s\ndescription: d\n---\n\n# s\n';
let called: URL[] = [];
let prev: SkillTransport | null = null;

beforeEach(() => {
  called = [];
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    called.push(new URL(url));
    return new Response('{}', { status: 404 });
  }));
});
afterEach(() => {
  vi.unstubAllGlobals();
  if (prev) setSkillTransport(prev);
  prev = null;
});

const github = () => called.filter((u) => u.hostname === 'api.github.com');

describe('auditSkill', () => {
  it.each([
    'https://github.com/o/r',
    'https://github.com/o/r.git',
    'https://github.com/o/r/tree/main/sub',
    'https://github.com/o/r?tab=readme',
    'https://github.com/o/r#readme',
    'https://github.com/o/x/../r',
  ])('%s: every lookup is under /repos/o/r/contents/', async (url) => {
    const { findings } = await auditSkill(SKILL, url, 'claude_skill');
    // six license names, two agent card paths
    expect(github()).toHaveLength(8);
    for (const u of github()) {
      expect(u.pathname).toMatch(/^\/repos\/o\/r\/contents\/[^?#]+$/);
      expect(u.search + u.hash).toBe('');
    }
    expect(findings.find((f) => f.category === 'a2a_discovery_scan')?.description).toContain('in o/r');
  });

  it('a raw file URL: license lookup only', async () => {
    await auditSkill(SKILL, 'https://raw.githubusercontent.com/o/r/main/SKILL.md', 'claude_skill');
    expect(github().map((u) => u.pathname.replace(/[^/]+$/, ''))).toEqual(Array(6).fill('/repos/o/r/contents/'));
  });

  it.each([
    'https://github.com/o/r%2Fs',
    'https://github.com/o/...git',
    'https://github.com/o/.git',
    'https://github.com/o%3Fx/r',
    'https://github.com/o',
  ])('%s names no repository: no lookup', async (url) => {
    await auditSkill(SKILL, url, 'claude_skill');
    expect(github().map(String)).toEqual([]);
  });
});

describe('fetchSkillMd', () => {
  it.each(['https://github.com/o/...git', 'https://github.com/o/r%2Fs', 'https://github.com/o/.git'])('%s: 400, nothing fetched', async (url) => {
    const sent: string[] = [];
    prev = setSkillTransport({
      resolve: async () => [{ address: '185.199.108.133', family: 4 }],
      send: async (u) => { sent.push(u.href); return { status: 200, location: null, body: SKILL }; },
    });
    const err = await fetchSkillMd(url).catch((e) => e);
    expect(sent).toEqual([]);
    expect(err).toMatchObject({ status: 400, code: 'invalid_url' });
  });
});
