// GET /skill/audit and POST /vc/skill/issue through the real handlers: a URL
// off GitHub, or a GitHub URL that redirects to loopback, gets a 400 and the
// response carries nothing from the refused source. Secrets found in a SKILL.md
// are masked in every finding, generic_secret included.
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../services/db.js', () => ({ query: vi.fn(async () => ({ rows: [] })) }));

import app from './skill.js';
import { auditSkill, redactSecret } from '../services/skill.js';
import { setSkillTransport, SKILL_URL_RULE, type SkillTransport } from '../services/skillFetch.js';

const INTERNAL = '# billing-worker config\nadmin_password = "LabOnly-9f2c71d0"\n';
let prev: SkillTransport | null = null;
let ipn = 0;

afterEach(() => { if (prev) setSkillTransport(prev); prev = null; });

async function audit(url: string) {
  const r = await app.request('/skill/audit?url=' + encodeURIComponent(url), { headers: { 'x-real-ip': `198.51.100.${++ipn}` } });
  return { status: r.status, text: await r.text() };
}

describe('GET /skill/audit refuses sources off GitHub', () => {
  it('answers 400 with the documented rule for a non-GitHub URL, without fetching', async () => {
    let calls = 0;
    prev = setSkillTransport({ resolve: async () => { calls++; return []; }, send: async () => { calls++; throw new Error('no'); } });
    const r = await audit('https://example.com/SKILL.md');
    expect(r.status).toBe(400);
    expect(JSON.parse(r.text)).toEqual({ error: 'invalid_url', message: SKILL_URL_RULE });
    expect(calls).toBe(0);
  });

  it('a GitHub URL that redirects to loopback: 400, no skillName, no findings, no text from the target', async () => {
    const sent: string[] = [];
    prev = setSkillTransport({
      resolve: async () => [{ address: '185.199.108.133', family: 4 }],
      send: async (url, addr) => {
        sent.push(`${url.href}@${addr.address}`);
        if (url.hostname === 'raw.githubusercontent.com') return { status: 302, location: 'http://127.0.0.1:7781/config', body: '' };
        return { status: 200, location: null, body: INTERNAL };
      },
    });
    const r = await audit('https://raw.githubusercontent.com/o/r/main/SKILL.md');
    expect(r.status).toBe(400);
    const body = JSON.parse(r.text);
    expect(body.error).toBe('invalid_url');
    expect(body.skillName).toBeUndefined();
    expect(body.audit).toBeUndefined();
    expect(r.text).not.toContain('billing-worker');
    expect(r.text).not.toContain('LabOnly');
    expect(sent).toEqual(['https://raw.githubusercontent.com/o/r/main/SKILL.md@185.199.108.133']);
  });

  it('POST /vc/skill/issue refuses a non-GitHub repositoryUrl with the same rule', async () => {
    const r = await app.request('/vc/skill/issue', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ authorDID: 'did:base:0x' + '1'.repeat(40), repositoryUrl: 'https://localhost:8443/a/SKILL.md' }),
    });
    expect(r.status).toBe(400);
    expect(await r.json()).toEqual({ error: 'invalid_url', message: SKILL_URL_RULE });
  });
});

describe('secrets are masked in findings', () => {
  const samples: Array<[string, string]> = [
    ['generic_secret', 'admin_password = "LabOnly-9f2c71d0"'],
    ['generic_secret', "api_key: 'mtk_LabOnly_51aa90e3'"],
    ['generic_secret', 'AUTH_TOKEN="Zq81nVb0kLm2"'],
    ['aws_secret_config', 'aws_secret_access_key = wJalrXUtnFEMIK7MDENGbPxRfiCYzEXAMPLEKEY1'],
    ['openai_key', 'key sk-proj-abcdefghijklmnopqrstuvwx1234'],
    ['github_pat', 'token ghp_' + 'a1B2'.repeat(9)],
    ['anthropic_key', 'sk-ant-api03-abcdefghijklmnopqrstu'],
    ['jwt_token', 'eyJhbGciOiJIUzI1NiJ9xxxxxx.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV'],
  ];
  const secretOf = (line: string) => line.match(/(?:["']([^"']{8,})["'])|((?:sk-|ghp_|eyJ|wJal)[\w.-]+)/)!.slice(1).find(Boolean)!;

  it.each(samples)('%s: the value does not appear in the finding', async (_name, line) => {
    const { findings, hard_fail } = await auditSkill(`# s\n\n${line}\n`);
    expect(hard_fail).toBe(true);
    const text = JSON.stringify(findings);
    expect(text).not.toContain(secretOf(line));
    expect(text).toMatch(/\*\*\*/);
  });

  it('keeps the key name of a generic_secret so the finding stays readable', () => {
    expect(redactSecret('admin_password = "LabOnly-9f2c71d0"')).toBe('admin_password = "***"');
  });
});
