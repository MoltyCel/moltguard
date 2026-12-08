// Attack tests for G006: GET /api/graph/score/:fromDid/:toDid checks the DID
// form before it queries anything.
import { describe, it, expect, beforeEach, vi } from 'vitest';

vi.mock('../services/db.js', async () => (await import('./lab.js')).dbModule());

const lab = await import('./lab.js');
const app = await lab.loadApp();

beforeEach(() => {
  lab.resetStubs();
  lab.db.reset();
});

const graphQueries = () => lab.db.log.filter((q) => q.text.includes('graph_edges'));
const GOOD = 'did:web:a.example';

describe('G006: GET /api/graph/score/:fromDid/:toDid refuses what is not a DID', () => {
  const malformed = [
    'notadid',
    'did:web:',
    'did::example.com',
    'did:WEB:example.com',
    'did:web:exa mple.com',
    "did:web:a.example'--",
    'did:web:a.example;DROP',
    'did:web:' + 'a'.repeat(260),
    'did:web:%zz',
  ];
  for (const bad of malformed) {
    for (const side of ['fromDid', 'toDid'] as const) {
      it(`G006: GET /api/graph/score/:fromDid/:toDid with ${side} ${JSON.stringify(bad.slice(0, 30))} is 400 with no query`, async () => {
        const [a, b] = side === 'fromDid' ? [bad, GOOD] : [GOOD, bad];
        const res = await app.request(`/api/graph/score/${encodeURIComponent(a)}/${encodeURIComponent(b)}`);
        expect(res.status).toBe(400);
        expect((await res.json()).score).toBeUndefined();
        expect(graphQueries()).toEqual([]);
      });
    }
  }

  for (const [from, to] of [
    ['did:web:a.example', 'did:web:b.example'],
    ['did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK', 'did:base:0x' + '1'.repeat(40)],
    ['did:moltrust:00000000000000aa', 'did:web:example.com:user:alice'],
  ]) {
    it(`G006 silence: GET /api/graph/score/:fromDid/:toDid for ${from.slice(0, 16)}… → ${to.slice(0, 16)}… is 200, score null without edges`, async () => {
      const res = await app.request(`/api/graph/score/${from}/${to}`);
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body).toMatchObject({ from_did: from, to_did: to, score: null });
      expect(graphQueries().length).toBe(3);
    });
  }
});
