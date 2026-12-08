"""Tests for scripts/redteam/gate.py: each rule fires, and normal changes stay silent.

Run: python3 -m unittest scripts/redteam/test_gate.py
"""
import contextlib
import io
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gate  # noqa: E402

SRC = """import { Hono } from 'hono';
const app = new Hono();

app.get('/api/x/:id', async (c) => {
  const id = c.req.param('id');
  return c.json({ verdict: 'allow', id });
});

export function helper() {
  return 1;
}
export default app;
"""
ROUTES = json.dumps({"routes": [{"methods": ["GET"], "path": "/api/x/:id", "location": "src/routes/x.ts:4"}]})
IN_ROUTE = "--- a/src/routes/x.ts\n+++ b/src/routes/x.ts\n@@ -6 +6 @@\n-  return c.json({ verdict: 'allow', id });\n+  return c.json({ verdict: 'deny', id });\n"
OUTSIDE = "--- a/src/routes/x.ts\n+++ b/src/routes/x.ts\n@@ -10 +10 @@\n-  return 1;\n+  return 2;\n"


def register(*ids):
    return json.dumps({"entries": [{"key": f"k{i}", "kind": "claim", "claim": i, "route": "GET /api/x/:id",
                                    "source": "comment"} for i in ids]})


def run(diff, changed_test="", log="", registers=None):
    store = {("BASE", gate.ROUTES): ROUTES, ("HEAD", gate.ROUTES): ROUTES,
             ("BASE", "src/routes/x.ts"): SRC, ("HEAD", "src/routes/x.ts"): SRC}
    for side, text in (registers or {"BASE": register("G001"), "HEAD": register("G001")}).items():
        if text is not None:
            store[(side, gate.REGISTER)] = text

    def git(*args):
        return {"diff": diff, "log": log}[args[0]]
    out = io.StringIO()
    with mock.patch.object(gate, "git", git), \
            mock.patch.object(gate, "show", lambda ref, p: store.get(("HEAD" if ref == "HEAD" else "BASE", p))), \
            mock.patch.object(gate, "redteam_texts_changed", lambda d: changed_test), \
            mock.patch.object(sys, "argv", ["gate", "--base", "BASE", "--skip-generated"]), \
            contextlib.redirect_stdout(out):
        rc = gate.main()
    return rc, out.getvalue()


class GateTest(unittest.TestCase):
    def test_route_change_without_test_is_red(self):
        rc, out = run(IN_ROUTE)
        self.assertEqual(rc, 1)
        self.assertIn("NO ATTACK TEST", out)

    def test_route_change_with_changed_test_naming_the_path_is_green(self):
        rc, out = run(IN_ROUTE, changed_test="await app.request('/api/x/0xabc')")
        self.assertEqual(rc, 0, out)

    def test_change_outside_any_route_is_silent(self):
        rc, out = run(OUTSIDE)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("route changed", out)

    def test_new_claim_without_test_is_red(self):
        rc, out = run(OUTSIDE, registers={"BASE": register("G001"), "HEAD": register("G001", "G002")})
        self.assertEqual(rc, 1)
        self.assertIn("claim G002", out)

    def test_new_claim_with_test_naming_it_is_green(self):
        rc, out = run(OUTSIDE, changed_test="it('G002: something', ...)",
                      registers={"BASE": register("G001"), "HEAD": register("G001", "G002")})
        self.assertEqual(rc, 0, out)

    def test_register_introduced_by_the_pr_is_bootstrap_but_routes_still_count(self):
        rc, out = run(OUTSIDE, registers={"BASE": None, "HEAD": register("G001")})
        self.assertEqual(rc, 0, out)
        self.assertIn("bootstrap", out)
        rc, out = run(IN_ROUTE, registers={"BASE": None, "HEAD": register("G001")})
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
