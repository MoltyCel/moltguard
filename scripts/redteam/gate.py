#!/usr/bin/env python3
"""CI gate of the standing red-team path (ops REDTEAM-1, criterion 5).

A pull request that changes a route of docs/claims/routes.json or a claim in
docs/claims/register.json brings an attack test with it. Otherwise this check
is red. Same rule as scripts/redteam/gate.py in moltrust-api.

"Changes a route": a changed line inside the route call (from the
<hono>.<method>( line to the next top-level statement) at the base or the
head of the PR. "Changes a claim": a claim entry whose key is in the register
at base and gone at head, or new at head.

"Brings an attack test": the PR changes a file under src/redteam/ that names
the route's path or the claim's id, or a commit in the PR carries the trailer
    Redteam-Test: src/redteam/claims-x.test.ts::<words of the test name>
naming an existing test (a test(...) or it(...) whose name contains those
words) that names the route or the claim.

Bootstrap: when the base has no docs/claims/register.json, this PR introduces
the register and the claim check starts with the next PR. Routes are checked
as usual. The generated files are checked too (inventory.py --check,
claims.py --check).

Usage (CI):  python3 scripts/redteam/gate.py --base origin/main
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import inventory as inv  # noqa: E402

ROUTES = "docs/claims/routes.json"
REGISTER = "docs/claims/register.json"
TESTDIR = "src/redteam/"
TRAILER = re.compile(r"^Redteam-Test:\s*(\S+?)::(.+?)\s*$", re.MULTILINE)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def show(ref: str, path: str) -> str | None:
    try:
        return git("show", f"{ref}:{path}")
    except subprocess.CalledProcessError:
        return None


def changed_lines(base: str) -> dict[str, tuple[set[int], set[int]]]:
    out: dict[str, tuple[set[int], set[int]]] = {}
    cur = None
    for line in git("diff", "-U0", f"{base}...HEAD").splitlines():
        if line.startswith("+++ "):
            cur = line[6:] if line.startswith("+++ b/") else None
            if cur:
                out.setdefault(cur, (set(), set()))
        elif line.startswith("--- a/"):
            cur = line[6:]
            out.setdefault(cur, (set(), set()))
        elif line.startswith("@@") and cur:
            m = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
            a, an, b, bn = int(m[1]), int(m[2] or 1), int(m[3]), int(m[4] or 1)
            out[cur][0].update(range(a, a + max(an, 1)))
            out[cur][1].update(range(b, b + max(bn, 1)))
    return out


def route_span(source: str, line: int) -> tuple[int, int]:
    src = inv.strip_comments(source)
    starts = [0] + [i + 1 for i, ch in enumerate(src) if ch == "\n"]
    at = starts[line - 1]
    nxt = inv.Functions.TOP.search(src, at + 1)
    end = nxt.start() if nxt else len(src)
    return line, inv.line_of(src, max(end - 1, at))


def touched_routes(base: str, diff) -> list[dict]:
    hits = {}
    for ref, idx in ((base, 0), ("HEAD", 1)):
        text = show(ref, ROUTES)
        if not text:
            continue
        for r in json.loads(text)["routes"]:
            rel, line = r["location"].rsplit(":", 1)
            if rel not in diff or not diff[rel][idx]:
                continue
            src = show(ref, rel)
            if src is None:
                continue
            lo, hi = route_span(src, int(line))
            if any(lo <= n <= hi for n in diff[rel][idx]):
                hits[(r["path"], tuple(r["methods"]))] = r
    return list(hits.values())


def touched_claims(base: str) -> list[dict] | None:
    base_text = show(base, REGISTER)
    if base_text is None:
        return None

    def keyed(text):
        return {e["key"]: e for e in json.loads(text)["entries"]} if text else {}
    old, new = keyed(base_text), keyed(show("HEAD", REGISTER))
    return [old.get(k) or new.get(k) for k in set(old) ^ set(new)
            if (old.get(k) or new.get(k)).get("kind") == "claim"]


def redteam_texts_changed(diff) -> str:
    return "\n".join((ROOT / f).read_text(encoding="utf-8") for f in diff
                     if f.startswith(TESTDIR) and f.endswith(".ts") and (ROOT / f).exists())


def trailer_tests(base: str) -> list[tuple[str, str]]:
    return TRAILER.findall(git("log", "--format=%B", f"{base}..HEAD"))


def test_text(path: str, words: str) -> str | None:
    f = ROOT / path
    if not path.startswith(TESTDIR) or not f.exists():
        return None
    src = f.read_text(encoding="utf-8")
    for m in re.finditer(r"\b(?:it|test)\(\s*(['\"`])(.+?)\1", src):
        if words in m.group(2):
            nxt = re.search(r"\n\s*(?:it|test)\(", src[m.end():])
            return src[m.start():m.end() + (nxt.start() if nxt else len(src))]
    return None


def path_pattern(path: str) -> re.Pattern:
    parts = [re.escape(p) if not p.startswith(":") else r"[^\s\"'`/]+" for p in path.strip("/").split("/")]
    return re.compile(r"/" + "/".join(parts) + r"(?![\w-])")


def covered(subject: str, pattern, changed_text: str, trailers) -> str | None:
    def names(text):
        return bool(pattern is not None and pattern.search(text)) or subject in text
    if changed_text and names(changed_text):
        return f"changed test under {TESTDIR}"
    for path, words in trailers:
        t = test_text(path, words)
        if t and names(t):
            return f"trailer {path}::{words}"
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="origin/main")
    ap.add_argument("--skip-generated", action="store_true")
    args = ap.parse_args()
    rc = 0
    if not args.skip_generated:
        for cmd in (["scripts/redteam/inventory.py", "--check"], ["scripts/redteam/claims.py", "--check"]):
            if subprocess.run([sys.executable, *cmd], cwd=ROOT).returncode != 0:
                print(f"gate: {' '.join(cmd)} failed")
                rc = 1
    diff = changed_lines(args.base)
    changed_text = redteam_texts_changed(diff)
    trailers = trailer_tests(args.base)
    missing = []
    for r in touched_routes(args.base, diff):
        label = f"{','.join(r['methods'])} {r['path']} ({r['location']})"
        how = covered(r["path"], path_pattern(r["path"]), changed_text, trailers)
        print(f"gate: route changed: {label} -> {how or 'NO ATTACK TEST'}")
        if not how:
            missing.append(label)
    claims = touched_claims(args.base)
    if claims is None:
        print(f"gate: {REGISTER} is introduced by this PR (bootstrap); the claim check starts with the next PR")
        claims = []
    for e in claims:
        label = f"claim {e['claim']} ({e['route']}, {e['source']})"
        how = covered(e["claim"], None, changed_text, trailers)
        print(f"gate: claim changed: {label} -> {how or 'NO ATTACK TEST'}")
        if not how:
            missing.append(label)
    if missing:
        print(f"\ngate: these changes need an attack test under {TESTDIR} that names the route path "
              "or claim id, or a commit trailer\n  Redteam-Test: src/redteam/claims-x.test.ts::<test name words>\n"
              "naming an existing one:")
        for m in missing:
            print(f"  - {m}")
        rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
