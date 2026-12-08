#!/usr/bin/env python3
"""Claim candidates of the standing red-team path (ops REDTEAM-1, criterion 2).

For every route in docs/claims/routes.json, collects the sentences that read
as a promise about what the route enforces, from:

  comment    comments inside the route call and the comment block above it
  helper     comments in the functions the handler reaches (depth 2), keyed by
             their file location, with the list of routes that reach them
  openapi    description/summary strings of the path in src/routes/openapi.ts
  page       public/*.html (and moltrust-web/moltguard.html with --web)
             sentences next to the path

Writes docs/claims/candidates.json. docs/claims/register.json holds one entry
per candidate key: kind "claim" (with an id in "claims") or "not_a_claim"
(with a reason). --check fails on a candidate without an entry.

Usage:
  python3 scripts/redteam/claims.py [--web ~/moltrust-web]
  python3 scripts/redteam/claims.py --check [--web ...]
  python3 scripts/redteam/claims.py --unregistered [--web ...]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inventory as inv  # noqa: E402

ROOT = inv.ROOT
CLAIMS_DIR = ROOT / "docs" / "claims"
ROUTES = CLAIMS_DIR / "routes.json"
CANDIDATES = CLAIMS_DIR / "candidates.json"
REGISTER = CLAIMS_DIR / "register.json"
HELPER_DEPTH = 2
WEB_SOURCES = {"page-web"}

PROMISE = re.compile(
    r"\b(verif\w*|validat\w*|valid|requires?|required|only|must|never|cannot|can't|"
    r"signed|signs?|signature|authenticat\w*|authori[sz]\w*|admin\w*|owner\w*|"
    r"revok\w*|proof|checks?|checked|reject\w*|refus\w*|den(y|ies|ied)|guarantee\w*|"
    r"tamper\w*|chain|budget|cap|limit\w*|rate.limit\w*|sybil|collusion|replay|"
    r"nonce|expir\w*|fail.closed|fail.open|withheld|anchored|on-chain|onchain|"
    r"independent\w*|trustless|immutable|binding|bound|paid|pay|price\w*|free|"
    r"settle\w*|discount\w*)\b",
    re.IGNORECASE,
)
SENTENCE_SPLIT = re.compile(r"(?<=[.!?;:])\s+(?=[A-Z`\"'(])|\n\s*\n|\n\s*[-*•]\s+")


def _norm(text: str) -> str:
    return " ".join(text.split())


def _sentences(text: str) -> list[str]:
    out = []
    for part in SENTENCE_SPLIT.split(text or ""):
        s = _norm(part).strip("-*•/ ")
        if len(s) >= 12 and PROMISE.search(s):
            out.append(s)
    return out


def _key(route_key: str, source: str, wording: str) -> str:
    return hashlib.sha256(f"{route_key}\x00{source}\x00{_norm(wording).lower()}".encode()).hexdigest()[:16]


def _route_key(r: dict) -> str:
    return ",".join(r["methods"]) + " " + r["path"]


def comment_blocks(raw: str, start: int, end: int) -> list[tuple[int, str]]:
    """Comment text between start and end: the characters strip_comments blanked."""
    stripped = inv.strip_comments(raw)
    blocks, cur, cur_at = [], [], None
    for i in range(start, min(end, len(raw))):
        if raw[i] != stripped[i]:
            if cur_at is None:
                cur_at = i
            cur.append(raw[i])
        elif raw[i].isspace() and cur:
            cur.append(" ")
        elif not raw[i].isspace() and cur:
            blocks.append((cur_at, "".join(cur)))
            cur, cur_at = [], None
    if cur:
        blocks.append((cur_at, "".join(cur)))
    out = []
    for at, text in blocks:
        text = re.sub(r"/\*+|\*+/|//+|^\s*\*\s?", " ", text)
        text = re.sub(r"\s\*\s", " ", text)
        out.append((inv.line_of(raw, at), text))
    return out


def leading_comment_start(raw: str, at: int) -> int:
    """Start of the comment block directly above the line at offset at."""
    lines = raw[:at].split("\n")[:-1]
    keep = 0
    for line in reversed(lines):
        s = line.strip()
        if s.startswith(("//", "*", "/*")) or s.endswith("*/"):
            keep += 1
        else:
            break
    return len("\n".join(lines[:len(lines) - keep])) + (1 if keep and len(lines) > keep else 0)


def route_candidates(routes: list[dict]) -> list[dict]:
    out = []
    for r in routes:
        rel, line = r["location"].rsplit(":", 1)
        path = ROOT / rel
        raw = path.read_text(encoding="utf-8")
        starts = [0] + [i + 1 for i, ch in enumerate(raw) if ch == "\n"]
        at = starts[int(line) - 1]
        src = inv.strip_comments(raw)
        open_at = src.find("(", at)
        nxt = inv.Functions.TOP.search(src, at + 1)
        end = min(inv.matching(src, open_at) + 1, nxt.start() if nxt else len(src))
        begin = leading_comment_start(raw, at)
        for ln, text in comment_blocks(raw, begin, end):
            for s in _sentences(text):
                out.append(dict(route=_route_key(r), source="comment", location=f"{rel}:{ln}", wording=s))
    return out


def helper_candidates(routes: list[dict]) -> list[dict]:
    fns = inv.Functions()
    by_loc: dict[tuple[str, str], dict] = {}
    for r in routes:
        rel, line = r["location"].rsplit(":", 1)
        path = ROOT / rel
        src, _, _ = fns.load(path)
        starts = [0] + [i + 1 for i, ch in enumerate(src) if ch == "\n"]
        at = starts[int(line) - 1]
        nxt = inv.Functions.TOP.search(src, at + 1)
        span = src[at:nxt.start() if nxt else len(src)]
        seen: set = set()
        frontier = [(path, span)]
        for _ in range(HELPER_DEPTH):
            nxt_frontier = []
            for fpath, text in frontier:
                _, bodies, imps = fns.load(fpath)
                for name in sorted(set(re.findall(r"\b(\w+)\s*\(", text))):
                    if name in bodies:
                        target, exported = fpath, name
                    elif name in imps:
                        target, exported = imps[name]
                    else:
                        continue
                    if (target, exported) in seen:
                        continue
                    seen.add((target, exported))
                    tsrc, tbodies, _ = fns.load(target)
                    if exported not in tbodies:
                        continue
                    body = tbodies[exported]
                    nxt_frontier.append((target, body))
                    raw = target.read_text(encoding="utf-8")
                    b_at = tsrc.find(body)
                    begin = leading_comment_start(raw, b_at)
                    trel = target.relative_to(ROOT).as_posix()
                    for ln, text in comment_blocks(raw, begin, b_at + len(body)):
                        for s in _sentences(text):
                            k = (f"{trel}:{ln}", _norm(s).lower())
                            e = by_loc.setdefault(k, dict(route=f"helper {trel}:{exported}", source="helper",
                                                          location=f"{trel}:{ln}", wording=s, routes=[]))
                            if _route_key(r) not in e["routes"]:
                                e["routes"].append(_route_key(r))
            frontier = nxt_frontier
    out = []
    for e in by_loc.values():
        e["routes"].sort()
        out.append(e)
    return out


def _path_regex(path: str) -> re.Pattern:
    parts = [re.escape(p) if not p.startswith(":") else r"[^\s'\"/]+" for p in path.strip("/").split("/")]
    return re.compile(r"(?:/guard)?/" + "/".join(parts) + r"(?![\w-])")


def openapi_candidates(routes: list[dict]) -> list[dict]:
    path = ROOT / "src" / "routes" / "openapi.ts"
    if not path.exists():
        return []
    raw = path.read_text(encoding="utf-8")
    out = []
    for r in routes:
        oa = re.sub(r":(\w+)", r"{\1}", r["path"])
        for m in re.finditer(re.escape(f"'{oa}'") + "|" + re.escape(f'"{oa}"'), raw):
            seg = raw[m.end():m.end() + 4000]
            nxt = re.search(r"\n\s{2,6}['\"]/", seg)
            seg = seg[:nxt.start()] if nxt else seg
            for d in re.finditer(r"(?:description|summary)\s*:\s*(['\"`])(.+?)(?<!\\)\1", seg, re.S):
                for s in _sentences(d.group(2)):
                    out.append(dict(route=_route_key(r), source="openapi",
                                    location=f"src/routes/openapi.ts:{inv.line_of(raw, m.end() + d.start())}",
                                    wording=s))
    return out


_TAG = re.compile(r"<[^>]+>")
_BLOCKS = re.compile(r"<(style|script)\b.*?</\1>", re.S | re.I)


def page_candidates(routes: list[dict], files: list[Path], source: str, base: Path) -> list[dict]:
    out = []
    for f in files:
        if not f.exists():
            continue
        text = _norm(_TAG.sub(" ", _BLOCKS.sub(" ", f.read_text(encoding="utf-8", errors="replace"))))
        sents = SENTENCE_SPLIT.split(text)
        for r in routes:
            rx = _path_regex(r["path"])
            for i, s in enumerate(sents):
                if not rx.search(s):
                    continue
                for t in sents[max(0, i - 1):i + 2]:
                    for w in _sentences(t):
                        out.append(dict(route=_route_key(r), source=source,
                                        location=f"{f.relative_to(base).as_posix()}", wording=w))
    return out


def build(web: Path | None) -> list[dict]:
    routes = json.loads(ROUTES.read_text(encoding="utf-8"))["routes"]
    cands = route_candidates(routes) + helper_candidates(routes) + openapi_candidates(routes)
    cands += page_candidates(routes, sorted((ROOT / "public").glob("*.html")), "page", ROOT)
    if web:
        cands += page_candidates(routes, [web / "moltguard.html"], "page-web", web.parent)
    uniq = {}
    for c in cands:
        c["key"] = _key(c["route"], c["source"], c["wording"])
        uniq.setdefault(c["key"], c)
    return sorted(uniq.values(), key=lambda c: (c["route"], c["source"], c["location"], c["wording"]))


def render(cands: list[dict], web: bool) -> str:
    return json.dumps({"generated_by": "scripts/redteam/claims.py", "web_sources_included": web,
                       "count": len(cands), "candidates": cands}, indent=2, ensure_ascii=False) + "\n"


def load_register() -> dict[str, dict]:
    if not REGISTER.exists():
        return {}
    return {e["key"]: e for e in json.loads(REGISTER.read_text(encoding="utf-8"))["entries"]}


def unregistered(cands: list[dict]) -> list[dict]:
    reg = load_register()
    return [c for c in cands if c["key"] not in reg]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--web", type=Path)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--unregistered", action="store_true")
    args = ap.parse_args()
    web = args.web.expanduser() if args.web else None
    cands = build(web)
    if args.unregistered:
        for c in unregistered(cands):
            print(json.dumps(c, ensure_ascii=False))
        return 0
    if args.check:
        missing = [c for c in unregistered(cands) if web or c["source"] not in WEB_SOURCES]
        if missing:
            sys.stderr.write(f"{len(missing)} claim candidate(s) without an entry in docs/claims/register.json:\n")
            for c in missing[:40]:
                sys.stderr.write(f"  {c['key']} {c['route']} [{c['source']}] {c['location']}: {c['wording'][:120]}\n")
            return 1
        return 0
    CANDIDATES.write_text(render(cands, web is not None), encoding="utf-8")
    print(f"{len(cands)} candidates written to {CANDIDATES.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
