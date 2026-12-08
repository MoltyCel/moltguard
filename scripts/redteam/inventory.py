#!/usr/bin/env python3
"""Route inventory of the standing red-team path (ops REDTEAM-1, criterion 1).

Lists every Hono route of src/index.ts that gives a verdict, takes a payment,
signs something or acts on chain, with method, path, public yes/no, the auth
that guards it and file:line of the handler. Writes docs/claims/routes.json.

Static reading, no import: the app starts a server and fails closed on missing
secrets at import time, and the inventory must run in CI without either.

How each column is decided:
  path      prefix from app.route(prefix, module) in src/index.ts plus the path
            literal of the module's <hono>.<method>('...') call.
  auth      app.use('<prefix>*', authMiddleware) in index.ts, or a middleware
            argument / call in the handler span named in AUTH. "x402" when the
            payment middleware prices the route (src/middleware/x402-prices.ts).
  public    no auth other than x402 and rate limits.
  sinks     signature / onchain / payment, found in the handler span or in a
            function it reaches (static call graph over src/, depth 3).
  verdict   response keys or path words that read as a decision.

Usage:
  python3 scripts/redteam/inventory.py           # write docs/claims/routes.json
  python3 scripts/redteam/inventory.py --check   # fail if the file is stale
  python3 scripts/redteam/inventory.py --all     # list every route, stdout
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
OUT = ROOT / "docs" / "claims" / "routes.json"
METHODS = ("get", "post", "put", "patch", "delete", "all")

AUTH = re.compile(r"\b(authMiddleware|verifyJWT|requireAuth\w*|requireAdmin\w*|isAdmin\w*|"
                  r"timingSafeEqual|ADMIN_\w*KEY|x-api-key|X-API-Key|verifyApiKey\w*|"
                  r"internalAuth\w*|verifySignature\w*|verifyWebhook\w*)\b")
SIGNATURE = re.compile(r"(?<![\w.])(sign|signJWT|signMessage|signTypedData|issueCredential\w*|"
                       r"issue\w*Credential|signVerdict\w*|signReceipt\w*)\s*\(")
ONCHAIN = re.compile(r"\b(sendTransaction|writeContract|sendRawTransaction|signTransaction|"
                     r"deployContract|anchor\w*)\s*\(")
PAYMENT = re.compile(r"\b(settle\w*|payout\w*|refund\w*|transfer\w*|grantCredits\w*|"
                     r"deductCredits\w*|chargeCredits\w*)\s*\(")
VERDICT_KEYS = re.compile(r"\b(verdict|decision|allow(?:ed)?|approved|valid|verified|trusted|"
                          r"trust_?score|trustScore|score|risk(?:_?level|Level)?|grade|"
                          r"is_?sybil|isSybil|safe|blocked|flagged|recommendation|integrity)\s*:")
VERDICT_PATH = re.compile(r"(score|verify|check|scan|integrity|gate|evaluate|risk|sybil|trust|"
                          r"issue|molcheck|attest)", re.I)


def strip_comments(src: str) -> str:
    """Blank out comments and keep offsets, so line numbers stay true."""
    out, i, n = list(src), 0, len(src)
    quote = None
    while i < n:
        ch = src[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "'\"`":
            quote = ch
        elif src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
            continue
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue
        i += 1
    return "".join(out)


def matching(src: str, open_at: int) -> int:
    """Index of the bracket closing the one at open_at (strings skipped)."""
    pairs = {"(": ")", "{": "}", "[": "]"}
    stack, i, quote = [], open_at, None
    while i < len(src):
        ch = src[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
        elif ch in pairs:
            stack.append(pairs[ch])
        elif stack and ch == stack[-1]:
            stack.pop()
            if not stack:
                return i
        i += 1
    return len(src) - 1


def line_of(src: str, idx: int) -> int:
    return src.count("\n", 0, idx) + 1


def resolve_import(from_file: Path, spec: str) -> Path | None:
    if not spec.startswith("."):
        return None
    base = (from_file.parent / spec).resolve()
    for cand in (base.with_suffix(".ts"), Path(str(base).removesuffix(".js") + ".ts"), base / "index.ts"):
        if cand.exists():
            return cand
    return None


IMPORT = re.compile(r"import\s+(?:(\w+)\s*,?\s*)?(?:\{([^}]*)\})?\s*from\s*['\"]([^'\"]+)['\"]")


def imports(path: Path, src: str) -> dict[str, tuple[Path, str]]:
    """local name -> (file, exported name or 'default')."""
    out = {}
    for m in IMPORT.finditer(src):
        target = resolve_import(path, m.group(3))
        if not target:
            continue
        if m.group(1):
            out[m.group(1)] = (target, "default")
        for part in (m.group(2) or "").split(","):
            part = part.strip().removeprefix("type ").strip()
            if not part:
                continue
            name, _, alias = part.partition(" as ")
            out[(alias or name).strip()] = (target, name.strip())
    return out


class Functions:
    """Top-level function bodies per file, for the static call graph."""
    DEF = re.compile(r"^(?:export\s+)?(?:async\s+)?function\s+(\w+)|"
                     r"^(?:export\s+)?const\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*(?::[^=\n]+)?=>",
                     re.M)
    TOP = re.compile(r"^(?:export\s|async\s|function\s|const\s|let\s|class\s|interface\s|type\s|app\.|\w+\.(?:get|post|put|patch|delete|use|route)\()",
                     re.M)

    def __init__(self):
        self.cache: dict[Path, tuple[str, dict[str, str], dict]] = {}

    def load(self, path: Path):
        """A body runs from its definition to the next top-level statement.

        Bracket matching over TypeScript breaks on regex literals and nested
        template strings; a top-level boundary does not, and route modules and
        services declare their functions at column 0."""
        if path not in self.cache:
            src = strip_comments(path.read_text(encoding="utf-8"))
            starts = [m.start() for m in self.TOP.finditer(src)] + [len(src)]
            bodies = {}
            for m in self.DEF.finditer(src):
                name = m.group(1) or m.group(2)
                end = next(s for s in starts if s > m.start())
                bodies[name] = src[m.start():end]
            self.cache[path] = (src, bodies, imports(path, src))
        return self.cache[path]

    def reach(self, path: Path, text: str, depth: int = 3, seen=None) -> str:
        """text plus the bodies of every function it calls, depth levels deep."""
        seen = seen if seen is not None else set()
        if depth == 0:
            return ""
        _, bodies, imps = self.load(path)
        out = []
        for name in sorted(set(re.findall(r"\b(\w+)\s*\(", text))):
            if name in bodies and (path, name) not in seen:
                seen.add((path, name))
                out.append(bodies[name])
                out.append(self.reach(path, bodies[name], depth - 1, seen))
            elif name in imps:
                target, exported = imps[name]
                if (target, exported) in seen:
                    continue
                seen.add((target, exported))
                _, tbodies, _ = self.load(target)
                if exported in tbodies:
                    out.append(tbodies[exported])
                    out.append(self.reach(target, tbodies[exported], depth - 1, seen))
        return "\n".join(out)


def mounts(index: Path) -> tuple[list[tuple[str, Path, str]], list[str]]:
    src = strip_comments(index.read_text(encoding="utf-8"))
    imps = imports(index, src)
    out = []
    for m in re.finditer(r"app\.route\(\s*['\"]([^'\"]*)['\"]\s*,\s*(\w+)\s*\)", src):
        prefix, name = m.group(1), m.group(2)
        if name in imps:
            out.append((prefix.rstrip("/"), *imps[name]))
    guarded = [m.group(1).rstrip("*").rstrip("/") for m in
               re.finditer(r"app\.use\(\s*['\"]([^'\"]+)['\"]\s*,\s*authMiddleware", src)]
    return out, guarded


def hono_vars(src: str, exported: str) -> list[str]:
    """Hono instance names in a route module that the export refers to."""
    names = re.findall(r"(?:export\s+)?const\s+(\w+)\s*=\s*new\s+Hono", src)
    if exported == "default":
        m = re.search(r"export\s+default\s+(\w+)", src)
        return [m.group(1)] if m else names
    return [exported] if exported in names else []


def price_table() -> dict[str, float]:
    src = (SRC / "middleware" / "x402-prices.ts").read_text(encoding="utf-8")
    body = src[src.find("X402_PRICES"):]
    body = body[:body.find("};")]
    return {m.group(1): float(m.group(2)) for m in
            re.finditer(r"'((?:GET|POST|PUT|PATCH|DELETE) [^']+)'\s*:\s*([0-9.]+)", body)}


def priced(method: str, path: str, prices: dict[str, float]) -> float | None:
    for key, price in prices.items():
        km, kp = key.split(" ", 1)
        if km == method and (path == kp or path.startswith(kp + "/")):
            return price
    return None


def routes(all_routes: bool = False) -> list[dict]:
    fns = Functions()
    mount_list, guarded = mounts(SRC / "index.ts")
    prices = price_table()
    out = []
    for prefix, file, exported in mount_list:
        src, _, _ = fns.load(file)
        for var in hono_vars(src, exported):
            for m in re.finditer(rf"\b{var}\.({'|'.join(METHODS)})\(\s*(['\"`])([^'\"`]+)\2", src):
                method = m.group(1).upper()
                path = (prefix + m.group(3)) or "/"
                open_at = src.find("(", m.start() + len(var))
                end = next(x.start() for x in Functions.TOP.finditer(src, m.end()))  \
                    if Functions.TOP.search(src, m.end()) else len(src)
                span = src[open_at:min(matching(src, open_at) + 1, end)]
                reached = span + "\n" + fns.reach(file, span)
                rel = file.relative_to(ROOT).as_posix()
                auth = sorted(set(AUTH.findall(span)))
                if any(path == g or path.startswith(g + "/") for g in guarded if g):
                    auth = sorted(set(auth) | {"authMiddleware"})
                price = priced(method if method != "ALL" else "GET", path, prices)
                sinks = []
                if SIGNATURE.search(reached):
                    sinks.append("signature")
                if ONCHAIN.search(reached):
                    sinks.append("onchain")
                if PAYMENT.search(reached) or price is not None:
                    sinks.append("payment")
                verdict = bool(VERDICT_KEYS.search(span)) or bool(VERDICT_PATH.search(path))
                row = {
                    "methods": [method],
                    "path": path,
                    "handler": f"{var}.{m.group(1)}",
                    "location": f"{rel}:{line_of(src, m.start())}",
                    "public": not auth,
                    "auth": auth + ([f"x402 {price} USDC"] if price is not None else []),
                    "rate_limited": "rateLimit" in span,
                    "sinks": sinks,
                    "verdict": verdict,
                }
                if all_routes or sinks or verdict:
                    out.append(row)
    out.sort(key=lambda r: (r["path"], r["methods"]))
    return out


def without_lines(rows):
    return [{k: (v.rsplit(":", 1)[0] if k == "location" else v) for k, v in r.items()} for r in rows]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--all", action="store_true")
    args = ap.parse_args()
    rows = routes(all_routes=args.all)
    if args.all:
        json.dump(rows, sys.stdout, indent=2)
        print()
        return 0
    doc = {"repo": "MoltyCel/moltguard", "generator": "scripts/redteam/inventory.py",
           "count": len(rows), "routes": rows}
    if args.check:
        if not OUT.exists():
            print(f"{OUT.relative_to(ROOT)} missing")
            return 1
        old = json.loads(OUT.read_text(encoding="utf-8"))
        if without_lines(old["routes"]) != without_lines(rows):
            print(f"{OUT.relative_to(ROOT)} is stale: run python3 scripts/redteam/inventory.py")
            return 1
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(rows)} routes -> {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
