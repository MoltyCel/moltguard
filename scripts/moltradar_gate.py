#!/usr/bin/env python3
"""
Decides whether a new radar store may replace the live one.

  exit 0  publish
  exit 3  far fewer markets than the live store still has open: keep the live one.
          moltradar.service counts 3 as success, so this may only last while the live
          store is served at all (MAX_AGE_HOURS).
  exit 4  no markets: never published, the unit fails. An empty store would be served
          as a signed "there are no clusters".

Until 2026-12-23 the gate compared with all markets of the live store. Markets close, so
a store nobody replaced set a bar that no later run could reach.
"""
import datetime as dt, json, sys

MAX_AGE_HOURS = 12   # RADAR_MAX_AGE_HOURS in src/lib/radar-fresh.ts


def verdict(new, old, now):
    count = len(new["markets"])
    if count == 0:
        return 4, "EMPTY: the scan found no market"
    today = now.date().isoformat()
    still_open = sum(1 for m in old.get("markets", {}).values() if not m.get("endDate") or m["endDate"] >= today)
    try:
        age = (now - dt.datetime.fromisoformat(old["generated"].replace("Z", "+00:00"))).total_seconds() / 3600
    except (KeyError, ValueError, AttributeError, TypeError):
        age = float("inf")
    if age <= MAX_AGE_HOURS and still_open >= 10 and count < still_open / 2:
        return 3, f"DEGRADED: new={count} < 50% of the {still_open} open markets in the live store"
    return 0, f"{count} markets"


def load(path):
    try: return json.load(open(path))
    except (OSError, ValueError): return {}


if __name__ == "__main__":
    code, why = verdict(json.load(open(sys.argv[1])), load(sys.argv[2]), dt.datetime.now(dt.timezone.utc))
    print(f"{dt.datetime.now(dt.timezone.utc):%FT%TZ} {why}", file=sys.stderr if code else sys.stdout)
    sys.exit(code)
