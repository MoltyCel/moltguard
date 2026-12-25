"""
Polymarket Data API v2 reads for the MoltRadar refresh.

A read that fails raises. Until 2026-12-23 both scripts turned every failure into
"no value" or "no positions". Polymarket retired v1 on 2026-11-02 (410 Gone), every
wallet looked empty, and the refresh kept the last store for 51 days without an error.
"""
import concurrent.futures as cf, http.client, json, time, urllib.error, urllib.parse, urllib.request

BASE = "https://data-api.polymarket.com/v2"
TRIES = 4
MAX_FAILED = 0.05   # share of wallets that may fail before a run is given up
MAX_PAGES = 50


class SourceError(RuntimeError):
    pass


def read(path, **params):
    url = f"{BASE}/{path}?{urllib.parse.urlencode(params)}"
    problem = ""
    for attempt in range(TRIES):
        wait = 2 ** attempt
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            body = json.load(urllib.request.urlopen(req, timeout=15))
            if not isinstance(body, dict) or "data" not in body:
                raise SourceError(f"{path}: answer without data")
            return body
        except urllib.error.HTTPError as e:
            problem = f"HTTP {e.code}"
            if e.code != 429 and e.code < 500:
                break   # a retired or refused route does not come back within a run
            after = (e.headers or {}).get("Retry-After") or ""
            if after.isdigit():
                wait = min(int(after), 30)
        except (OSError, ValueError, http.client.HTTPException) as e:
            problem = type(e).__name__
        if attempt < TRIES - 1:
            time.sleep(wait)
    raise SourceError(f"{path}: {problem}")


def value(wallet):
    """Portfolio value in USDC; 0 for a wallet without positions."""
    return float(read("value", user=wallet)["data"]["value"] or 0)


def positions(wallet):
    """All open positions of at least one share, every page."""
    query = {"user": wallet, "status": "OPEN", "filter_type": "TOKENS", "filter_amount": 1}
    rows, page = [], {"limit": 500}
    for _ in range(MAX_PAGES):
        body = read("positions", **query, **page)
        rows += body["data"] or []
        cursor = (body.get("pagination") or {}).get("next_cursor")
        if not cursor:
            return rows
        page = {"cursor": cursor}
    raise SourceError(f"positions: more than {MAX_PAGES} pages")


def for_each(fn, wallets):
    """[(wallet, fn(wallet))] in order. Raises when more than MAX_FAILED of the reads fail."""
    def one(w):
        try: return w, fn(w), None
        except SourceError as e: return w, None, str(e)
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        got = list(ex.map(one, wallets))
    failed = [e for _, _, e in got if e]
    if len(failed) > MAX_FAILED * len(got):
        raise SourceError(f"{len(failed)} of {len(got)} wallets could not be read, first: {failed[0]}")
    return [(w, r) for w, r, e in got if not e]
