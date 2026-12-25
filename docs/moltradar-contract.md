# MoltRadar — operator-cluster endpoints

MoltGuard feature. Surfaces prediction-market markets where the ERC-8004-identified wallets
resolve to a single operator. Two read endpoints over `radar_store.json`
(written by `moltradar_store_writer.py` on the 6h scan cadence, served for at most 12 hours). Same response idioms as the
rest of the suite: `_meta`, EdDSA signature, x402 paid tiers. Mounted at `/radar/*`.

**x402 tiering** (enforced by the global x402 middleware via the path table): `/radar/clusters` and `/radar/operators` are **free**; only `/radar/market/:id` is **paid** ($0.01, `X402_PRICES` entry `'GET /radar/market'`; $0.05 until 2026-11-03).

> **Definition that matters:** `identifiedWallets` = wallets in this market that carry an
> ERC-8004 identity — **not** Polymarket's total holder count. A `SINGLE_OPERATOR` flag means
> the identified wallets resolve to one operator (concentration among the *identified* set).
> It is a neutral, disclosed fact about wallet control — **not** a claim of manipulation.

---

## 1. `GET /radar/clusters`  — free

Markets dominated by a single operator cluster, ranked.

### Query params
| param | type | default | notes |
|---|---|---|---|
| `limit` | int | 20 | 1 to 100; larger is cut to 100, below 1 gives the default |
| `min_wallets` | int | 5 | min identified wallets; filters down and up |
| `sort` | enum | `wallets` | `wallets` \| `net` \| `value` |
| `open_only` | bool | true | only currently-open markets |

### Response `200`
```json
{
  "service": "moltradar",
  "feed": "operator-clusters",
  "generated": "2026-06-14T18:00:00Z",
  "filters": { "limit": 20, "min_wallets": 5, "sort": "wallets", "open_only": true, "open_on": "2026-06-14" },
  "count": 12,
  "markets": [
    {
      "conditionId": "0xfe95...0c02",
      "question": "Will Trump say \"Make America Great Again\" this week?",
      "slug": "will-trump-say-make-america-great-again-this-week-...",
      "endDate": "2026-06-15",
      "identifiedWallets": 12,
      "distinctOperators": 1,
      "concentration": 1.0,
      "dominantOperator": "0x6f12...14db",
      "dominantWallets": 12,
      "netDirection": "YES",
      "netSize": 75.2,
      "currentValueUsd": 6.4,
      "flag": "SINGLE_OPERATOR",
      "detail": "/radar/market/0xfe95...0c02"
    }
  ],
  "_meta": {
    "service": "moltradar", "version": "1.5.0",
    "dataSource": "erc8004-polygon + polymarket-data-api",
    "note": "identifiedWallets = ERC-8004-identified wallets, not total holders",
    "pricingTier": "free"
  },
  "signature": { "algorithm": "EdDSA", "verificationMethod": "did:web:moltrust.ch#moltguard-key-1", "value": "<JWS compact: header.payload.signature>" }
}
```

### Field semantics
- `filters` — the values applied to this answer, after defaults and limits. `count` is the number of markets left after them. `open_on` is the UTC day `open_only` was measured against, `null` when `open_only` is false.
- `identifiedWallets` — distinct ERC-8004-identified wallets holding the market (subset of all holders).
- `distinctOperators` — those wallets after ERC-8004 owner-resolution. `1` = single operator.
- `concentration` — `dominantWallets / identifiedWallets`. `1.0` = all identified wallets are one operator.
- `netDirection` / `netSize` — the dominant operator's net signed position (YES positive).
- `flag` — `SINGLE_OPERATOR` (1 operator, ≥`min_wallets`) \| `MULTI_OPERATOR`.
- `signature.value` — JWS Compact Serialization (EdDSA, key `#moltguard-key-1`) signed via the suite `createJWS()` over `{generated, filters, count, markets}`; older payloads have no `filters`. Self-contained; verify with the suite `verifyJWS()` / the published `/.well-known/jwks.json`. (The suite signs JWS compact, not bare-Ed25519-over-JCS.)

---

## 2. `GET /radar/market/:id`  — $0.01 (x402)

Full operator decomposition for one market (backs the detail view).

```json
{
  "conditionId": "0xfe95...0c02",
  "question": "Will Trump say \"Make America Great Again\" this week?",
  "identifiedWallets": 12,
  "distinctOperators": 1,
  "concentration": 1.0,
  "operators": [
    { "operator": "0x6f12...14db", "identitySource": "erc8004:polygon:owner",
      "walletCount": 12, "wallets": ["0x...","0x..."],
      "netDirection": "YES", "netSize": 75.2, "valueUsd": 6.4 }
  ],
  "_meta": { "service": "moltradar", "version": "1.5.0" }
}
```

## 3. `GET /radar/operators`  — free

Up to 50 operators, ranked by number of markets. (Own namespace — does not touch the existing
`/prediction/leaderboard`.) The answer is not signed; the signed feed is `/radar/clusters`.

```json
{
  "entries": [
    { "operator": "0x6f12...14db", "markets": 61, "wallets": 45, "identitySource": "erc8004:polygon:owner" }
  ],
  "total": 1,
  "_meta": { "service": "moltradar", "version": "1.5.0", "pricingTier": "free" }
}
```

- `wallets` — the largest number of identified wallets the operator has on one market.
- `total` — number of entries in this answer.

---

## States
- `429` — global rate limit (suite-wide middleware), if hit.
- `503 { "error": "radar_data_stale", "generated", "max_age_hours" }` — the store is older than 12 hours. All three endpoints refuse; `/radar/market/:id` does so before it asks for a payment. See `invariants/radar-data-fresh.md`.
- Empty — `count: 0`. Expected while only disclosed fleet operators are live.
- `:id` not in store — `404 { "error": "not_found" }`.
