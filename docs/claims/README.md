# Claims register

Standing red-team path (ops REDTEAM-1). Same layout as in moltrust-api.

- `routes.json`: routes that give a verdict, take an x402 payment, sign or act
  on chain, with auth and `file:line`. `scripts/redteam/inventory.py`; `--check`
  fails when it is stale.
- `candidates.json`: sentences that read as a promise, from route comments,
  helpers the handler reaches, OpenAPI text and the public pages.
  `scripts/redteam/claims.py` (`--web ~/moltrust-web` adds moltguard.html).
- `register.json`: one entry per candidate, `claim` (id `Gnnn` with statement,
  attack and silence case) or `not_a_claim` (with a reason). `claims.py --check`
  fails on a candidate without an entry.

Attack tests live in `src/redteam/claims-*.test.ts` and run with `npm test`:
the app answers in-process through `app.request()`, outbound network refused
(`src/redteam/lab.ts`). `src/redteam/fallback.test.ts` checks that every GET
verdict route answers no milder when its upstreams fail.

When an attack succeeds against the code, it is reported through the private
ops channel, and the test is added with the change that addresses it.
