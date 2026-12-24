# Invariant: MoltGuard's files are in its own directory

Since 2026-12-24. The service runs under an account of its own, and of `/home` it
sees its own directory only. A file elsewhere does not exist for it, even if it
is there.

- Data another program prepares for MoltGuard goes into `data/`:
  `data/radar_store.json` from `scripts/moltradar-cron.sh`,
  `data/moltguard_events.json` from `agents/moltguard.py scan-events` in
  moltrust-api. Both are in `.gitignore`. Without that, moltrust-api's hourly
  check of the checkouts reports them as changes made by hand.
- No source names a parent of the working directory, the home directory or a path
  below `/home`. `src/secretsFile.ts` is the one exception: it asks for the home
  directory only when `MOLTRUST_SECRETS_FILE` is not set, and on the server it is
  set.
- In its directory the service can write to `data/trust-proofs` only.

The test `src/invariants/own-files.test.ts` searches the sources and asks
`GET /events/feed` with a file in either place. It does not follow a path that
comes from an environment variable (`RADAR_STORE`, `MOLTRUST_JWKS_PATH`) or is put
together from parts. That the feed answers on the server and is fresh is checked
there every hour, by moltrust-api.

## Origin

ops FIX-MOLTGUARD-KONTO-1223. After the switch to the account on 2026-12-24 at
21:17 UTC, `GET /events/feed` answered 404 "Events scan has not run yet": the
scan writes to the directory of moltrust-api, which the service no longer sees.
