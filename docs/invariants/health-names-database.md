# Invariant: /health says whether the database answers

Since 2026-12-24. The deploy asks `GET /health` after every restart and rolls
back when the answer is not good. Until then the route said `ok` without asking
the database, so a deploy that cut MoltGuard off from it counted as successful.

- `database` is `connected` when a `SELECT 1` succeeded, otherwise
  `unavailable`. It is always present.
- The status code is 200 and `status` is `ok` in both cases. They say that the
  process answers, and the public status page reads the code.
- The answer comes after two seconds at the latest, also when the database
  accepts the query and never replies. The deploy probe waits five.
- One such query is open at a time, however many callers ask. The route is
  public and has no rate limit.
- Losing an idle database connection does not end the process.

The test `src/invariants/health-names-database.test.ts` runs the real route and
the real pool against a stand-in database that is stopped, or stays silent.

The deploy script is in moltrust-api (`ops/deploy/deploy.sh`). It treats a
missing `database` field like an unreachable database. An hourly check on the
server (`c-health-names-database`) reads the field from the running service.

## Origin

ops DEFEKT-HEALTH-OHNE-DB-1223.
