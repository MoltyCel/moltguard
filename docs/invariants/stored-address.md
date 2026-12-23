# Invariant: the address of a caller is stored as its network

Since 2026-12-23. MoltGuard writes the /24 of an IPv4 caller and the /64 of an
IPv6 caller to `request_log`, never the address. `src/lib/ip-anon.ts` does the
cut. It follows `app/ip_anon.py` in moltrust-api, which writes the same column:
one network is one string in both services, and an IPv4-mapped IPv6 address
counts as the IPv4 address it carries.

Two tests hold this:

- `src/middleware/requestLogger.test.ts` sends one request per spelling through
  the middleware and reads the value that goes to the database.
- `src/invariants/stored-address.test.ts` reads every file under `src/`. A call
  of `getClientIp` has to stand directly inside `anonymizeIp`, `networkOf` or
  `clientKey`. Files that keep the address in memory for a rate limit are listed
  in the test with their reason, and an entry that matches nothing fails too.

What it does not see: an address that arrives in a request body or in the user
agent, and a reviewed file that starts to store what it reads.

The stored rows are checked by `c-ip-anonymized-per-network` in moltrust-api
once a day.

## Origin

ops FIX-MOLTGUARD-IPV6-1223. `requestLogger.ts` cut only what contained a dot,
so an IPv6 address would have gone to `request_log` in full. None had: a count
over the whole table on 2026-12-23 found no full address. Local calls were
written as `127.0.0.0`; they are now `127.0.0.1`, as in moltrust-api.
