# Invariant: plain HTTP to moltrust-api stays on 127.0.0.1

Since 2026-12-23. MoltGuard and moltrust-api run on one host. MoltGuard asks
the API to charge a receipt quota, to check a mandate and for trust scores.
These calls are plain HTTP. Some carry a caller's API key or the internal token
that marks a call as already paid.

- MoltGuard listens on 127.0.0.1 only.
- The address of moltrust-api is written in `src/lib/internal-api.ts` and
  nowhere else.
- `MOLCHECK_UPSTREAM_URL` and `EVIDENCE_CHARGE_URL` can replace it. The value
  has to be an `http` address on 127.0.0.1 or an `https` address. With anything
  else the service does not start.
- `localhost` is read as 127.0.0.1. The name may resolve to `::1`, where
  moltrust-api does not listen.
- The internal token is attached in `src/services/molcheck.ts` only.

The test `src/invariants/internal-loopback.test.ts` starts the real entry point
and reads the bound address from the socket. It runs the real callers with a
recording `fetch`, and it searches `src/` for a second copy of the address, a
second listener and a second place that attaches the token.

The test cannot see the host. moltrust-api checks there once a day which
addresses the ports listen on (`c-internal-ports-loopback`).

## Origin

ops FIX-ASVS-11, from the ASVS 5.0 review of 2026-12-21 (V12.3.3, V13.2.1).
