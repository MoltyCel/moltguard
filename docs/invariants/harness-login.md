# Invariant: the harness password cannot be guessed without limit

Since 2026-12-23. `POST /internal/auth/login` checks one shared operator
password. `src/middleware/auth.ts` holds these limits:

| limit | value | counted per |
|---|---|---|
| failed logins | 5, then 429 for 15 minutes | client address from `clientIp.ts`; an IPv6 /64 is one client |
| failed logins | 100 in 15 minutes, then 429 until the window ends | all addresses together |
| token lifetime | 24 hours | token; one without a numeric `exp` is refused |

An attempt is counted before the password is checked, so requests sent at the
same time do not get extra guesses. A successful login resets the count of its
address. During a lock the right password is refused as well. Malformed bodies
count as failed logins.

The limit over all addresses covers guessing from many addresses. While it is
reached, the operator cannot log in either; tokens already issued keep working.

The counters are in the memory of the one MoltGuard process. A restart clears
them.

`/internal/*` stays reachable through the reverse proxy: the operator page runs
in a browser and calls the API from there. A loopback-only rule would switch it
off.

The test `src/invariants/harness-login.test.ts` checks the limits through the
real handler. It also fails when a second place compares a password or signs an
internal token, or when the token check no longer comes before the harness
routes.
