# Invariant: one client gets three hackathon keys per hour

`POST /hackathon/register` issues a key without a login, to any e-mail address.
`src/routes/hackathon.ts` limits it to three requests per client and hour. The
client is the address from `src/middleware/clientIp.ts`: a forwarding header
counts only when the peer is a trusted proxy, and an IPv6 /64 is one client.

The limit is the same rule as for the harness login (`harness-login.md`), with
its own counter in the memory of the one MoltGuard process. A restart clears it.
A request counts before its body is read, so a malformed one counts too.

The test `src/invariants/hackathon-register-limit.test.ts` sends the requests
through the real route. It also fails when a file other than `clientIp.ts` reads
`X-Real-IP`, `X-Forwarded-For` or `CF-Connecting-IP`.

What it does not see: a header name that is put together at run time, and a
client that holds many networks.

## Origin

ops FIX-ASVS-2 (ASVS V2.3.2). The route read `X-Real-IP` itself, without asking
who sent it. In production nginx overwrites the header, so the limit held there;
a caller that reaches the service another way had a fresh limit per request.
