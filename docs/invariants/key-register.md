# Invariant: every key is in the register, and no weak JWT secret starts

Since 2026-12-23. `config/key_purposes.json` lists each key and credential
MoltGuard reads. The rules for them are in `docs/key-management.md`.

`src/invariants/key-register.test.ts` compares the register with the code under
`src/` and `scripts/`. It fails when

1. the code reads a key variable that is not listed, or from a file that is not
   listed for it,
2. an entry names a file that no longer reads the variable,
3. a file makes a signature or a MAC and no entry names it under `signs_in`,
4. an entry lacks its algorithm, storage, limits of use or rotation,
5. the register contains something that looks like a value,
6. a variable has neither the date it was set (`rotation.set_on`) nor a reason
   for having none (`rotation.undated`), or the date is not a day in the past.
   Entries whose rotation another register sets are exempt.

moltrust-api computes the due dates from the deployed copy of this file every
day (`scripts/key_purposes_check.py` there, invariant `c-schluessel-nach-zweck`).
It reports a key from 30 days before the date, and a register it cannot read.

A key variable is recognised by its name (`KEY`, `SECRET`, `TOKEN`, `PASSWORD`,
`HASH`, `AUTH` and similar). A key under a name without any of these words is
found only when the file signs with it. `AWS_ACCESS_KEY_ID` and
`AWS_SECRET_ACCESS_KEY` are read by the AWS library, so they are listed without
a file.

`src/invariants/jwt-secret-start.test.ts` starts the real entrypoint. With a
`JWT_SECRET` under 32 bytes the process exits with code 1 before it listens;
with 32 bytes it answers. 32 bytes is the minimum RFC 7518 section 3.2 sets for
HS256. The check measures length, not randomness.

To add a key, add its entry in the same pull request as the code that reads it.

## Origin

ops FIX-ASVS-12, from the ASVS 5.0 self-assessment of 2026-12-21 (V11.1.1,
V11.1.2). MoltGuard's keys were in no register, and a five-character
`JWT_SECRET` was accepted. Point 6: ops MG-SCHLUESSELFRIST-1223, 2026-12-24. The
register named an interval and no date, so nobody was reminded.
