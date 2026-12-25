# Invariant: the text of an unexpected error goes to the log, the caller gets an id

Since 2026-12-23. An error that a route did not anticipate is written for us. A
database error names tables and columns, and an RPC error of viem carries the
URL it called, where a provider puts its key. `src/lib/internal-error.ts` is the
one path for it:

- `internalError(c, where, err)` answers 500 with
  `{"error": "internal_error", "id": "err_<16 hex>"}`.
- `logInternal(where, err)` writes the error on one line under that id and
  returns the id, for answers that are not a 500 (a payment that could not be
  settled, a signature that could not be checked). Their text is fixed and ends
  in `Reference: err_...`.

The logged line keeps scheme and host of a URL and drops the rest.
`grep err_<id>` in the journal finds the whole error.

The test `src/invariants/internal-errors.test.ts` parses every file under `src/`
and follows the caught error in each catch block, `.catch(...)` callback and
`onError`. The error may

1. be passed to `console.*`, `logInternal`, `internalError`,
2. be asked for its class, `name`, `code`, `status` or `field`,
3. be thrown on,
4. be quoted inside `if (e instanceof X)`, where `X` is an error class of this
   repository: that text was written for the caller.

Anything else fails the test. Two reviewed exceptions stand in the test with
their reason, and an exception that no longer matches anything fails too.

What it does not see: an error text that a function returns in a result object
of a library, and an error that reaches a variable by another way than a catch.

## Origin

ops FIX-ASVS-13, ASVS 5.0.0 V16.5.1, found on 2026-12-21. On the state
before the fix (`2c14358`) the test reports 20 places: 13 answers with status
500, six other answers (holder binding twice, x402 settlement, facilitator,
receipt read, skill anchor), and one text that only reached the log. The
reproduction is `src/routes/internal-error.test.ts`.
