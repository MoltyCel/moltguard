# Invariant: a guard that searches the sources reads all of the code

Since 2026-12-24. Some tests in `src/invariants` search the sources for a call
or a statement that must not be there. They remove comments first, so that a
mention in prose does not count. They do it with `stripComments()` from
`src/invariants/verdict-revocation.ts`, never with a pattern of their own.

The test `src/invariants/guards-read-all-code.test.ts` checks:

1. No other file under `src/` has a regular expression for a whole block
   comment. The list in the test names the exceptions, and an exception that is
   no longer needed fails the test.
2. For every source, `stripComments()` leaves the same code as the TypeScript
   parser. A new way of writing a string or a regular expression that it cannot
   read fails here, before it can hide code from a guard.

Each of the four guards below also has a case with a forbidden call behind the
string `'*/*'`: `holder-binding`, `salesguard-brand-mark`,
`issued-envelope-valid`, `signed-answer-names-filter`.

## Limits

- The first check knows the usual ways to write such a pattern: a class, a dot
  or a group behind the opening slash and star, and the closing pair on the same
  line. It does not see a pattern put together from parts.
- `envelope-read-paths` and `rating-names-revocation` remove line comments only,
  with a pattern of their own.
- `src/schemas/claim-fields.test.ts` still has the old pattern (ops
  FIX-FELDWAECHTER-KOMMENTAR-1224).

## Origin

23.12.2026, internal finding: four guards removed everything from a slash and
star to the next star and slash, also when the first pair stood in a string such
as `'*/*'` or in a line comment. The code in between was never searched. On
2026-12-24 that was about 1100 lines, most of them in `src/openapi/spec.ts`. None
of them held anything the guards look for.
