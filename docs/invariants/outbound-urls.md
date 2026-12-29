# Invariant: a value in the URL of an outgoing call is encoded

Since 2026-12-23. A value that comes from a request, or from the answer of
another service, is put into the URL of an outgoing call in one of two ways:

- in the path with `pathSegment()` (`src/lib/outbound-url.ts`). It encodes one
  segment and throws for an empty one, `.` and `..`. `encodeURIComponent()`
  leaves those as they are, and the URL parser then drops the segment before
  them.
- behind the `?` with `encodeURIComponent()`.

A value that has a known form is checked against it first. The market id of
`/api/market/check` and `/api/market/check-free` is the numeric id of the
Polymarket Gamma API (`ID_PARAM_ROUTES`). Owner and repository of a GitHub URL
come from `githubRepo()` (`src/services/skillFetch.ts`), which reads the parsed
URL. The domain of a brand becomes the host of a URL only after `hostName()`
(`src/services/brand-proof.ts`) has taken it for a plain host name.

A host that a caller names is reached through `guardedGetOnce()`
(`src/services/skillFetch.ts`): every address of the name has to be public, the
connection goes to the address that was checked, and a redirect is not followed.

The test `src/invariants/outbound-urls.test.ts` type-checks `src/` and looks at
every string that is built from parts and starts like a URL, or is handed to
`fetch()`, `guardedGet()` or `new URL()`. Each part must be fixed text (its type
is a literal), a value of `CONFIG`, or one of the two calls above. Exceptions
stand in the test with their reason, and an exception that matches nothing fails.

The test does not see a URL that is built in one function and handed to another
as a plain string without starting like a URL, nor one that is put together with
`join()` or `replace()`. `URL.searchParams.set()` encodes by itself and needs no
exception.

## Origin

ops FIX-ASVS-9 (OWASP ASVS 5.0, V1.2.2), found on 2026-12-21. A market id with
an encoded `?` or `/` changed the request that went to Polymarket, and the
license and agent card lookups of a skill audit read owner and repository from
the raw text of the URL.
