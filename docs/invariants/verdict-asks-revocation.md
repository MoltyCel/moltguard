# Invariant: whoever judges somebody asks whether that DID is revoked

Since 2026-12-23. A credential, an authorization or a stored record keeps its
signature and its expiry when the DID behind it is revoked. A route that calls
such a statement valid, verified or authorized therefore asks the registry for
the revocation before it answers. A revoked DID makes the answer negative and
names the revocation. When the registry cannot be read there is no verdict:
503, with `valid`, `verified` or `authorized` set to null.

Every route of MoltGuard stands in one of two tables below, so a new route
cannot be added without saying whether it judges somebody:

1. **Routes that judge**: the answer says whether a statement by or about a
   foreign author, issuer or holder is good.
2. **Routes that judge nobody**, with the reason.

Every place that reads such a statement stands in the third table, **Calls**:
each `verifyJWS(`, each SQL read of `credentials`, `skill_credentials`,
`resellers` or `products`, and each call of a function whose row there says
`reader`.

The check is `src/invariants/verdict-revocation.ts`. It follows the calls from
each route through the functions of this service and reports

- a route without a row, a row without a route, and a route whose path it
  cannot read;
- an `asks` route that does not await the lookup before its last answer,
  directly or in a function it calls;
- a `registry` route that does not reach the function named in `via`, or
  whose function asks no moltrust-api route that knows the revocation;
- a `disabled` route without the `OFF` switch as its first statement;
- a call site without a row, and an `asks` call site that answers before the
  lookup;
- a route listed as judging nobody that answers with `verified`, `valid` or
  `authorized`, or that reaches a call site with a verdict.

It runs in CI (`src/invariants/verdict-asks-revocation.test.ts`) and once a day
in the selftest on the server (`src/scripts/check_verdict_revocation.ts`, called
by `c-guard-verdict-asks-revocation` in moltrust-api). Behaviour is tested in
`src/routes/credential.revoked-subject.test.ts`,
`src/routes/skill.revoked-author.test.ts` and
`src/routes/salesguard.revoked-reseller.test.ts`.

## Limits

The check reads code and cannot tell whether a reason is true. That is for the
review of the change that adds the row. It follows named functions, not
functions passed around as values. A score or a rating is not a verdict in the
sense of this file.

## Origin

23.12.2026, external report: `POST /api/credential/verify` answered
`valid: true` for a credential whose subject DID had been revoked. The route
checked MoltGuard's signature and the expiry. `POST /credentials/verify` in
moltrust-api already refuses in this case, with the same field
`subject_revoked`.

The first version of this file covered `verifyJWS(`, `getVCByHash(` and
`getVCsByAuthor(`. A route that read its statement in another way was not seen.
Extended the same day (ops WIDERRUF-WAECHTER-MG-1223) to every route and every
statement table. `GET /salesguard/reseller/verify/{reseller_did}` turned out to
be such a route; it asks now.

## Adding a route or a call

Add the row in the same change. `via` names the call that asks the registry
(`asks`), the function that asks moltrust-api (`registry`), or the route file
with the switch (`disabled` under Calls). Use `exempt` when the statement is
MoltGuard's own or the answer is no verdict; the reason says which.

## Routes that judge

Paths are those in the route file, without the prefix from `src/index.ts`.

| file | route | rule | via | reason |
|---|---|---|---|---|
| src/routes/credential.ts | POST /api/credential/verify | asks | revocationOf( | validity of a credential; asks for its subject |
| src/routes/skill.ts | GET /skill/verify/:skillHash | asks | revocationOf( | validity of a skill credential; asks for the author |
| src/routes/salesguard.ts | GET /salesguard/reseller/verify/:reseller_did | asks | revocationOf( | whether a reseller is authorized; asks for the reseller. The brand's DID is a did:web that MoltGuard assigns and the registry does not hold |
| src/routes/aae.ts | GET /envelope | asks | didRevoked( | hands out the envelope of a credential for its holder |
| src/routes/challenge.ts | POST /verify-binding | asks | revocationOf( | whether the caller holds the key of a DID; see holder-binding-before-signing.md |
| src/routes/agent.ts | GET /api/agent/detail/:address | registry | resolveByAgentId( | `moltrust.verified` is the answer of /identity/verify |
| src/routes/agent.ts | GET /api/agent/score/:address | registry | resolveByAgentId( | the bonus for a verified DID follows /identity/verify |
| src/routes/agent.ts | GET /api/agent/score-free/:address | registry | resolveByAgentId( | the bonus for a verified DID follows /identity/verify |
| src/routes/credential.ts | POST /api/credential/issue | registry | resolveByAgentId( | signs the same score |
| src/routes/skill.ts | GET /skill/audit | registry | getEcosystemTrustScore( | score of the author from /skill/trust-score, which gives none for a revoked DID |
| src/routes/molcheck.ts | POST /api/molcheck/check | registry | runMolCheck( | the verdict on the mandate is that of /enforce/check |
| src/routes/governance.ts | POST /governance/validate-capabilities | disabled | - | switched off on 2026-10-05; needs the lookup before it is switched on again |
| src/routes/shopping.ts | POST /shopping/verify | disabled | - | switched off on 2026-10-05; needs the lookup before it is switched on again |
| src/routes/travel.ts | POST /travel/verify | disabled | - | switched off on 2026-10-05; needs the lookup before it is switched on again |
| src/routes/aae.ts | GET /evaluate | exempt | - | reads `authorization_envelope`, a column nothing writes, so it finds no envelope to judge; needs the lookup once it reads one |
| src/routes/salesguard.ts | GET /salesguard/verify/:product_id | exempt | - | about a brand. Its DID is a did:web that MoltGuard assigns and the registry does not hold; what ends the verdict is the end of its domain proof, see salesguard-brand-mark.md |
| src/routes/transparency.ts | GET /transparency/verify/:hash | exempt | - | the proofs are MoltGuard's own, written by the harness |

## Routes that judge nobody

| file | routes | reason |
|---|---|---|
| src/routes/aae.ts | GET /info | static text |
| src/routes/aae.ts | POST /evaluate | evaluates the envelope in the request body; says nothing about who issued it |
| src/routes/action.ts | POST /api/action/check, GET /api/action/stats, GET /api/action/events/:did | compares an action with earlier ones of the session; events and counts |
| src/routes/agent.ts | GET /api/agent/sample | static sample |
| src/routes/challenge.ts | GET /challenge, POST /register-key | nonce and key change of the caller's own DID; see holder-binding-before-signing.md |
| src/routes/events.ts | GET /events/feed | market events |
| src/routes/flags.ts | GET /api/flags, GET /api/flags/track-record, GET /api/flags/:flagId, POST /api/flags/record | flags on markets |
| src/routes/graph.ts | GET /api/graph/score/:fromDid/:toDid, GET /api/graph/neighbours/:did, GET /api/graph/stats | weighted average of recorded interactions; no statement by an author or issuer |
| src/routes/hackathon.ts | POST /hackathon/register, GET /hackathon/stats | temporary API keys |
| src/routes/harness.ts | POST /internal/auth/login, GET /internal/harness/verticals, POST /internal/harness/run, POST /internal/harness/grade, POST /internal/harness/generate-case, POST /internal/harness/publish-proof, GET /internal/harness/proofs | internal test harness; its proofs are MoltGuard's own |
| src/routes/health.ts | GET /, GET /health, GET /moltrust/gate-stats, GET /api/info | state of the service |
| src/routes/market.ts | GET /api/market/sample, GET /api/market/check/:marketId, GET /api/market/feed, GET /api/market/check-free/:marketId | anomalies of a market |
| src/routes/openapi.ts | GET /openapi.json, ALL /mcp | static documents |
| src/routes/prediction.ts | POST /wallet-link, POST /issue | act on the caller's own wallet and DID; see holder-binding-before-signing.md |
| src/routes/prediction.ts | GET /wallet/:address, GET /integrity/:market_id, GET /leaderboard | track record of wallets on markets |
| src/routes/radar.ts | GET /clusters, GET /market/:id, GET /operators, GET /embed.js, GET /widget | positions of wallets on markets |
| src/routes/salesguard.ts | POST /salesguard/brand/register, POST /salesguard/brand/domain/challenge, POST /salesguard/brand/domain/verify, POST /salesguard/product/register, POST /salesguard/reseller/authorize | the brand's own entries, behind its API key |
| src/routes/shopping.ts | GET /shopping/schema, GET /shopping/receipt/:id, GET /shopping/info | static documents and stored receipts |
| src/routes/shopping.ts | POST /vc/buyer-agent/issue | issues to the caller's own DID after holder binding |
| src/routes/skill.ts | GET /skill/info, GET /skill/schema, GET /audit/checks, GET /audit/version | static documents |
| src/routes/skill.ts | POST /vc/skill/issue | issues to the caller's own DID after holder binding |
| src/routes/skill.ts | GET /skill/vet-free/:skillHash | result of the checks on the bytes of a file; names no author |
| src/routes/skill.ts | GET /skill/verify/did/:did | lists the stored credentials of a DID and gives no verdict on them |
| src/routes/skill.ts | GET /skill/anchor/:skillHash | anchor transaction of a hash |
| src/routes/sybil.ts | GET /api/sybil/scan/:address | on-chain funding pattern of an address |
| src/routes/transparency.ts | GET /transparency/latest, GET /transparency/history | MoltGuard's own proofs |
| src/routes/travel.ts | GET /travel/schema, GET /travel/receipt/:id, GET /travel/trip/:tripId, GET /travel/info | static documents and stored receipts |
| src/routes/travel.ts | POST /vc/travel-agent/issue | issues to the caller's own DID after holder binding |
| src/routes/wallet.ts | POST /api/wallet/attest, GET /api/wallet/attest/:did | USDC balance of a wallet, written by the DID itself after holder binding |
| src/routes/webhooks.ts | POST /api/webhooks/aeoess | takes signed events and answers with a receipt |

## Calls

`where` is the route, or the name of the function that holds the call.

| file | where | call | rule | via | reason |
|---|---|---|---|---|---|
| src/routes/credential.ts | POST /api/credential/verify | verifyJWS( | asks | revocationOf( | subject from the signed payload: `sub`, or `credentialSubject.id` |
| src/routes/skill.ts | GET /skill/verify/:skillHash | getVCByHash( | asks | revocationOf( | subject is the author of the skill |
| src/services/salesguard.ts | verifyReseller | getResellerAuthorizations( | asks | revocationOf( | subject is the reseller |
| src/services/envelope-lookup.ts | findCredential | FROM credentials | asks | didRevoked( | the lookup sits in `lookupEnvelope`, the only caller; see `envelope-lookup-bound.md` |
| src/services/envelope-lookup.ts | findSkillCredential | FROM skill_credentials | asks | didRevoked( | the lookup sits in `lookupEnvelope`, the only caller; see `envelope-lookup-bound.md` |
| src/services/envelope-lookup.ts | findSkillCredential | verifyJWS( | asks | didRevoked( | the lookup sits in `lookupEnvelope`, the only caller; see `envelope-lookup-bound.md` |
| src/services/skill.ts | getVCByHash | FROM skill_credentials | reader | - | returns the row; every caller has its own row |
| src/services/skill.ts | getVCsByAuthor | FROM skill_credentials | reader | - | returns the rows; every caller has its own row |
| src/services/skill.ts | credentialExistsForHash | FROM skill_credentials | reader | - | returns yes or no; every caller has its own row |
| src/services/salesguard-db.ts | getProducts | FROM products | reader | - | returns the rows; every caller has its own row |
| src/services/salesguard-db.ts | skusNotOwnedByBrand | FROM products | exempt | - | tells a brand which of its own SKUs it has not registered, before it signs |
| src/services/salesguard-db.ts | getResellerAuthorizations | FROM resellers | reader | - | returns the rows; every caller has its own row |
| src/services/salesguard-db.ts | getResellersByBrand | FROM resellers | reader | - | returns the rows; no caller today |
| src/services/skill.ts | getAnchorInfo | FROM skill_credentials | exempt | - | reads the anchor transaction only |
| src/routes/skill.ts | POST /vc/skill/issue | getVCByHash( | exempt | - | refuses a second credential for the same hash with 409; holder binding has run before |
| src/routes/skill.ts | GET /skill/vet-free/:skillHash | credentialExistsForHash( | exempt | - | says that a credential exists and points to /skill/verify for the verdict |
| src/routes/skill.ts | GET /skill/verify/did/:did | getVCsByAuthor( | exempt | - | lists the stored credentials of a DID and gives no verdict on them |
| src/services/salesguard.ts | verifyProduct | getProducts( | exempt | - | about a brand, whose DID the registry does not hold; see the route above |
| src/routes/aae.ts | GET /evaluate | FROM credentials | exempt | - | the column it reads is written by nothing; needs the lookup once it reads an envelope |
| src/routes/aae.ts | GET /evaluate | FROM skill_credentials | exempt | - | the column it reads is written by nothing; needs the lookup once it reads an envelope |
| src/services/credential.ts | verifyAttestation | verifyJWS( | exempt | - | authorization attestation, not a credential; no route calls it |
| src/routes/governance.ts | fetchAAE | FROM credentials | disabled | src/routes/governance.ts | switched off on 2026-10-05; needs the lookup before it is switched on again |
| src/services/shopping.ts | verifyShoppingTransaction | verifyJWS( | disabled | src/routes/shopping.ts | switched off on 2026-10-05; needs the lookup before it is switched on again |
| src/services/travel.ts | verifyTravelTransaction | verifyJWS( | disabled | src/routes/travel.ts | switched off on 2026-10-05; needs the lookup before it is switched on again |
