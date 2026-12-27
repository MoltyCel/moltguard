# Invariant: an answer that rates a DID names its revocation

Since 2026-12-24. A score, a track record or an attestation stays in the
database when the DID it belongs to is revoked. A route that shows such a rating
next to the DID therefore also says whether the DID is revoked: `{ at, reason }`
when it is, null when the registry holds no revocation for it. The rating itself
stays in the answer. When the registry cannot be read the route answers 503
`revocation_status_unavailable` and gives no rating.

`verdict-asks-revocation.md` covers the routes that call a statement valid,
verified or authorized. This file covers the ones that show a number or a record.

Every route handler whose code names a DID stands in the table below. `names`
gives the field that carries the revocation. `exempt` gives the reason why the
answer needs none.

The check is `src/invariants/rating-names-revocation.test.ts`. It

- fails for a route handler that names a DID and has no row, and for a row
  without such a handler;
- calls every `names` route for a revoked DID, for a live DID and with an
  unreadable registry, and compares the field.

## Limits

- The scan reads the handler in the route file. A handler that shows a DID
  without naming one in its own code is not seen, for instance when a service
  function returns the whole answer.
- It cannot tell whether the reason of an `exempt` row is true. That is for the
  review of the change that adds the row.
- `GET /api/agent/detail/{address}` takes the revocation from
  `/identity/verify` of moltrust-api and keeps it for five minutes. When that
  route does not answer, `moltrust.revoked` is absent and `verified` is false.
- Null also stands for a DID the registry does not know, such as a `did:web`.

## Origin

ops FIX-WIDERRUF-ANZEIGE-MG-1223. On 2026-12-24 the live leaderboard and
`GET /api/wallet/attest/{did}` showed `did:moltrust:ec021613ede6bac3`, revoked
since 2026-10-24, with its score and without a word on the revocation.

## Routes

Paths are those in the route file, without the prefix from `src/index.ts`.

| file | route | rule | field or reason |
|---|---|---|---|
| src/routes/graph.ts | GET /api/graph/score/:fromDid/:toDid | names | from_did_revoked, to_did_revoked |
| src/routes/graph.ts | GET /api/graph/neighbours/:did | names | neighbours[].to_did_revoked |
| src/routes/prediction.ts | GET /wallet/:address | names | didRevoked |
| src/routes/prediction.ts | GET /integrity/:market_id | names | topParticipants[].didRevoked |
| src/routes/prediction.ts | GET /leaderboard | names | entries[].didRevoked |
| src/routes/prediction.ts | POST /wallet-link | names | didRevoked |
| src/routes/wallet.ts | GET /api/wallet/attest/:did | names | did_revoked |
| src/routes/skill.ts | GET /skill/verify/did/:did | names | authorRevoked |
| src/routes/agent.ts | GET /api/agent/detail/:address | names | moltrust.revoked |
| src/routes/wallet.ts | POST /api/wallet/attest | exempt | with a DID it needs holder binding, which refuses a revoked one |
| src/routes/prediction.ts | POST /issue | exempt | holder binding refuses a revoked DID |
| src/routes/shopping.ts | POST /vc/buyer-agent/issue | exempt | holder binding refuses a revoked DID |
| src/routes/travel.ts | POST /vc/travel-agent/issue | exempt | holder binding refuses a revoked DID |
| src/routes/skill.ts | POST /vc/skill/issue | exempt | holder binding refuses a revoked DID |
| src/routes/challenge.ts | GET /challenge | exempt | hands out a nonce, no rating |
| src/routes/challenge.ts | POST /verify-binding | exempt | a verdict, see verdict-asks-revocation.md |
| src/routes/challenge.ts | POST /register-key | exempt | registers nothing and shows no rating |
| src/routes/credential.ts | POST /api/credential/verify | exempt | a verdict, see verdict-asks-revocation.md |
| src/routes/salesguard.ts | GET /salesguard/reseller/verify/:reseller_did | exempt | a verdict, for verdict-asks-revocation.md |
| src/routes/salesguard.ts | POST /salesguard/reseller/authorize | exempt | the brand's own entry, shows no rating |
| src/routes/aae.ts | GET /envelope | exempt | refuses a revoked holder, see envelope-lookup-bound.md |
| src/routes/aae.ts | GET /evaluate | exempt | refuses a revoked holder, see envelope-lookup-bound.md |
| src/routes/aae.ts | GET /info | exempt | static text |
| src/routes/governance.ts | POST /governance/validate-capabilities | exempt | switched off on 2026-10-05 |
| src/routes/shopping.ts | POST /shopping/verify | exempt | switched off on 2026-10-05 |
| src/routes/travel.ts | POST /travel/verify | exempt | switched off on 2026-10-05 |
| src/routes/action.ts | POST /api/action/check | exempt | compares an action with earlier ones of the session; says nothing about the DID |
| src/routes/action.ts | GET /api/action/events/:did | exempt | log of warnings about actions, no score of the DID |
| src/routes/graph.ts | GET /api/graph/stats | exempt | counts DIDs, shows none |
| src/routes/harness.ts | POST /internal/harness/publish-proof | exempt | MoltGuard's own proofs |
| src/routes/health.ts | GET /api/info | exempt | static text |
| src/routes/skill.ts | GET /skill/info | exempt | static text |
| src/routes/webhooks.ts | POST /api/webhooks/aeoess | exempt | takes signed events and answers with a receipt |
