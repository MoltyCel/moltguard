# Invariant: holder binding before signing

Since 2026-12-16. Every code path in MoltGuard that calls `createJWS` with a
subject taken from the request either

1. calls `requireHolderBinding(subjectDid, proof, purpose)` in the route before the call
   that signs, or
2. stands in the table below as `exempt` with a reason, or as `disabled` with
   the `OFF` switch in front of the signing call.

The test `src/invariants/holder-binding.test.ts` reads the table below and
fails when a file calls `createJWS(` and has no row, when a row names a file
that no longer calls it, when a `binding` route signs before it calls
`requireHolderBinding(`, or when a `disabled` route has lost its `OFF` guard.

Since 2026-12-17 the same rule covers writes that feed the trust score. A row
in a table the score reads is a statement about a DID as much as a signed
credential is: every code path in MoltGuard that writes (`INSERT INTO`,
`UPDATE`, `DELETE FROM`) one of the tables listed under
[Score tables](#score-tables) either calls `requireHolderBinding(did, proof, purpose)`
in the route before the write, or stands in the
[Score writers](#score-writers) table as `exempt` with a reason. The test
fails when a file writes a score table and has no row there, when a row names
a file that no longer writes that table, or when a `binding` route writes
before it calls `requireHolderBinding(`.

Since 2026-12-23 holder binding also refuses a revoked DID. The registry keeps
the public key of a revoked DID, so its signature still verifies. Both places
that check a DID against its key on record, `verifyBinding` in
`src/services/challenge.ts` and `checkHolderProof` in
`src/middleware/issuance-proof.ts`, ask `revocationOf(did)`
(`src/services/revocation.ts`) after the key check and before they accept. The
test fails when one of them loses that call or when a third file starts to
read `public_key_hex`.

## Origin

On 2026-12-16 an external report showed that `POST /vc/skill/issue` took
`authorDID` from the body and `POST /vc/prediction/issue` took the subject from
`prediction_wallets.linked_did`, which `POST /prediction/wallet-link` wrote for
any wallet and any DID without a signature. Both routes signed with MoltGuard's
key for a DID the caller had not shown to be its own. `requireHolderBinding`
existed since FIX 11 but was called only in the shopping and travel routes; no
rule said that a new issuer needs it. This file is that rule.

17.12.2026, external report (wallet attestation writer without holder
binding): `POST /api/wallet/attest` wrote `wallet_attestations` for any DID
named in the body, with the USDC balance of any address named next to it. The
trust score adds `wallet_score` from that row, so a caller could raise or reset
the term for a DID it does not control. The route signed nothing, so the
`createJWS(` scan above did not see it. The score tables and writers below
close that gap.

23.12.2026, ops FIX-WIDERRUF-REST-1217: `requireHolderBinding` read
`public_key_hex` and not `revoked_at`. With its own key a revoked DID passed the
gate in front of every issuer listed as `binding` below and in front of
`POST /api/wallet/attest`, could replace the key on record, and was answered
`binding_verified: true` by `POST /vc/verify-binding`.
`GET /skill/verify/:skillHash` called a skill verified whose author had been
revoked. Behaviour: `src/services/challenge.revoked-did.test.ts` and
`src/routes/skill.revoked-author.test.ts`.

24.12.2026, ops FIX-REGISTERKEY-1223: `POST /vc/register-key` replaces no key any
more, so MoltGuard has no writer of `agents` left and the row below is gone. See
agent-key-one-writer.md.

25.12.2026, ops FIX-NONCE-ZWECK-1224: the signature covered the nonce alone, so
one given to somebody else passed here. It now names the route and
`api.moltrust.ch`, see holder-proof-purpose.md.

## Adding a signer

A new call to `createJWS` needs a row here in the same change. A new `binding`
route also needs its path in `RoutePurpose` (`src/lib/holder-proof.ts`). Use `binding`
when a caller names the subject. `exempt` is for payloads whose subject is
MoltGuard itself, carries no subject at all, or is named by an authenticated
party with authority over it; the reason says which.

## Table

| signer file | route file | signing call in route | rule | reason |
|---|---|---|---|---|
| src/services/skill.ts | src/routes/skill.ts | issueVerifiedSkillVC( | binding | subject is `authorDID` from the body; it must also equal the `author:` the SKILL.md declares |
| src/routes/prediction.ts | src/routes/prediction.ts | createJWS( | binding | subject is `did` from the body; the wallet signs too, and the stored `linked_did` is not used |
| src/services/shopping.ts | src/routes/shopping.ts | issueBuyerAgentVC( | binding | subject is `agentDID` from the body (FIX 11) |
| src/services/travel.ts | src/routes/travel.ts | issueTravelAgentVC( | binding | subject is `agentDID` from the body (FIX 11) |
| src/routes/governance.ts | src/routes/governance.ts | createJWS( | disabled | `agent_did` from the body with no proof; switched off on 2026-10-05; needs `requireHolderBinding` before it is switched on again |
| src/services/credential.ts | src/routes/credential.ts | issueCredential( | exempt | AgentTrustCredential: MoltGuard's assessment of public on-chain data for an address (`did:pkh`); it carries no authorization envelope (assessment-no-mandate.md) |
| src/services/salesguard.ts | src/routes/salesguard.ts | registerProduct( | exempt | issued to the holder of a brand API key; the key proves no ownership of the brand, so the signed subject says whether the domain of the brand is proven (salesguard-brand-mark.md); reseller authorisation is that holder's statement about a reseller it names |
| src/routes/radar.ts | src/routes/radar.ts | createJWS( | exempt | signs a market view; no subject DID |
| src/routes/harness.ts | src/routes/harness.ts | createJWS( | exempt | internal route; subject is MoltGuard itself (`did:web:moltrust.ch#moltguard`) |

## Score tables

Tables the trust score reads (moltrust-api `app/swarm/trust_score.py`). A new
table the score starts to read goes on this list in the same change. One table
name per line, in backticks:

- `wallet_attestations`
- `endorsements`
- `trust_score_cache`
- `credentials`
- `interaction_proofs`
- `swarm_seeds`
- `sports_predictions`
- `agents`

## Score writers

One row per file and table. `write call in route` is the statement or service
call the `binding` check looks for; `requireHolderBinding(` must come between
the route registration and it.

| table | writer file | route file | write call in route | rule | reason |
|---|---|---|---|---|---|
| wallet_attestations | src/routes/wallet.ts | src/routes/wallet.ts | INSERT INTO wallet_attestations | binding | subject is `did` from the body; the wallet signs a message naming the DID and the nonce too |
| endorsements | src/routes/webhooks.ts | src/routes/webhooks.ts | UPDATE endorsements | exempt | AEOESS webhook: body verified against the AEOESS JWKS; the DID comes from `did_bridges`, not from the request |
| trust_score_cache | src/routes/webhooks.ts | src/routes/webhooks.ts | DELETE FROM trust_score_cache | exempt | cache invalidation after a verified AEOESS event; deleting forces a recompute and adds nothing |
