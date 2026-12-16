# Invariant: holder binding before signing

Since 2026-12-16. Every code path in MoltGuard that calls `createJWS` with a
subject taken from the request either

1. calls `requireHolderBinding(subjectDid, proof)` in the route before the call
   that signs, or
2. stands in the table below as `exempt` with a reason, or as `disabled` with
   the `OFF` switch in front of the signing call.

The test `src/invariants/holder-binding.test.ts` reads the table below and
fails when a file calls `createJWS(` and has no row, when a row names a file
that no longer calls it, when a `binding` route signs before it calls
`requireHolderBinding(`, or when a `disabled` route has lost its `OFF` guard.

## Origin

On 2026-12-16 an external report showed that `POST /vc/skill/issue` took
`authorDID` from the body and `POST /vc/prediction/issue` took the subject from
`prediction_wallets.linked_did`, which `POST /prediction/wallet-link` wrote for
any wallet and any DID without a signature. Both routes signed with MoltGuard's
key for a DID the caller had not shown to be its own. `requireHolderBinding`
existed since FIX 11 but was called only in the shopping and travel routes; no
rule said that a new issuer needs it. This file is that rule.

## Adding a signer

A new call to `createJWS` needs a row here in the same change. Use `binding`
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
| src/services/credential.ts | src/routes/credential.ts | issueCredential( | exempt | AgentTrustCredential: MoltGuard's assessment of public on-chain data for an address (`did:pkh`); the caller narrows the envelope only |
| src/services/salesguard.ts | src/routes/salesguard.ts | registerProduct( | exempt | issued to a brand authenticated by its API key; reseller authorisation is the brand's statement about a reseller it names |
| src/routes/radar.ts | src/routes/radar.ts | createJWS( | exempt | signs a market view; no subject DID |
| src/routes/harness.ts | src/routes/harness.ts | createJWS( | exempt | internal route; subject is MoltGuard itself (`did:web:moltrust.ch#moltguard`) |
