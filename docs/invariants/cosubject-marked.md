# Invariant: a second DID in a signed subject says whether it is proven

Since 2026-12-25. A credential is issued to the DID in `credentialSubject.id`,
which proves its key before MoltGuard signs (holder-binding-before-signing.md).
Any other DID in the subject comes from the caller. Nobody has asked that person
or company. The signature covers the claim that the caller named it, and a reader
must be able to see that from the credential alone.

So every field `<name>DID` of a `*CredentialSubject` type in `src/schemas/` has a
sibling `<name>DIDVerification` with `verified`, `method` and `note`, inside the
signed payload:

| credential | field | mark |
|---|---|---|
| BuyerAgentCredential | `humanDID` | `UNVERIFIED_HUMAN` |
| TravelAgentCredential | `principalDID` | `UNVERIFIED_PRINCIPAL` |

`src/invariants/cosubject-marked.test.ts` reads the types and issues both
credentials. The type makes the compiler ask for the mark wherever a subject is
built.

## Limits

`delegationChain` and `travelers` of a travel credential come from the caller as
well; the note of the mark says so. Credentials signed before this change carry no
mark. A reader should treat a missing one as not verified.

## Origin

Class sweep of 19.12.2026 (ops KLASSEN-SWEEP-1219, K1-22): the travel credential
named a principal without saying that nothing established it, while the buyer
credential had said so for the human since its own fix.
