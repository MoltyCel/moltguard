# Invariant: a holder signature names its purpose and its audience

Since 2026-12-25. An agent shows that it holds the key of its DID by signing a
text that says what the signature is for and who it is meant for. MoltGuard
accepts it for that purpose and that audience, and nowhere else.

## The signed text

```
MolTrust holder binding v1
purpose: <purpose>
audience: <audience>
did: <did>
nonce: <nonce>
```

UTF-8, lines joined by one `\n`, none at the end. The signature is Ed25519 by the
key registered for the DID, sent as base64url. The nonce is the hex text from
`GET /vc/challenge` as returned, 64 characters, single use, valid 5 minutes.

| what the agent does | purpose | audience |
|---|---|---|
| calls a route of MoltGuard that asks for `proof` | path of the route without `/guard`, such as `/vc/skill/issue` | `api.moltrust.ch` |
| identifies itself to somebody else | `authentication` | the name it knows the other side by, such as `shop.example` |

The agent builds the text itself. From the other side it takes only the nonce,
and only if that is 64 hex characters. If it signed a text or an audience it was
handed, the other side would choose what the signature is for.

The other side passes the signature to `POST /vc/verify-binding` with its own
name as `audience`. It takes that name from its configuration. A name taken from
the request of the agent confirms whatever the sender wrote there.

## Agents that sign the nonce alone

- Routes that take `proof` refuse such a signature with 401
  `nonce_only_signature`. The answer names the text to sign, the nonce stays
  unused, and a paid request is not charged.
- `POST /vc/verify-binding` with `audience` refuses it the same way.
- `POST /vc/verify-binding` without `audience` accepts it before
  2027-02-01T00:00:00Z. The answer says `purpose: null`, `audience: null`, a
  `warning`, and the date in the `Sunset` header. From then on the route answers
  422 `audience_required`.

## Enforced by

`src/invariants/holder-proof-purpose.test.ts`:

1. A signature given to one audience is refused for another and at the issuance
   routes, before and after the payment check. A signature for one route is
   refused at the next one.
2. Every route file that calls `requireHolderBinding(` passes the path of its own
   route as the purpose, and no two routes share one.
3. Only `POST /vc/verify-binding` can ask for a signature without a purpose, and
   not from the date above on.
4. The text is spelled out in the test. A change to it needs a new version in its
   first line, because agents in the field build it themselves.

## Limits

- An agent that signs whatever bytes it is handed can be made to sign this text
  too. MoltGuard cannot see that.
- The rest of the request is not signed. The purpose names the route, not the
  spending limit in the body.
- Until 2027-02-01 a verifier that sends no `audience` cannot tell whether the
  signature was meant for it.

## Origin

ops FIX-NONCE-ZWECK-1224, found in ops SDK-HALTERNACHWEIS-1223. The agent signed
the 32 random bytes of the nonce. A service it identified itself to could pass
the signature on to another service, or present it at an issuance route and
receive a credential on the DID of the agent. The description of
`GET /vc/aae/envelope` sent relying parties to this flow. The wallet signature
next to it (`src/services/wallet-proof.ts`) has named its action from the start.
