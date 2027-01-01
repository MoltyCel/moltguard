# Changelog

## Unreleased — 2027-01-01 (ops DEFEKT-AAE-0101, patterns)

- `GET` and `POST /vc/aae/evaluate` match the patterns of an envelope with a
  matcher of their own. Verdicts and reasons are unchanged, except that `**`
  also matches line breaks.
- New limits, answered with 400: `action` and `resource` up to 2048 characters,
  all patterns of an envelope together up to 16384. A pattern list that is not a
  list of strings is a 400 too.

## Unreleased — 2026-12-27 (ops DEFEKT-VC-KONTEXT-404-1225)

- The JSON-LD contexts named in our credentials are published:
  `https://moltrust.ch/schemas/salesguard/v1`, `/schemas/shopping/v1`,
  `/schemas/travel/v1`, `/schemas/skill/v1`, `/schemas/trust-proof/v1` and
  `https://moltrust.ch/credentials/v1`. They answered 404, and a verifier that
  loads contexts refused these credentials. Those already issued can be read as
  JSON-LD now.
- New SalesGuard credentials name `https://moltrust.ch/schemas/salesguard/v2`. It
  is v1 with `brandVerification`, the field a proven brand has. All other
  credentials are unchanged.

## Unreleased — 2026-12-27 (ops SALESGUARD-DOMAIN-NACHWEIS-1223)

- A brand can prove its domain. `POST /salesguard/brand/domain/challenge` returns
  a one-time value, the brand publishes it as a TXT record or as a file under
  `/.well-known/`, and `POST /salesguard/brand/domain/verify` checks it. The proof
  counts for 180 days and can be repeated at any time. A domain has one proven
  brand; a new proof by another brand ends the earlier one.
- While it counts, new `ProductProvenanceCredential` and
  `AuthorizedResellerCredential` say `brandVerified: true` in the signed subject,
  and `brandVerification` names the domain, the method, the time and the end. The
  brand name stays what the registrant wrote; compare the domain. Credentials
  issued before the proof are unchanged.
- `GET /salesguard/verify/{product_id}` takes `?domain=`. It answers
  `verified: true` and `risk_level: "LOW"` when a brand that has proven this
  domain has a record of the ID. Without `?domain=` it gives no verdict and lists
  the brands with a record in `records`, at most 50.
- `GET /salesguard/reseller/verify/{reseller_did}` gives the domain of each brand,
  and `brand_verified` can be true: in each entry of `authorizations`, and beside
  `authorized` for a caller who names the brand with `?brand=`.
- `POST /salesguard/brand/register` takes a name and a domain of up to 256
  characters each.
- Product IDs belong to the brand that registered them. Until now the first
  registration blocked an ID for every other brand. When several brands have a
  record, `brand`, `credential_hash` and `registered_at` are null and `records`
  has them. 409 `duplicate` now means that this brand has registered the ID.

## Unreleased — 2026-12-28 (ops FIX-OPENAPI-REGISTERKEY-1224)

- The OpenAPI document describes `POST /vc/register-key` as it has answered since
  2026-12-24: deprecated, with the refusals 400, 403, 404, 410 and 422. It
  promised a 200 until now.
- The document names the request fields of `POST /api/credential/issue`,
  `POST /vc/buyer-agent/issue` and `POST /vc/travel-agent/issue`, which ones are
  required, their default values and bounds, and the fields of the credentials
  that these routes and `POST /vc/skill/issue` return.
- `POST /vc/buyer-agent/issue` and `POST /vc/travel-agent/issue` are described
  with 201, the status they answer, and with their refusals. The document said
  200 and left the refusals out. The routes are unchanged.

## Unreleased — 2026-12-27 (ops FIX-OPENAPI-WALLET-ATTEST-1224)

- The OpenAPI document describes `POST /api/wallet/attest` and
  `GET /api/wallet/attest/{did}` with the fields they return, in one schema each
  (`WalletAttestation`, `StoredWalletAttestation`). Until now both shared a
  schema that named `ok`, `address` and `signature`; no answer had these fields,
  and an attestation is not signed. The answers are unchanged.

## Unreleased — 2026-12-27 (ops FIX-LISTEN-LIMIT-1224)

- `GET /api/flags` and `GET /prediction/leaderboard` keep `limit` between 1 and
  100, `offset` at 0 or more and `page` at 1 or more. A larger `limit` is cut to
  100. A value below the minimum, or text, gives the default: 20, 0 and 1. Until
  now such a value was answered with 500, and `limit=0` with an empty list.
- The OpenAPI document names these parameters.

## Unreleased — 2026-12-27 (ops FIX-SKILL-AUDIT-PROSA-1227)

- `GET /skill/audit` and `POST /vc/skill/issue` find prompt injection, data
  exfiltration and system access in the text of a SKILL.md as well. Until now
  the three checks looked at code only. A sentence that warns about such an
  attack costs nothing.
- An instruction in the text to send private data out costs 40 points, so it
  fails the audit alone. The pattern in code still costs 30.
- The rules have version 1.3.0, and `auditorVersion` names it.
- `GET /skill/vet-free/{skillHash}` answers 404 `not_audited` for a file that was
  last audited under older rules. `GET /skill/audit` audits it again.

## Unreleased — 2026-12-29 (ops FIX-SPALTEN-LEER-1223)

- `GET /api/flags` and `GET /api/flags/{flagId}` no longer answer `market_url`,
  which was null for every flag. The single flag still answers `polymarket_slug`.
- `GET /api/flags/{flagId}` no longer answers `volume_vs_baseline`,
  `settlement_expected_at`, `on_chain_anchor` and `outcome_tweet_id`, which were
  always null, and `news_catalyst`, which was always false although nothing
  checked for news.
- `GET /hackathon/stats` no longer answers `keys_used`, `total_calls`,
  `call_count` and `last_used_at`. Nothing counted the use of a key.

## Unreleased — 2026-12-26 (ops DEFEKT-OUTCOME-TRACKER-1223)

- `GET /api/flags/track-record` answers `settled_flags`, the number of flags
  whose market has settled, and `computed_at`. It gives no hit rate. The fields
  `flag_score`, `total_flags`, `confirmed`, `partial`, `inconclusive` and
  `incorrect` are gone.
- `GET /api/flags` and `GET /api/flags/{flagId}` no longer answer `verdict`,
  `price_movement_pct` and `flag_score_contribution`. The list now answers
  `settlement_outcome` next to `settled_at`, as the single flag already did.
  Both are null while no outcome is stored for the flag.
- The OpenAPI schema `FlagTrackRecord` names the fields the route returns. Until
  now it named three fields the route never returned.

## Unreleased — 2026-12-25 (ops FIX-SKILL-ANKER-SCHLUESSEL-1225)

- `POST /vc/skill/issue` answers `anchor.status: "pending"`. The transaction on
  Base is sent after issuance, usually within minutes, and
  `GET /skill/anchor/{skillHash}` names it once it is mined. Until 24 December
  the route sent it itself and answered `anchored` with the transaction. `failed`
  means that the credential was not stored. `anchored`, `disabled` and `no_key` no longer
  occur in this answer.
- The OpenAPI schema of `GET /skill/anchor/{skillHash}` names the fields the route
  returns: `anchor_tx` and `anchor_block`. Until now it named `tx`, `block` and
  `network`. The route is unchanged.
- `GET /skill/schema` no longer shows `anchorTx` in the credential subject. No
  credential carries it.

## Unreleased — 2026-12-25 (ops DEFEKT-BLOCKSCOUT-403-1225)

- A wallet gets a score or a finding only when its transactions, its balances
  and its ERC-8004 registration could be read. Otherwise `GET /api/agent/score`,
  `GET /api/agent/score-free`, `GET /api/agent/detail`, `GET /api/sybil/scan` and
  `POST /api/credential/issue` answer 503 `wallet_data_unavailable` with
  `Retry-After`. Nothing is charged for that answer, and the same payment can be
  sent again.
- Until 25 December, 22:54 UTC, the service went on with zeros when the
  transactions could not be read. Active wallets could get the score 0, and the
  Sybil scan could answer `HIGH RISK` with `zero_transactions`.
- The transactions come from Ankr, before from Blockscout. `_meta.dataSource`
  reads `ankr+rpc+moltrust`. Score formula and prices are unchanged.
- `txCount` is exact up to 1000 transactions and a lower bound above. The score
  counts transactions up to 500.

## Unreleased — 2026-12-25 (ops FIX-X402-UNKLAR-1225)

For paid requests with a signed payment (x402 `exact`), on every priced route:

- A payment belongs to the request it was made for: method, path and body. The
  same request with the same payment header gets the same answer for one hour
  after the settlement and is not charged again, also after the authorization
  has expired. On the four `/vc/*/issue` routes the repeat also carries the
  holder proof of the first request or its `payment-identifier`, otherwise it
  gets 409 `payment_proof_mismatch`.
- The same payment with other content gets 409 `payment_conflict`.
- The 402 offers the `payment-identifier` extension. Under one identifier a
  payer is charged once per route, also when the payment is signed anew. Other
  content under the same identifier gets 409 `payment_identifier_conflict`, an
  unusable identifier 400 `invalid_payment_identifier`.
- While an earlier request with the payment is still being worked on, the answer
  is 402 `settlement_in_progress` with `Retry-After`. After a restart of the
  service this can last up to two minutes.
- When it is not known whether the payment went through, the answer is 503
  `settlement_unknown` with `Retry-After` and no payment offer. Do not sign
  another payment; repeat the same request with the same payment header.
- A 402 `settlement_pending` names in `collectUntil` how long the answer can be
  collected.
- If the request failed after the payment was settled, repeating it runs it
  again without a second charge, at most six runs in all.
- The text of a paid answer and the identifier are stored for that hour and
  deleted within ten minutes after it.
- When an earlier payment cannot be looked up, the answer is 503
  `payment_lookup_unavailable` and nothing is charged for that request.

## Unreleased — 2026-12-25 (ops FIX-AUSSTELLUNG-BEZAHLT-400-1225)

- The paid issuance routes check the fields of a request before the payment is
  settled. A paid request with a missing or unusable field gets 400 with
  `charged: false`: `POST /vc/skill/issue`, `POST /vc/buyer-agent/issue`,
  `POST /vc/travel-agent/issue`, `POST /vc/prediction/issue` and
  `POST /api/credential/issue`. An unpaid request gets 402, as before.
- An `authorizationEnvelope` that asks for more than we grant gets 400
  `envelope_refused` on the four `/vc/*/issue` routes and is not charged.
- `POST /api/credential/issue` refuses a payment authorization from a wallet
  other than `address` with 403 `payer_mismatch`, before it is settled.
- A path that the price list covers but no route answers, such as
  `/api/credential/issue/` with a slash at the end, gets 404 without a price.
  Behind an address or a market id an extra segment gets 400, also without a
  price.

## Unreleased — 2026-12-25 (ops DEFEKT-WALLET-ATTEST-RPC-1225)

- `POST /api/wallet/attest` answers 503 `balance_unavailable` when the USDC
  balance cannot be read on Base or on Polygon. It gives no score then and
  stores nothing; a stored attestation stays as it was. Until now the balance on
  that chain counted as 0, and with a `did` the lower score replaced the stored
  one. An empty wallet still gets 200 with a score of 0.

## Unreleased — 2026-12-25 (ops VC-AGENTTRUST-1223)

- `POST /api/credential/issue` no longer puts an `authorizationEnvelope` into
  the AgentTrustCredential. The credential assesses a wallet; no principal has
  granted that wallet authority. The other fields are unchanged. A credential
  issued before this change keeps the envelope until it expires, at most 7 days
  after issuance. Do not read it as a mandate.
- A paid request that sends an `authorizationEnvelope` gets 400
  `envelope_not_supported` and is not charged. An unpaid one gets 402, as before.
  Until now a narrower envelope was signed, and a wider one was charged and
  answered with 500.

## Unreleased — 2026-12-25 (ops KLASSEN-SWEEP-1219)

- A direct USDC transfer presented as payment is accepted only within 600 seconds
  of its block, and a payer the receipt names has to be the sender.
  Otherwise the answer is 402 with `transfer_too_old` or `payer_mismatch`. The
  x402 `exact` scheme is unchanged.
- `POST /api/credential/issue` issues only for the address that paid. Another
  address is refused with 403 `payer_mismatch` (for when, see
  FIX-AUSSTELLUNG-BEZAHLT-400-1225 above).
- `POST /salesguard/reseller/authorize` accepts only product IDs the brand has
  registered itself (403 `sku_not_owned`). `expires_at` is a date-time with an
  offset, at most 730 days ahead. A past one still ends an authorization.
- `POST /vc/buyer-agent/issue` and `POST /vc/travel-agent/issue` refuse numbers
  that are no finite number or out of range with 400: `validDays` 1 to 90,
  `maxTransactionsPerDay` 1 to 10000, `hotelMaxStarRating` 1 to 5,
  `advanceBookingDays` 0 to 365.
- `GET` and `POST /vc/aae/evaluate` answer 400 when `amount` or
  `counterpartyScore` is no finite number.
- `POST /api/action/check` records an event under a DID only with a holder proof
  of that DID. The check itself answers without one, as before.
- `POST /hackathon/register` answers 410 while no event runs.
- `TravelAgentCredential` carries `principalDIDVerification` in the signed
  subject: `verified` is false, because nobody asks the principal at issuance. On
  an older credential a missing field means the same.

## Unreleased — 2026-12-25 (ops FIX-BAZAAR-CREDENTIAL-BEISPIELE-1224)

- The examples in the 402 of `POST /api/credential/issue`,
  `POST /vc/skill/issue`, `POST /vc/buyer-agent/issue` and
  `POST /vc/travel-agent/issue` show the answer the route returns: the signature
  in `proof.jws`, `issuer` as an object, `expirationDate`, and the `@context`
  and `type` of the credential. Until now they showed `jws` at the top level and
  `issuer` as a text.
- The example requests for the buyer and the travel agent carry `proof`, the
  travel one also `travelers`. Both routes require them and refused the example
  as it stood. The routes are unchanged.

## Unreleased — 2026-12-25 (ops FIX-PREDICTION-ALTBINDUNG-1225)

- `GET /prediction/wallet/{address}`, `GET /prediction/integrity/{market_id}` and
  `POST /prediction/wallet-link` name the DID of a wallet only when the binding
  was proven by the wallet and by the DID. Until 2026-12-16 a binding was stored
  without a proof. One made before 2026-12-17 now shows as `null`, and
  `verifiedWallets` does not count it. Score, trades and the wallet itself are
  served as before.
- To get the DID back, bind the wallet again with
  `POST /prediction/wallet-link` and both proofs.

## Unreleased — 2026-12-25 (ops FIX-LEADERBOARD-TESTDATEN-1223)

- `GET /prediction/leaderboard` lists a wallet that is bound to a DID only when
  the binding was proven by the wallet and by the DID. A binding made before
  2026-12-17 does not count as proven. Wallets without a DID are listed as
  before.
- To be listed again, bind the wallet with `POST /prediction/wallet-link` and
  both proofs.

## Unreleased — 2026-12-25 (ops FIX-SALESGUARD-TEXT-1223)

- `GET /salesguard/verify/{product_id}` answers `status: "unknown"` and
  `risk_level: null` for a product ID it has no record of. Until now it answered
  `risk_level: "HIGH"` and called the product a possible counterfeit, although a
  missing record only shows that nobody registered the ID. `verified` is false
  as before. A caller that tests for `"HIGH"` should read `status` or `verified`.

## Unreleased — 2026-12-25 (ops FIX-UMSCHLAG-SPALTE-1223)

- `GET /vc/aae/evaluate` gives a verdict over the envelope of a stored skill
  credential. Until now it answered 404 or 500 for every credential, because it
  read the envelope from a column that nothing fills.
- New required query parameter `did`, the agent that presents the credential.
  The credential has to be issued to that DID. Without `did` the answer is 400.
- An unknown credential is a 404 `credential_not_found`. The other refusals are
  those of `GET /vc/aae/envelope`.
- `amount` has to be a decimal number, 0 or more, and `counterpartyScore` a
  number from 0 to 100. Anything else is a 400 `invalid_param`.

## Unreleased — 2026-12-25 (ops DEFEKT-SALESGUARD-RESELLER-1224)

- `GET /salesguard/reseller/verify/{reseller_did}` answers per brand. Until now
  it took the newest authorization for the DID, whichever brand had entered it,
  so an entry by one brand replaced the authorization of another in the answer.
- New field `authorizations` with one entry per brand, its newest authorization.
  `authorized` is true when at least one of them is in force. With more than one
  brand, `brand`, `reseller_name`, `authorized_skus` and `expires_at` beside it
  are null. With one brand they are filled as before.
- New query parameter `brand` with the DID of a brand: the answer is about that
  brand only. A caller that checks a seller for one brand should set it. Empty
  or longer than 256 characters is refused with 400.

## Unreleased — 2026-12-25 (ops FIX-NONCE-ZWECK-1224)

- **Agents that send `proof` sign a different text.** Until now the agent signed
  the nonce from `GET /vc/challenge` alone. It now signs a text that also names
  the purpose, the audience and its DID; `GET /vc/challenge` returns the text in
  `format`. For the routes of MoltGuard the purpose is the path, such as
  `/vc/skill/issue`, and the audience is `api.moltrust.ch`. Affects
  `POST /vc/skill/issue`, `/vc/prediction/issue`, `/vc/buyer-agent/issue`,
  `/vc/travel-agent/issue`, `/prediction/wallet-link`, `/api/wallet/attest` and
  `/api/action/check`. A signature over the nonce alone gets 401
  `nonce_only_signature` with the text to sign. It is not charged, and the nonce
  can be used again. The wallet signature is unchanged.
- `POST /vc/verify-binding` takes `audience`, the name of the service that asks.
  It confirms only a signature the agent gave for the purpose `authentication`
  and that audience, and returns both.
- Without `audience` the route still accepts a signature over the nonce alone
  through 31 January 2027, with a `warning` and a `Sunset` header. From
  1 February 2027 on it answers 422 `audience_required`.
- The OpenAPI schemas of `GET /vc/challenge` and `POST /vc/verify-binding` name
  the fields the routes return.

## Unreleased — 2026-12-24 (ops WIDERRUF-WAECHTER-MG-1223)

- `GET /salesguard/reseller/verify/{reseller_did}` answers `authorized: false`
  when the DID of the reseller has been revoked. The new field
  `reseller_revoked` then holds `{ at, reason }`, otherwise null. Until now the
  route looked at the expiry of the authorization only.
- When the registry cannot be read, the answer is 503
  `revocation_status_unavailable` with `authorized: null`.
- A DID without an authorization on record gets the same answer as before.

## Unreleased — 2026-12-24 (ops FIX-PREDICTION-VC-ANGABEN-1223)

- `period.from` in a `PredictionTrackCredential` is the wallet's first trade on
  Polymarket. Until now it was the day the wallet was registered with MolTrust,
  while `trackRecord` covered its whole history. The field is missing when
  Polymarket does not name the first trade at issuance.
- `POST /prediction/wallet-link` and `POST /vc/prediction/issue` answer 400
  `unsupported_platform` when `platform` is anything but `polymarket`. Nothing
  is stored or charged. Until now any text was accepted and signed, although
  the figures always came from Polymarket.
- `platform` is `polymarket` in every prediction answer, also for wallets
  registered under another name before.

## Unreleased — 2026-12-24 (ops FIX-WIDERRUF-ANZEIGE-MG-1223)

- Answers that show a rating next to a DID say whether that DID is revoked:
  `{ at, reason }` when it is, null otherwise. The field is `didRevoked` in
  `GET /prediction/wallet/{address}`, `POST /prediction/wallet-link`, the
  entries of `GET /prediction/leaderboard` and the participants of
  `GET /prediction/integrity/{market_id}`; `from_did_revoked` and
  `to_did_revoked` in `GET /api/graph/score/{fromDid}/{toDid}`;
  `to_did_revoked` per entry in `GET /api/graph/neighbours/{did}`;
  `did_revoked` in `GET /api/wallet/attest/{did}`; `authorRevoked` in
  `GET /skill/verify/did/{did}`; `moltrust.revoked` in
  `GET /api/agent/detail/{address}`. The rating itself is unchanged.
- `verifiedWallets` in `GET /prediction/integrity/{market_id}` leaves out
  wallets bound to a revoked DID.
- These routes, except `/api/agent/detail`, answer 503
  `revocation_status_unavailable` when the registry cannot be read.

## Unreleased — 2026-12-24 (ops FIX-PREDICTION-ALTSCORE-1223)

- `predictionScore` and `scoreBreakdown` no longer count a win rate for wallets
  last synced before 2026-11-11. The score is computed from `roi`, `volume`,
  `sampleSize` and `recency` when it is read, and `winRate` is gone from the
  breakdown. Affects `GET /prediction/leaderboard`,
  `GET /prediction/wallet/:address` and `GET /prediction/integrity/:market_id`.
  The leaderboard is sorted by the score it shows.

## Unreleased — 2026-12-24 (ops FIX-REGISTERKEY-1223)

- `POST /vc/register-key` no longer replaces a key. For a DID that has a key on
  record it answers 410 `key_replacement_moved`, and `use` names
  `POST https://api.moltrust.ch/identity/rotate-key`, which takes the API key of
  the agent and a signature by the current key and keeps the retired key in the
  DID document. `proof` is no longer read. A revoked DID that has a key gets
  the same 410 where it got 403 `did_revoked` before. A DID without a key still
  gets 403 `first_registration_locked`, an unknown DID 404 `did_not_found`.

## Unreleased — 2026-12-23 (ops FIX-MARKE-NACHWEIS-1223)

- `GET /salesguard/verify/{product_id}` answers `verified: false`,
  `risk_level: "MEDIUM"` for a product it has a record of. Until now it
  answered `verified: true`, `"LOW"`. The answer also carries `message`,
  `brand_verified: false` and `brand_verification_note`. SalesGuard has no
  check yet that a registrant owns the brand it names, so this applies to
  every brand, including those registered before. A product without a record
  still answers `verified: false`, `"HIGH"`.
- `ProductProvenanceCredential` and `AuthorizedResellerCredential` carry
  `brandVerified: false` and `brandVerificationNote` in the signed subject.
  Credentials signed before this change do not have the fields and stay valid
  until they expire. Treat a missing `brandVerified` as false.
- `GET /salesguard/reseller/verify/{reseller_did}` (when it has a record) and
  `POST /salesguard/brand/register` add `brand_verified: false` and
  `brand_verification_note`. The meaning of `authorized` is unchanged: the
  registrant of the named brand has authorized the reseller. Read it together
  with `brand_verified`.

## Unreleased — 2026-12-23 (ops DEFEKT-MOLTGUARD-1223)

- `POST /api/credential/verify` answers `valid: false` with
  `reason: "subject_revoked"` and `subject_revoked: { did, at, reason }` when
  the DID the credential was issued to has been revoked. Until now it checked
  the signature and the expiry only. 503 `revocation_status_unavailable` with
  `valid: null` when the registry cannot be read. The answer for a live
  subject is unchanged except for `subject_revoked: null`.
- The OpenAPI schema `CredentialVerifyResult` lists the fields the route
  returns: `valid`, `reason`, `subject_revoked`, `payload`.

## Unreleased — 2026-12-19 (ops FIX-SALESGUARD-MOLTGUARD-1219)

- `narrowAAE()` checks the type of every value in a caller's
  `authorizationEnvelope` before it compares it. A threshold, TTL, score or
  delegation count that is not a finite number, a list that is not a list of
  strings, a delegation flag that is not a boolean, a sub-object that is not
  an object, or a key the envelope does not define is refused with
  `WideningError`. Until now `{}` and `"x"` passed the `>`/`<` guards (both
  compare false) and were signed. `limits.currency` may no longer change;
  `duration.allowedDays`, `allowedHours` and `timezone` are taken only in a
  shape `evaluate()` can apply and only inside the base. Affects all seven
  issuers that call `resolveAAE`.
- `POST /salesguard/product/register` and `/salesguard/reseller/authorize`
  answer a refused envelope with 400 `envelope_refused` and the field name,
  instead of 500.

## Unreleased — 2026-12-13 (ops ADOPT-6-NUDGE)

- x402: the 402 challenge on the priced read routes carries a small second
  entry in `extensions`, `moltrust` (`{ info, schema }` as x402 v2 section
  5.1.2 defines it): `free_calls_per_month`, `attestation_url_template`
  (`GET /skill/trust-score/{did}`, free), `attestation_header`, `docs`. The
  proofs and all header names stay in the body. Static per route; not on
  credential issuance; dropped where it would take PAYMENT-REQUIRED past
  3072 bytes. The first version of this (#84, an entry of about 2.7 KB
  encoded) pushed the header block past nginx's 4k `proxy_buffer_size`: every
  priced route answered 502 from 2026-12-13 05:28Z until the revert (#85).
  `x402-header-budget.test.ts` now pins the size for every priced route.
  Settlement still rebuilds its own extensions (bazaar only). `accepts`,
  prices and the gate decision are unchanged.
- Gate denial `attestation_missing`: `moltrustGate.attestation` names the
  attestation route and headers as fields (without needing an operator DID),
  and the 402 carries `Link: <https://moltrust.ch/developers.html?from=gate>; rel="help"`.
  No change on any other reason.
- Measurement: `gate_sources` (created on first use, pruned after 90 days
  with `gate_decisions`) records the caller network and reason of every gate
  decision, so a turned-away source that later brings an attestation can be
  counted.

## Unreleased — 2026-12-13 (ops MG-402-ADDRESS)

- x402: `resource.url` in the 402 (body and `PAYMENT-REQUIRED` header) and in
  the settle payload is the URL that was called, e.g.
  `https://api.moltrust.ch/guard/api/agent/score/0x…40 hex`, not the route
  template `…/score/:address`. The catalogue entry is unchanged: the
  facilitator keys it on origin + bazaar `routeTemplate`
  (`@x402/extensions` `extractDiscoveryInfo`), so the caller's address stays
  out of it. A test feeds every priced route through that function. Priced
  paths without a valid template keep their addresses masked. Routes without
  a path parameter are unchanged. Prices unchanged.
- `/guard/mcp` answers 308 to `https://api.moltrust.ch/mcp` with a JSON body
  naming the MCP endpoint and server card, instead of a bare 404. MoltGuard
  has no MCP server; clients that know `/guard/` from an x402 catalogue append
  `/mcp` to it.

## Unreleased — 2026-12-12 (ops DEP-1206)

Dependency updates for published advisories; no change in behaviour intended.
`npm audit` before: 3 high, 5 moderate, 1 low. After: 0.

- `ws` 8.21.0 -> 8.23.1 (through `viem` 2.55.10 -> 2.58.13): GHSA-37g9-w4hg-h9qr
  (CVE-2026-140009, high), memory exhaustion via unbounded automatic pong
  responses. The three high findings (`ws`, `viem`, `ethers`) were this one
  advisory; `ethers` came in through `siwe` under `@x402/extensions` 2.5.0 and
  is no longer in the tree.
- `hono` 4.12.32 -> 4.13.24: GHSA-8j4g-w8fx-2239, GHSA-f23p-vx2j-j53r,
  GHSA-79qm-7rj5-m7r9, GHSA-54fx-42gc-7vw4, GHSA-gqvv-2mrq-wpjv,
  GHSA-g6gw-c38x-mqfc, GHSA-crvj-82cr-hjcx, GHSA-hxh3-vqpv-xpqv,
  GHSA-5r4p-p66f-jhc7, GHSA-4m76-xfj5-7975, GHSA-h7mg-cq63-vhpq,
  GHSA-46wx-v44x-9hh2, GHSA-4h7h-rv7c-7m2v, GHSA-3gg2-335m-rxc6.
- `@hono/node-server` 1.19.17 -> 2.1.11: GHSA-rmxm-3fg6-px4f,
  GHSA-jpvv-r467-5p4w. v2 drops Node 18 and the Vercel adapter
  (https://github.com/honojs/node-server/releases/tag/v2.0.0); neither is
  used here, the server runs Node 20 and CI Node 22.
- `@aws-sdk/xml-builder` 3.972.27 -> 3.972.45 (through `@aws-sdk/client-kms`),
  which no longer pulls in `fast-xml-parser` 5.7.3: GHSA-474x-hrwr-fgx4,
  GHSA-7cfw-w2rf-f3jc.
- `vitest` 4.1.5 -> 4.1.12 (dev only): GHSA-82fw-gwwq-j7x9, GHSA-qxg6-89mg-rqv8.
- `@x402/hono` and `@x402/evm` 2.5.0 -> 2.34.0. Nothing under `src/` imports
  either package; the changelogs from 2.5.0 to 2.34.0
  (https://github.com/x402-foundation/x402/blob/6db240ae6b70fd8b5bc9eb02b9224c53a9d664da/typescript/packages/http/hono/CHANGELOG.md,
  .../mechanisms/evm/CHANGELOG.md, .../core/CHANGELOG.md,
  .../extensions/CHANGELOG.md) list breaking changes only for SIWX origin
  binding, EVM auth-capture, batch-settlement storage, the ERC-6492 factory
  setting and Algorand network ids, none of which this service uses.

## Unreleased — 2026-12-06 (ops ADOPT-2-FREETIER)

- Free calls on the priced read routes: 10 per proven identity and calendar
  month (UTC), at most 20 per /24 (IPv6 /48) and UTC day across identities.
  Identity is a wallet signature (`x-moltrust-wallet`,
  `x-moltrust-wallet-timestamp`, `x-moltrust-wallet-signature`, EIP-191 over
  `moltrust-free/v1\nMETHOD\nPATH\nADDRESS\nTIMESTAMP`), the MolTrust gate
  headers with a verified proof, or the `X-API-Key` of a registered, unrevoked
  agent. Anonymous requests have no allowance and are answered as before.
  Credential issuance is never free.
- Counted in `x402_free_calls` (created on demand). A counter that cannot be
  read means a normal 402, never a free call.
- Every 402 body carries `freeTier`: `remaining_free`, `reset_at`,
  `attestation_url`, `status`. The `PAYMENT-REQUIRED` header is unchanged.
- A free answer carries `X-MolTrust-Free-Tier` and
  `X-MolTrust-Charged: no; reason=free_tier`; a non-2xx answer or an empty hit
  gives the free call back.
- `/moltrust/gate-stats` reports `free_calls` by outcome; `/api/info` describes
  the free tier.

## 1.6.0 — 2026-10-16

- A 402 now carries a `moltrustGate` block with the gate's `reason` and
  `detail` for this request.
- On `attestation_missing`, and only there, the block carries `invite`:
  `register_url`, `challenge_url`, `referrer_did`, `source` and one sentence on
  how to register for free. `referrer_did` is `MOLTRUST_GATE_OPERATOR_DID`;
  unset or not a `did:moltrust` identifier means no invite.
- `gate_decisions.invited` records whether the 402 for a request carried an
  invite (migration `2026-10-16_gate_decisions_invited.sql`). The row is now
  written once the request has left the middleware, so a paid request is never
  counted as invited.
- `/moltrust/gate-stats` reports `invited_402s` since process start.
- Version aligned: `package.json` said 1.3.0 while the service reported 1.5.0.
  Both now say 1.6.0.

Earlier changes are in the git history only.
