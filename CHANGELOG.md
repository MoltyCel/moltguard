# Changelog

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
