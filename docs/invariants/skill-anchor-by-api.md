# Invariant: moltrust-api anchors a skill credential, MoltGuard sends nothing

Since 2026-12-25. A credential from `POST /vc/skill/issue` is anchored on Base
after it was issued. The work is split:

1. MoltGuard stores the credential in `skill_credentials` and answers
   `anchor: {status: "pending", tx: null, reason}`. If the row could not be
   written, the status is `failed`: nobody would find the credential to anchor it.
2. moltrust-api (`app/skill_anchor.py`) reads the rows without an anchor every
   five minutes and sends one transaction each, within `ANCHOR_DAILY_BUDGET`. Its
   calldata is `MolTrust/SkillVC/1 SHA256:<hash>`. It writes `anchor_tx` and
   `anchor_block` once the transaction is mined.
3. `GET /skill/anchor/{skillHash}` shows both columns.

MoltGuard has no key that could pay for a transaction.

- `src/routes/skill.issue-anchor.test.ts` calls the route with no key to be found
  and compares the answer.
- `src/invariants/skill-anchor-by-api.test.ts` reads every file under `src/` and
  `scripts/`. It fails on one that names the wallet key or sends a transaction.
- `c-skill-credentials-anchored` in moltrust-api reports once a day each
  credential that has no anchor an hour after issuance.

## Limits

- MoltGuard does not know whether the API runs or has budget left. `pending`
  says that the credential is in the queue, not that a transaction was sent.
- The source check finds the calls of viem and of Foundry's `cast` by name.

## Origin

ops FIX-SKILL-ANKER-SCHLUESSEL-1225. MoltGuard signed the anchor itself, with the
key of the payment wallet. Since it runs under its own account (2026-12-24
21:17Z) it cannot read that key any more, on purpose. A paid credential would
have been issued with `anchor.status: "no_key"` and never anchored. None was
issued in that time.
