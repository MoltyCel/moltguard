# Invariant: a skill credential refused for its file is not charged

`POST /vc/skill/issue` issues a credential for a SKILL.md on GitHub. Whether it
can depends on the file, so the file is read before the payment is settled. A
paid request goes through these steps:

1. The body and the holder proof (issuance-refused-before-charge.md,
   holder-binding-before-signing.md).
2. The payment is checked and claimed, nothing is settled: the terms and the
   signature of an authorization, or the transfer on Base.
3. One read is counted against the limit below.
4. `readSkillFile()` in `src/services/skill-file.ts` fetches and audits the file.
5. The skill hash is reserved for this request, and `alreadyIssued()` looks for
   an existing credential.
6. The holder proof is checked again, because the read took time.
7. The payment is settled and the handler issues the credential for the file
   from step 4. It does not fetch it a second time.

A refusal in steps 3 to 6 carries `charged: false` and `X-MolTrust-Charged: no`.
The claim from step 2 is given back, so the same payment header can be sent
again: an authorization until its `validBefore`, a direct transfer within ten
minutes of its block.

| refusal | status |
|---|---|
| `skill_md_not_found` | 404 |
| `author_not_declared` | 422 |
| `author_mismatch`, `hard_fail`, `audit_failed` | 403 |
| `already_issued`, `issuance_in_progress` | 409 |
| `skill_md_too_large` | 413 |
| `upstream_unreachable`, `too_many_redirects` | 502 |
| `rate_limited` | 429 with `Retry-After` |
| `skill_check_unavailable` | 503 |

A new refusal that depends on the file goes into `readSkillFile()`.

## The limit on reads

A payment header that does not check out in step 2 causes no read. A signed
authorization of an empty wallet does check out, and costs nothing to make.
Reads that are not followed by a settled payment are therefore limited to ten
per hour for one client and for one DID. The client is the address from
`src/middleware/clientIp.ts`, an IPv6 /64 counts as one. The counter is in the
memory of the one MoltGuard process and a restart clears it.

## The test

`src/invariants/skill-file-before-charge.test.ts` runs the real route behind the
precheck and the x402 middleware and checks:

1. Each refusal of the file: the facilitator is not called, and the answer has
   the status and the fields of the handler alone.
2. The refused payment pays for the corrected file, on both payment rails.
3. The file is read once, before the settlement, and the credential carries the
   hash of what was read.
4. Of two requests at once for the same file one is charged.
5. An unusable payment header or holder proof causes no read.
6. The limit holds for one client with changing DIDs and for one DID from
   changing addresses, and issued credentials do not count.
7. A payment an earlier request has submitted, settled or with an unknown
   outcome, is never answered as uncharged.

## Limits

- An authorization that an earlier request has already submitted
  (settlement-outcome-unknown.md) goes straight to the handler: the money has
  moved or may have. Where the chain shows that it has not, the repeat submits it
  again, and a file that is gone by then is refused after the charge.
- A caller who holds several networks and as many DIDs gets ten reads per hour
  with each of them.

## Origin

ops FIX-SKILL-BEZAHLT-DATEI-1225.
