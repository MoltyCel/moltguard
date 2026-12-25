/**
 * Why a request for an AgentTrustCredential is refused for its envelope, or
 * null. The credential is MoltGuard's assessment of a wallet. No principal has
 * granted that wallet anything, so there is no mandate to sign
 * (docs/invariants/assessment-no-mandate.md). Refused rather than dropped: the
 * caller would believe it got what it sent.
 */
export function assessmentEnvelopeProblem(body: unknown): { error: string; message: string } | null {
  const envelope = (body as { authorizationEnvelope?: unknown } | null | undefined)?.authorizationEnvelope;
  if (envelope === undefined || envelope === null) return null;
  return {
    error: 'envelope_not_supported',
    message: 'An AgentTrustCredential assesses a wallet and carries no authorizationEnvelope. Send the request without it.',
  };
}
