// Where the figures of a prediction record come from. Rule:
// docs/invariants/prediction-credential-source.md.

/** The only platform a record comes from, and the only one an answer or a credential names. */
export const PLATFORM = 'polymarket';

/** Refusal for a request that names another platform; null when it names this one or none. */
export function refusePlatform(platform: unknown): { error: string; message: string } | null {
  if (platform === undefined || platform === PLATFORM) return null;
  return {
    error: 'unsupported_platform',
    message: `Track records are read from Polymarket only. Leave platform out or send "${PLATFORM}".`,
  };
}
