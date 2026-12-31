// Runs before every test file (vitest.config.ts): a status list register that
// grants every position and knows no revocation, so that the tests of the issuing
// routes need no moltrust-api. credential-names-status.test.ts takes this back and
// tests the real module.
import { vi } from 'vitest';

vi.mock('../src/services/credential-status.js', async (original) => {
  let next = 0;
  return {
    ...(await original<typeof import('../src/services/credential-status.js')>()),
    reserveStatus: async () => {
      const idx = String(next++);
      return ['revocation', 'suspension'].map((statusPurpose) => {
        const statusListCredential = `https://api.moltrust.ch/status-lists/${statusPurpose}/1`;
        return {
          id: `${statusListCredential}#${idx}`, type: 'BitstringStatusListEntry', statusPurpose,
          statusListIndex: idx, statusListCredential,
        };
      });
    },
    credentialRevocationOf: async () => null,
    revokedReferences: async () => new Map(),
  };
});
