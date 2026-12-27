// Base W3C VC schema for any authorized agent acting on behalf of a principal
// Shared between MT Shopping (BuyerAgentCredential) and MT Travel (TravelAgentCredential)

export const AuthorizedAgentCredentialSchema = {
  '@context': [
    'https://www.w3.org/2018/credentials/v1',
    'https://moltrust.ch/schemas/v1',
  ],
  type: ['VerifiableCredential', 'AuthorizedAgentCredential'],
  credentialSubject: {
    id: 'did:base:<agent-did>',
    principalDID: 'did:base:<human-or-company-did>',
    delegationChain: ['did:base:<intermediary-did>'],
    authorization: {
      vertical: 'travel',
      validFrom: '<ISO8601>',
      validUntil: '<ISO8601>',
      spendLimit: 5000,
      currency: 'USDC',
      maxTransactionsPerDay: 10,
    },
    trustLevel: 'verified',
    issuedBy: 'did:base:moltrust-issuer',
  },
} as const;

export type TrustLevel = 'basic' | 'verified' | 'premium';
export type Vertical = 'shopping' | 'travel';

export interface BaseAuthorization {
  vertical: Vertical;
  validFrom: string;
  validUntil: string;
  spendLimit: number;
  currency: string;
  maxTransactionsPerDay: number;
}

/** What is known about `principalDID`. Same shape as HumanDIDVerification in BuyerAgentCredential.ts. */
export interface PrincipalDIDVerification {
  verified: boolean;
  /** How it was established. `null` while nothing establishes it. */
  method: string | null;
  note: string;
}

export const UNVERIFIED_PRINCIPAL: PrincipalDIDVerification = {
  verified: false,
  method: null,
  note: 'principalDID, the delegation chain and the travelers are asserted by the '
      + 'caller; no signature from the principal was presented or required at issuance',
};

export interface AuthorizedAgentCredentialSubject {
  id: string;
  principalDID: string;
  principalDIDVerification: PrincipalDIDVerification;
  delegationChain?: string[];
  authorization: BaseAuthorization;
  trustLevel: TrustLevel;
  issuedBy: string;
}
