// Types for an authorized agent acting on behalf of a principal, used by the
// TravelAgentCredential. Nothing is issued as an AuthorizedAgentCredential alone.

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
