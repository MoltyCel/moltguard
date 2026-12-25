// MT Salesguard — W3C Verifiable Credential Schemas

import type { StatusEntry } from '../services/credential-status.js';

/**
 * What is known about the brand, carried next to every brand name we sign or
 * return.
 *
 * `POST /salesguard/brand/register` hands a key to anyone who sends a name and a
 * domain. The key shows that a later request comes from the same registrant. It
 * does not show that the registrant owns the name or the domain, and nothing
 * else in this service checks that. Same idea as UNVERIFIED_HUMAN in
 * BuyerAgentCredential.ts.
 *
 * When a proof of the domain exists, its result goes here and `brandVerified`
 * becomes true for that brand; readers keep the same field.
 */
export interface BrandMark {
  brandVerified: boolean;
  brandVerificationNote: string;
}

export const UNPROVEN_BRAND: BrandMark = {
  brandVerified: false,
  brandVerificationNote: 'brand name and domain are asserted by the registrant; no proof of '
    + 'ownership was presented or required',
};

// ── ProductProvenanceCredential ──

export const ProductProvenanceCredentialSchema = {
  '@context': [
    'https://www.w3.org/2018/credentials/v1',
    'https://moltrust.ch/schemas/salesguard/v1',
  ],
  type: ['VerifiableCredential', 'ProductProvenanceCredential'],
  credentialSubject: {
    id: 'did:web:api.moltrust.ch:brands:<brand_id>',
    productId: '<product_id>',
    productName: '<product_name>',
    brand: '<brand_name>',
    brandDid: 'did:web:api.moltrust.ch:brands:<brand_id>',
    brandDomain: '<brand_domain>',
    brandVerified: false,
    brandVerificationNote: '<why>',
    issuedAt: '<ISO8601>',
  },
} as const;

export interface ProductProvenanceSubject extends BrandMark {
  id: string;
  productId: string;
  productName: string;
  brand: string;
  brandDid: string;
  brandDomain: string;
  issuedAt: string;
}

export interface ProductProvenanceCredential {
  '@context': string[];
  type: string[];
  issuer: { id: string; name: string };
  issuanceDate: string;
  expirationDate: string;
  credentialSubject: ProductProvenanceSubject;
  credentialStatus: StatusEntry[];
  proof: {
    type: string;
    created: string;
    verificationMethod: string;
    proofPurpose: string;
    jws: string;
  };
}

// ── AuthorizedResellerCredential ──

export const AuthorizedResellerCredentialSchema = {
  '@context': [
    'https://www.w3.org/2018/credentials/v1',
    'https://moltrust.ch/schemas/salesguard/v1',
  ],
  type: ['VerifiableCredential', 'AuthorizedResellerCredential'],
  credentialSubject: {
    id: '<reseller_did>',
    authorizedBy: 'did:web:api.moltrust.ch:brands:<brand_id>',
    brandName: '<brand_name>',
    brandVerified: false,
    brandVerificationNote: '<why>',
    authorizedSkus: ['<sku1>', '<sku2>'],
    expiresAt: '<ISO8601>',
  },
} as const;

export interface AuthorizedResellerSubject extends BrandMark {
  id: string;
  authorizedBy: string;
  brandName: string;
  authorizedSkus: string[];
  expiresAt: string;
}

export interface AuthorizedResellerCredential {
  '@context': string[];
  type: string[];
  issuer: { id: string; name: string };
  issuanceDate: string;
  expirationDate: string;
  credentialSubject: AuthorizedResellerSubject;
  credentialStatus: StatusEntry[];
  proof: {
    type: string;
    created: string;
    verificationMethod: string;
    proofPurpose: string;
    jws: string;
  };
}
