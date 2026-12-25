// Which chain MoltGuard is paid on: one table, one switch.
//
// Until 2026-12-23 the offer in the 402 named Base mainnet from constants of
// its own, while the check of the payment read CONFIG.network, and CONFIG went
// to Base Sepolia whenever BASE_ADDR was missing. A test build could therefore
// offer one network and check another, and a lost BASE_ADDR line changed the
// chain of the whole service (ops X402-CONF-FIX-1213).
//
// Now chain id, CAIP-2 id and the USDC contract with its signing domain stand
// here and nowhere else. The network is chosen by MOLTGUARD_NETWORK alone.
// Unset means Base mainnet; an unknown value stops the start, because guessing
// a chain is guessing whether a payment is worth anything.

import type { Address } from 'viem';

export interface PaymentNetwork {
  chainId: number;
  /** CAIP-2 id, as x402 v2 names a network. */
  id: string;
  /** The name x402 v1 uses in X-PAYMENT. */
  v1Name: string;
  /** For people. */
  label: string;
  isTestnet: boolean;
  defaultRpcUrl: string;
  /**
   * The USDC contract and the EIP-712 domain it signs under. The name differs
   * between the two contracts ("USD Coin" and "USDC", read from name() on
   * 2026-12-23), so an address without its name yields signatures that never
   * verify.
   */
  usdc: { address: Address; name: string; version: string };
}

export const BASE: PaymentNetwork = {
  chainId: 8453,
  id: 'eip155:8453',
  v1Name: 'base',
  label: 'Base',
  isTestnet: false,
  defaultRpcUrl: 'https://mainnet.base.org',
  usdc: { address: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', name: 'USD Coin', version: '2' },
};

export const BASE_SEPOLIA: PaymentNetwork = {
  chainId: 84532,
  id: 'eip155:84532',
  v1Name: 'base-sepolia',
  label: 'Base Sepolia',
  isTestnet: true,
  defaultRpcUrl: 'https://sepolia.base.org',
  usdc: { address: '0x036CbD53842c5426634e7929541eC2318f3dCF7e', name: 'USDC', version: '2' },
};

export const PAYMENT_NETWORKS: readonly PaymentNetwork[] = [BASE, BASE_SEPOLIA];

/** The network with this CAIP-2 id. Throws for one we have no USDC contract for. */
export function paymentNetwork(id: string): PaymentNetwork {
  const found = PAYMENT_NETWORKS.find((n) => n.id === id);
  if (!found) {
    throw new Error(`Unknown payment network "${id}", expected one of ${PAYMENT_NETWORKS.map((n) => n.id).join(', ')}`);
  }
  return found;
}

/** MOLTGUARD_NETWORK, a CAIP-2 id. Unset or empty: Base mainnet. */
export function configuredNetwork(value: string | undefined = process.env.MOLTGUARD_NETWORK): PaymentNetwork {
  const id = (value ?? '').trim();
  return id === '' ? BASE : paymentNetwork(id);
}
