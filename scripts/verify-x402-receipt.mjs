#!/usr/bin/env node
// Recompute the digests of a MoltGuard x402 receipt from a saved response.
//
//   node scripts/verify-x402-receipt.mjs <response.json>                        # GET /api/agent/score
//   node scripts/verify-x402-receipt.mjs <response.json> --request <body.json>  # POST /api/molcheck/check
//
// <response.json> is the JSON body the endpoint returned, as saved. It carries
// a `receipt` object (the same receipt is in the X-MolTrust-Receipt header as
// base64 of its canonical JSON):
//
//   { v: 1, endpoint, input_digest, rules, result_digest, service_version,
//     evaluated_at_block, settlement: { tx, block, network } }
//
// Canonical form: JSON with object keys sorted (JavaScript default string
// order, i.e. by UTF-16 code unit), no whitespace, strings and numbers as
// JSON.stringify writes them, arrays in their given order. A digest is
// "sha256:" + lowercase hex of SHA-256 over the UTF-8 bytes.
//
//   GET /api/agent/score
//     input_digest  = sha256 over the wallet address, lowercased, as a bare
//                     string (not JSON-quoted)
//     result_digest = sha256 over canonical JSON of { score, breakdown }
//   POST /api/molcheck/check
//     input_digest  = sha256 over canonical JSON of the request body (needs
//                     --request: the body is not part of the response)
//     result_digest = record.core_digest of the MolCheck record. core_digest
//                     itself is recomputed from record.core with any MolTrust
//                     SDK; this script only checks that the receipt names it.
//
// The settlement part (tx, block) is checked against Base, not here: look the
// transaction up on any Base explorer or RPC and compare the block number and
// the USDC transfer to the payTo address.
//
// No dependencies beyond node:crypto and node:fs.
// Exit 0: every digest matches. 1: a mismatch. 2: unusable input.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v === undefined ? null : v)).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
}

const sha256 = (text) => `sha256:${createHash('sha256').update(text, 'utf8').digest('hex')}`;

function fail(message) {
  console.error(message);
  process.exit(2);
}

const args = process.argv.slice(2);
const requestIndex = args.indexOf('--request');
const requestPath = requestIndex > -1 ? args[requestIndex + 1] : null;
const responsePath = args.find((a, i) => !a.startsWith('--') && (requestIndex === -1 || i !== requestIndex + 1));
if (!responsePath) fail('usage: verify-x402-receipt.mjs <response.json> [--request <body.json>]');

let response;
try {
  response = JSON.parse(readFileSync(responsePath, 'utf8'));
} catch (err) {
  fail(`cannot read ${responsePath}: ${err.message}`);
}
const receipt = response?.receipt;
if (!receipt || receipt.v !== 1) fail('no receipt with v: 1 in the response');

let input;
let result;
if (receipt.endpoint === 'GET /api/agent/score') {
  if (typeof response.wallet !== 'string') fail('response has no wallet');
  input = sha256(response.wallet.toLowerCase());
  result = sha256(canonicalJson({ score: response.score, breakdown: response.breakdown }));
} else if (receipt.endpoint === 'POST /api/molcheck/check') {
  if (!requestPath) fail('POST /api/molcheck/check: pass the request body with --request <body.json>');
  let body;
  try {
    body = JSON.parse(readFileSync(requestPath, 'utf8'));
  } catch (err) {
    fail(`cannot read ${requestPath}: ${err.message}`);
  }
  input = sha256(canonicalJson(body));
  result = response?.record?.core_digest;
  if (typeof result !== 'string') fail('response has no record.core_digest');
} else {
  fail(`unknown endpoint in receipt: ${receipt.endpoint}`);
}

const checks = [
  ['input_digest', input, receipt.input_digest],
  ['result_digest', result, receipt.result_digest],
];
let ok = true;
for (const [name, computed, stated] of checks) {
  const match = computed === stated;
  ok &&= match;
  console.log(`${match ? 'match   ' : 'MISMATCH'} ${name}  computed ${computed}  receipt ${stated}`);
}
console.log(`rules ${receipt.rules}, ${receipt.service_version}, evaluated at block ${receipt.evaluated_at_block ?? 'n/a'}`);
console.log(`settlement ${receipt.settlement?.tx ?? 'n/a'} in block ${receipt.settlement?.block ?? 'n/a'} on ${receipt.settlement?.network ?? 'n/a'}`);
process.exit(ok ? 0 : 1);
