// Does every route that judges somebody ask for the revocation?
//
//   node dist/scripts/check_verdict_revocation.js
//
// Rule and tables: docs/invariants/verdict-asks-revocation.md. The daily
// selftest on the server runs this against the deployed checkout
// (c-guard-verdict-asks-revocation in moltrust-api). One line per finding, the
// number of findings last. Exit 0 with none, 1 with some, 2 when the sources
// or the tables could not be read, with UNREADABLE instead of a number.
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { check } from '../invariants/verdict-revocation.js';

/** Fewer routes than this means that the scan did not see the service. */
const MIN_ROUTES = 50;

const root = process.argv[2] ?? join(dirname(fileURLToPath(import.meta.url)), '..', '..');
try {
  const { findings, routes } = check(root);
  if (routes < MIN_ROUTES) {
    console.log(`UNREADABLE: only ${routes} routes found under ${root}`);
    process.exitCode = 2;
  } else {
    for (const f of findings) console.log(f);
    console.log(findings.length);
    process.exitCode = findings.length ? 1 : 0;
  }
} catch (e: any) {
  console.log(`UNREADABLE: ${e?.message ?? e}`);
  process.exitCode = 2;
}
