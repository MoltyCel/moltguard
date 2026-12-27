// Invariant (docs/invariants/skill-anchor-by-api.md): MoltGuard holds no wallet
// key and sends no transaction. moltrust-api anchors the skill credentials.
import { describe, expect, it } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = join(import.meta.dirname, '..', '..');
const SENDS = /BASE_WRITE_KEY|\b(sendTransaction|sendRawTransaction|writeContract|createWalletClient)\b|\bcast\s+send\b|\.foundry\/bin/;

const files = ['src', 'scripts'].flatMap((dir) =>
  readdirSync(join(ROOT, dir), { recursive: true, encoding: 'utf8' })
    .filter((f) => /\.(ts|js|mjs|cjs|py|sh)$/.test(f) && !f.endsWith('.test.ts'))
    .map((f) => `${dir}/${f}`));

describe('no wallet key in MoltGuard', () => {
  it('no file names the key or sends a transaction', () => {
    expect(files.length).toBeGreaterThan(80);
    expect(files.filter((f) => SENDS.test(readFileSync(join(ROOT, f), 'utf8')))).toEqual([]);
  });

  it.each([
    "const k = secretsFileValue('BASE_WRITE_KEY');",
    'await wallet.sendTransaction({ to, value: 0n, data });',
    'await execAsync(`cast send ${to}`);',
  ])('finds %s', (line) => expect(SENDS.test(line)).toBe(true));

  it.each([
    'const data = new TypedDataEncoder();',
    'const receipt = await client.getTransactionReceipt({ hash });',
    'import { recoverMessageAddress } from "viem";',
  ])('leaves %s alone', (line) => expect(SENDS.test(line)).toBe(false));
});
