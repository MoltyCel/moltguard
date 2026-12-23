// Invariant (docs/invariants/key-register.md): MoltGuard does not start with a
// JWT_SECRET shorter than 32 bytes.
//
// The real entrypoint runs in its own process, in an empty directory so that no
// .env is picked up. "Started" means it answers on its port.
import { describe, it, expect } from 'vitest';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ENTRY = fileURLToPath(new URL('../index.ts', import.meta.url));
const TSX = import.meta.resolve('tsx');
const START_TIMEOUT_MS = 60_000;

function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = createServer().listen(0, '127.0.0.1', () => {
      const { port } = s.address() as AddressInfo;
      s.close(() => resolve(port));
    });
  });
}

/** Start MoltGuard with this secret: 'started', or the exit code and stderr. */
async function start(secret: string): Promise<'started' | { code: number | null; stderr: string }> {
  const cwd = mkdtempSync(join(tmpdir(), 'moltguard-start-'));
  const port = await freePort();
  const child = spawn(process.execPath, ['--import', TSX, ENTRY], {
    cwd,
    // Nothing is inherited except what node needs. The RPC and database
    // addresses are closed local ports: the start must not reach the network.
    env: {
      PATH: process.env.PATH,
      HOME: cwd,
      PORT: String(port),
      BASE_RPC_URL: 'http://127.0.0.1:9',
      MOLTGUARD_DB_URL: 'postgresql://nobody@127.0.0.1:9/none',
      HARNESS_PASSWORD_HASH: '$2a$10$abcdefghijklmnopqrstuv',
      JWT_SECRET: secret,
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += d; });
  let exit: { code: number | null } | null = null;
  const closed = new Promise<void>((resolve) => child.on('close', (code) => { exit = { code }; resolve(); }));

  try {
    const deadline = Date.now() + START_TIMEOUT_MS;
    while (Date.now() < deadline) {
      if (exit) return { ...(exit as { code: number | null }), stderr };
      const up = await fetch(`http://127.0.0.1:${port}/health`).then(() => true, () => false);
      if (up) return 'started';
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`neither started nor stopped in ${START_TIMEOUT_MS} ms: ${stderr}`);
  } finally {
    child.kill('SIGKILL');
    await closed;
    rmSync(cwd, { recursive: true, force: true });
  }
}

describe('start with JWT_SECRET', () => {
  it.each([
    ['5 bytes', 'short'],
    ['31 bytes', 'x'.repeat(31)],
    ['31 bytes padded with blanks', ` ${'x'.repeat(31)} `],
  ])('of %s is refused', async (_name, secret) => {
    const result = await start(secret);
    expect(result).not.toBe('started');
    const { code, stderr } = result as { code: number | null; stderr: string };
    expect(code).toBe(1);
    expect(stderr).toMatch(/JWT_SECRET is shorter than 32 bytes/);
    // The message names the variable, never its value.
    expect(stderr).not.toContain(secret.trim());
  }, START_TIMEOUT_MS + 10_000);

  it('of 32 bytes works', async () => {
    expect(await start('x'.repeat(32))).toBe('started');
  }, START_TIMEOUT_MS + 10_000);
});
