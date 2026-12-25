// Did the answer to a paid request leave the server?
// (docs/invariants/paid-answer-lost.md)
//
// Judged on the response object of the Node server alone. If the connection
// closed before the header was written, the caller got no byte of the answer.
// Once the header is written the answer counts as delivered, whatever happens
// on the way: a caller must not be able to read an answer and claim it was
// lost. An answer lost after that point stays lost.
import type { Context } from 'hono';
import type { ServerResponse } from 'node:http';

/**
 * Run `reopen` if the connection is closed, now or at any time before the
 * header of the answer is written. True if it was closed already, which means
 * that the answer has no reader. Without a Node response (app.request in
 * tests) or without `reopen` the answer counts as delivered.
 */
export async function reopenIfLost(c: Context, reopen: (() => Promise<void>) | undefined): Promise<boolean> {
  const outgoing = (c.env as { outgoing?: ServerResponse } | undefined)?.outgoing;
  if (!outgoing || !reopen) return false;
  if (outgoing.destroyed) {
    await reopen();
    return true;
  }
  outgoing.once('close', () => {
    if (!outgoing.headersSent) void reopen();
  });
  return false;
}
