import { query } from './db.js';

const ANSWER_WITHIN_MS = 2000;
let asking: Promise<boolean> | null = null;

/**
 * Whether the database answers a query, known after two seconds at the latest.
 * Callers share the query that is already open: /health is public and has no
 * rate limit, so it must not be able to fill the pool.
 */
export function databaseReachable(): Promise<boolean> {
  asking ??= query('SELECT 1')
    .then(() => true, () => false)
    .finally(() => { asking = null; });
  let timer: NodeJS.Timeout;
  const tooLate = new Promise<boolean>((resolve) => {
    timer = setTimeout(() => resolve(false), ANSWER_WITHIN_MS);
  });
  return Promise.race([asking, tooLate]).finally(() => clearTimeout(timer));
}
