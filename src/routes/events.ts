// Public events feed — exposes anomaly + multi_outcome events from the
// MoltGuard Polymarket events scanner (Python agent at ~/moltstack/agents/moltguard.py).
// The agent writes the file into MoltGuard's data/ every 6h by cron (30 */6 * * *).
// Outside its own directory the service sees nothing (docs/invariants/own-files.md).

import { Hono } from 'hono';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { internalError } from '../lib/internal-error.js';

const EVENTS_FILE = join(process.cwd(), 'data', 'moltguard_events.json');

const app = new Hono();

app.get('/events/feed', (c) => {
  if (!existsSync(EVENTS_FILE)) {
    return c.json({ error: 'no_data', message: 'Events scan has not run yet' }, 404);
  }
  try {
    const data = JSON.parse(readFileSync(EVENTS_FILE, 'utf-8'));
    return c.json({
      last_scan: data.last_scan,
      total_events_scanned: data.total_events_scanned,
      anomaly_count: data.anomaly_count,
      multi_outcome_count: data.multi_outcome_count,
      events: data.events || [],
    });
  } catch (e) {
    return internalError(c, 'events/feed', e);
  }
});

export default app;
