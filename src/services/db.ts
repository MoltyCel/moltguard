import { Pool, type PoolConfig, type QueryResult } from "pg";

/** Directory of the PostgreSQL socket on this host. */
const SOCKET_DIR = "/var/run/postgresql";

/**
 * Where the database is. Without configuration: the local socket, where the
 * server recognises MoltGuard by its operating system account (`peer`).
 * MOLTGUARD_DB_URL can name another host, port, user or database, but no
 * password (docs/invariants/db-login.md). An address of the server on this host
 * is reached through its socket, because over TCP that server asks for a
 * password. The error names the variable, not its value.
 */
function target(): PoolConfig {
  const value = process.env.MOLTGUARD_DB_URL;
  if (!value) return { host: SOCKET_DIR, user: "moltstack", database: "moltstack" };
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("MOLTGUARD_DB_URL is not a URL");
  }
  if (url.password || url.searchParams.has("password")) {
    throw new Error("MOLTGUARD_DB_URL must not carry a password");
  }
  const local = ["", "localhost", "127.0.0.1", "[::1]"].includes(url.hostname) && ["", "5432"].includes(url.port);
  return {
    host: local ? SOCKET_DIR : decodeURIComponent(url.hostname),
    ...(url.port && { port: Number(url.port) }),
    user: decodeURIComponent(url.username) || "moltstack",
    database: decodeURIComponent(url.pathname.slice(1)) || "moltstack",
  };
}

const pool = new Pool({
  ...target(),
  application_name: "moltguard",
  // Called only when the server asks for a password. Without it the driver
  // would look in PGPASSWORD and the password file.
  password: () => {
    throw new Error("the server asked for a password, and MoltGuard does not use a password");
  },
  max: 5,
  idleTimeoutMillis: 30000,
});

// The server closes idle connections when it restarts. Without a listener that
// event ends the process; the pool opens a new connection by itself.
pool.on("error", (err) => {
  console.error(`database: idle connection lost: ${err.message}`);
});

export async function query(text: string, params?: any[]): Promise<QueryResult> {
  return pool.query(text, params);
}

const ANSWER_WITHIN_MS = 2000;
let asking: Promise<boolean> | null = null;

/**
 * Whether the database answers a query, known after two seconds at the latest.
 * Callers share the query that is already open: /health is public and has no
 * rate limit, so it must not be able to fill the pool.
 */
export function databaseReachable(): Promise<boolean> {
  asking ??= pool
    .query("SELECT 1")
    .then(() => true, () => false)
    .finally(() => { asking = null; });
  let timer: NodeJS.Timeout;
  const tooLate = new Promise<boolean>((resolve) => {
    timer = setTimeout(() => resolve(false), ANSWER_WITHIN_MS);
  });
  return Promise.race([asking, tooLate]).finally(() => clearTimeout(timer));
}

export default pool;
