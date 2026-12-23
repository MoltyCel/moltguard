import { Pool, type PoolConfig, type QueryResult } from "pg";

/** Directory of the PostgreSQL socket on this host. */
const SOCKET_DIR = "/var/run/postgresql";

/**
 * Where the database is. Without configuration: the local socket, where the
 * server recognises MoltGuard by its operating system account (`peer`).
 * MOLTGUARD_DB_URL can name another host, port, user or database, but no
 * password (docs/invariants/db-login.md). The error names the variable, not its
 * value.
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
  return {
    host: decodeURIComponent(url.hostname) || SOCKET_DIR,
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

export async function query(text: string, params?: any[]): Promise<QueryResult> {
  return pool.query(text, params);
}

export default pool;
