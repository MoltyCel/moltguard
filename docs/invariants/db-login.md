# Invariant: MoltGuard logs in to PostgreSQL without a password

Since 2026-12-23. MoltGuard and its database run on one host. PostgreSQL can
recognise a local client by the operating system account it runs under (`peer`
authentication over the Unix socket), so no fixed secret is needed.

- Without configuration MoltGuard connects to the socket in
  `/var/run/postgresql`.
- `MOLTGUARD_DB_URL` can name another host, port, user or database. With a
  password in it the service does not start.
- An address of the server on this host (`localhost`, 127.0.0.1 or ::1, port
  5432) is read as its socket. Over TCP that server asks for a password.
- If the server asks for a password, the connection fails. `PGPASSWORD` and the
  password file are not used.
- `src/services/db.ts` is the only file that opens database connections.
- Sessions carry `application_name = moltguard`.

The test `src/invariants/db-login.test.ts` runs the real pool against a stand-in
server and records what the client sends. It cannot see the host: which method
the server applies is decided there, in `pg_hba.conf`.

## Origin

ops FIX-ASVS-DB-ZUGANG-1223, from the ASVS 5.0 review of 2026-12-21 (V13.2.1).
