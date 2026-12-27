#!/usr/bin/env node
// Brings the rows of brands and hackathon_keys that hold a key itself into the
// form the service writes: `sha256:` plus digest (src/lib/api-key-store.ts,
// docs/invariants/stored-keys-digest.md).
//
// No key changes and nobody needs a new one. The service finds both kinds of
// row, so it needs no restart.
//
//   cd ~/moltguard
//   node scripts/hash_stored_keys.mjs                    dry run, read-only transaction
//   node scripts/hash_stored_keys.mjs --apply            convert, one transaction
//   node scripts/hash_stored_keys.mjs --restore          way back, dry run
//   node scripts/hash_stored_keys.mjs --restore --apply
//   node scripts/hash_stored_keys.mjs --drop-rescue --apply   remove the way back
//
// The way back. A digest cannot be turned into its key, so --apply first writes
// the converted keys, encrypted, to a rescue file, and the key that opens it to
// a second file in another directory, both 0600. --restore is needed before the
// service goes back to a commit without the lookup by digest. Keys issued since
// that commit exist as digests only and stay so. As long as both files exist,
// somebody with access to this account can read the old keys; --drop-rescue
// ends that.
//
// Prints counts only, never a key, a digest or an address.
// Exit 0: done, or nothing to do. Exit 1: refused, nothing was changed.
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, realpathSync, unlinkSync, writeSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import pg from 'pg';

const PREFIX = 'sha256:';
/** Same as storedForm() in src/lib/api-key-store.ts; the test compares them. */
export const digestOf = (key) => PREFIX + createHash('sha256').update(key, 'utf8').digest('base64url');

// The digest once more, computed by PostgreSQL: a second implementation has to
// agree before a row is overwritten.
const SQL_DIGEST = `'${PREFIX}' || translate(rtrim(encode(sha256(convert_to(api_key, 'UTF8')), 'base64'), '='), '+/', '-_')`;

// What the service issues. A key of another shape may be guessable, and a digest
// does not protect a guessable key, so the dry run counts them.
const ISSUED = { brands: /^sg_[0-9a-f]{32}$/, hackathon_keys: /^mt_hack_[0-9a-f]{32}$/ };
const TABLES = Object.keys(ISSUED);

export class Refused extends Error {}

/** Outside ~/backups and the checkouts, and in two directories. */
export const rescuePlace = (home = homedir()) => ({
  file: join(home, '.local/state/stored-key-rescue/keys.enc'),
  key: join(home, '.config/stored-key-rescue/open.key'),
});

/** Creates `path` with 0600 and gets it to disk. Never overwrites. */
function writeNew(path, data) {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const fd = openSync(path, 'wx', 0o600);
  try {
    writeSync(fd, data);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function dropRescue(place) {
  for (const path of [place.key, place.file]) if (existsSync(path)) unlinkSync(path);
}

function readRescue(place) {
  if (!existsSync(place.file) || !existsSync(place.key)) throw new Refused('no way back: a rescue file is missing');
  try {
    const box = readFileSync(place.file);
    const open = createDecipheriv('aes-256-gcm', readFileSync(place.key), box.subarray(0, 12), { authTagLength: 16 });
    open.setAuthTag(box.subarray(12, 28));
    return JSON.parse(Buffer.concat([open.update(box.subarray(28)), open.final()]).toString('utf8'));
  } catch {
    throw new Refused('the rescue file cannot be opened with this key');
  }
}

function writeRescue(keys, place) {
  const secret = randomBytes(32);
  const iv = randomBytes(12);
  const seal = createCipheriv('aes-256-gcm', secret, iv, { authTagLength: 16 });
  const text = JSON.stringify(keys);
  const body = Buffer.concat([seal.update(text, 'utf8'), seal.final()]);
  writeNew(place.key, secret);
  writeNew(place.file, Buffer.concat([iv, seal.getAuthTag(), body]));
  if (JSON.stringify(readRescue(place)) !== text) throw new Refused('the rescue file does not read back');
}

async function rewrite(client, table, changes) {
  for (const [from, to] of changes) {
    const { rowCount } = await client.query(`UPDATE ${table} SET api_key = $2 WHERE api_key = $1`, [from, to]);
    if (rowCount !== 1) throw new Refused(`${table}: ${rowCount} rows hold the same value, expected 1`);
  }
}

async function convert(client, apply, place) {
  const counts = {};
  const keys = {};
  for (const table of TABLES) {
    const { rows } = await client.query(`SELECT api_key, ${SQL_DIGEST} AS digest FROM ${table} ORDER BY api_key`);
    const open = rows.filter((r) => !r.api_key.startsWith(PREFIX));
    if (open.some((r) => r.digest !== digestOf(r.api_key))) throw new Refused('PostgreSQL computes another digest');
    keys[table] = open.map((r) => r.api_key);
    if (new Set(keys[table]).size !== open.length) throw new Refused(`${table}: two rows hold the same key`);
    counts[table] = {
      rows: rows.length,
      digest: rows.length - open.length,
      to_convert: open.length,
      other_shape: open.filter((r) => !ISSUED[table].test(r.api_key)).length,
    };
  }
  if (!apply || TABLES.every((t) => keys[t].length === 0)) return counts;

  if (existsSync(place.file) || existsSync(place.key)) {
    throw new Refused('a rescue file of an earlier run exists; --restore or --drop-rescue first');
  }
  try {
    writeRescue(keys, place);
    for (const table of TABLES) await rewrite(client, table, keys[table].map((k) => [k, digestOf(k)]));
  } catch (e) {
    // Rolled back by the caller: the tables still hold the keys, and the files
    // of this run serve nothing.
    dropRescue(place);
    throw e;
  }
  return counts;
}

async function giveBack(client, apply, place) {
  const keys = readRescue(place);
  const counts = {};
  for (const table of TABLES) {
    const { rows } = await client.query(`SELECT api_key FROM ${table}`);
    const present = new Set(rows.map((r) => r.api_key));
    const changes = keys[table].map((k) => [digestOf(k), k]).filter(([digest]) => present.has(digest));
    if (apply) await rewrite(client, table, changes);
    counts[table] = {
      in_rescue_file: keys[table].length,
      to_restore: changes.length,
      stay_digest: [...present].filter((v) => v.startsWith(PREFIX)).length - changes.length,
    };
  }
  return counts;
}

/** One transaction; without `apply` a read-only one. */
export async function run(client, { apply = false, restore = false } = {}, place = rescuePlace()) {
  await client.query(apply ? 'BEGIN' : 'BEGIN READ ONLY');
  try {
    // hackathon_keys belongs to another role than brands; say so in the dry run.
    for (const table of TABLES) {
      const { rows } = await client.query("SELECT has_table_privilege($1, 'UPDATE') AS may", [table]);
      if (!rows[0].may) throw new Refused(`this role may not change ${table}`);
    }
    if (apply) {
      // Writers wait until the commit, readers do not.
      await client.query("SET LOCAL lock_timeout = '10s'");
      await client.query(`LOCK TABLE ${TABLES.join(', ')} IN SHARE ROW EXCLUSIVE MODE`);
    }
    const counts = await (restore ? giveBack : convert)(client, apply, place);
    await client.query('COMMIT');
    return counts;
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  }
}

async function main() {
  const { values } = parseArgs({
    options: { apply: { type: 'boolean' }, restore: { type: 'boolean' }, 'drop-rescue': { type: 'boolean' } },
  });
  const mode = values.apply ? 'applied' : 'dry run';
  if (values.restore && values['drop-rescue']) throw new Refused('--restore and --drop-rescue exclude each other');
  const place = rescuePlace();
  if (values['drop-rescue']) {
    const found = [place.key, place.file].filter((p) => existsSync(p)).length;
    if (values.apply) dropRescue(place);
    console.log(`${mode}: rescue files to remove=${found}`);
    return;
  }
  // The local socket, where the server recognises the account (`peer`).
  const client = new pg.Client({
    host: process.env.PGHOST ?? '/var/run/postgresql',
    user: process.env.PGUSER ?? 'moltstack',
    database: process.env.PGDATABASE ?? 'moltstack',
    application_name: 'hash_stored_keys',
  });
  await client.connect();
  try {
    const counts = await run(client, values, place);
    for (const [table, c] of Object.entries(counts)) {
      console.log(`${mode}: ${table} ${Object.entries(c).map(([k, v]) => `${k}=${v}`).join(', ')}`);
    }
  } finally {
    await client.end();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  main().catch((e) => {
    // A message of the database can quote the row it failed on.
    console.log(`refused, nothing changed: ${e instanceof Refused ? e.message : e.code ?? e.name}`);
    process.exitCode = 1;
  });
}
