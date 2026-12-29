// Invariant (docs/invariants/db-columns-written.md): MoltGuard reads no database
// column that nobody writes.
//
// Reads every SQL text in the source and compares the columns it names with the
// columns some INSERT or UPDATE fills. MoltGuard shares its database with
// moltrust-api and the agents, so columns filled there are listed below.
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const ROOT = join(import.meta.dirname, '..');

// Columns that MoltGuard reads and does not write itself, each with its writer.
// An entry needs a statement that fills the column, not a migration that
// creates it. A database default counts for ids and creation times, where the
// default is the value. An entry nobody reads fails below.
type Columns = Record<string, Record<string, string>>;
const API = 'moltrust-api app/';
const DEFAULT = 'database default';
const WRITTEN_ELSEWHERE: Columns = {
  agent_payer: { did: API + 'accounts.py', payer_ref: API + 'accounts.py' },
  agents: {
    did: API + 'main.py, registration',
    public_key_hex: API + 'main.py, registration and key change',
    revoked_at: API + 'main.py, revocation of a DID',
    revocation_reason: API + 'main.py, revocation of a DID',
    wallet_address: API + 'main.py, wallet binding',
  },
  api_keys: { key: API + 'main.py, signup', owner_did: API + 'main.py, signup' },
  billing_subscriptions: {
    active: API + 'billing.py', payer_ref: API + 'billing.py', tier: API + 'billing.py',
  },
  brands: { id: DEFAULT },
  credentials: {
    id: DEFAULT,
    subject_did: API + 'main.py, issuance',
    expires_at: API + 'main.py, issuance',
    revoked: 'default false; set by hand in the database, moltrust-api has no route for it',
  },
  did_bridges: {
    chain: API + 'main.py, bridge', external_did: API + 'main.py, bridge',
    moltrust_did: API + 'main.py, bridge', wallet_address: API + 'main.py, bridge',
  },
  endorsements: {
    endorsed_did: API + 'swarm/endorsement.py', endorser_did: API + 'swarm/endorsement.py',
    skill: API + 'swarm/endorsement.py',
  },
  gate_decisions: { ts: DEFAULT },
  gate_sources: { ts: DEFAULT },
  hackathon_keys: { created_at: DEFAULT, active: 'default true; the organisers switch a key off by hand' },
  ip_geo_cache: { ip_prefix: API + 'main.py', ip_org: API + 'main.py', ip_country: API + 'main.py' },
  outcome_records: {
    flag_id: 'moltrust-api agents/outcome_tracker.py',
    price_at_settlement: 'moltrust-api agents/outcome_tracker.py',
    settled_at: 'moltrust-api agents/outcome_tracker.py',
    settlement_outcome: 'moltrust-api agents/outcome_tracker.py',
  },
  products: { id: DEFAULT, created_at: DEFAULT },
  resellers: { id: DEFAULT, created_at: DEFAULT },
  skill_credentials: {
    issued_at: DEFAULT,
    anchor_tx: API + 'skill_anchor.py', anchor_block: API + 'skill_anchor.py',
  },
  trust_score_cache: { did: API + 'swarm/trust_score.py' },
  vc_challenges: { id: DEFAULT },
  x402_authorizations: { seen_at: DEFAULT },
  x402_free_calls: { id: DEFAULT, ts: DEFAULT },
};

// Tables whose rows may be read with a wildcard, each with the reason. A wildcard
// names no column, so the comparison above does not see what it returns: until
// 2026-12 `GET /api/flags/:flagId` answered three columns nobody fills that way.
const WILDCARDS: Record<string, string> = {
  brands: 'services/salesguard.ts picks the fields by name',
  prediction_wallets: 'routes/prediction.ts picks the fields by name',
  products: 'services/salesguard.ts picks the fields by name',
  resellers: 'services/salesguard.ts picks the fields by name',
  sas_events: 'routes/action.ts fills every column but the id, which is a database default',
};

const KEYWORDS = new Set(`select distinct from where and or not in is null as on join left right inner outer full cross
  group by having order asc desc nulls first last limit offset insert into values update set delete returning conflict do
  nothing union all any some exists between like ilike case when then else end true false default with interval filter
  over partition excluded using cast date text int integer numeric float bigint boolean timestamptz timestamp jsonb json
  current_timestamp current_date at time zone epoch to`.split(/\s+/));

interface Statement { where: string; sql: string }

/** Text of a string expression; every part that is not fixed becomes ` ? `. */
function sqlText(e: ts.Expression): string | null {
  if (ts.isParenthesizedExpression(e)) return sqlText(e.expression);
  if (ts.isStringLiteralLike(e)) return e.text;
  if (ts.isTemplateExpression(e)) {
    return e.head.text + e.templateSpans.map((s) => ' ? ' + s.literal.text).join('');
  }
  if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const [l, r] = [sqlText(e.left), sqlText(e.right)];
    return l === null && r === null ? null : (l ?? ' ? ') + (r ?? ' ? ');
  }
  return null;
}

const IS_SQL = /^\s*(SELECT\s|INSERT\s+INTO\s|UPDATE\s+\w+\s+(?:(?:AS\s+)?\w+\s+)?SET\s|DELETE\s+FROM\s|WITH\s+\w+\s+AS\s*\()/i;

function statements(name: string, text: string): Statement[] {
  const src = ts.createSourceFile(name, text, ts.ScriptTarget.ES2022, true);
  const out: Statement[] = [];
  const visit = (n: ts.Node): void => {
    const sql = ts.isExpression(n) ? sqlText(n) : null;
    if (sql !== null && IS_SQL.test(sql)) {
      out.push({ where: `${name}:${src.getLineAndCharacterOfPosition(n.getStart()).line + 1}`, sql });
      return;
    }
    ts.forEachChild(n, visit);
  };
  visit(src);
  return out;
}

interface Parsed {
  /** table.column pairs this statement fills */
  writes: Array<[string, string]>;
  /** a column read, with the tables it can belong to */
  reads: Array<{ column: string; tables: string[] }>;
  /** tables read with `*` or `alias.*`; count(*) is none */
  wildcards: string[];
}

function parse(raw: string): Parsed {
  let sql = raw.replace(/--.*$/gm, ' ').replace(/'(?:[^']|'')*'/g, ' ? ')
    .replace(/::\s*\w+(\[\])?/g, ' ').replace(/\$\d+/g, ' ? ').toLowerCase();
  const writes: Parsed['writes'] = [];
  const aliases = new Map<string, string>();
  // WITH x AS (…): x is no table. A column read from it is one of the tables inside.
  const steps = new Set(/^\s*with\b/.test(sql)
    ? [...sql.matchAll(/(?:\bwith\s+|,\s*)(\w+)\s+as\s*\(/g)].map((m) => m[1]) : []);

  const insert = /insert\s+into\s+(\w+)\s*\(([^)]*)\)/.exec(sql);
  if (insert) {
    for (const col of insert[2].split(',')) writes.push([insert[1], col.trim()]);
    aliases.set(insert[1], insert[1]);
    sql = sql.replace(insert[0], ' ');
  }
  for (const m of sql.matchAll(/(?<!distinct\s)\b(?:from|join|update)\s+([a-z_]\w*)(?:\s+(?:as\s+)?([a-z_]\w*))?/g)) {
    if (KEYWORDS.has(m[1])) continue;
    aliases.set(m[1], m[1]);
    if (m[2] && !KEYWORDS.has(m[2])) aliases.set(m[2], m[1]);
  }
  // SET a = …, b = …: the names on the left are filled, not read.
  sql = sql.replace(/\bset\b([\s\S]*?)(?=\bwhere\b|\breturning\b|$)/g, (_all, list: string, at: number, whole: string) => {
    // ON CONFLICT DO UPDATE names no table and means the one of the INSERT.
    const target = /\bupdate\s+(\w+)(?:\s+(?:as\s+)?\w+)?\s*$/.exec(whole.slice(0, at))?.[1] ?? insert?.[1];
    return ' set ' + list.replace(/(^|,)\s*(\w+)\s*=(?!=)/g, (_a, sep: string, col: string) => {
      if (target) writes.push([target, col]);
      return `${sep} ? =`;
    });
  });

  const own = new Set([...sql.matchAll(/\bas\s+([a-z_]\w*)/g)].map((m) => m[1]));
  const tables = [...new Set(aliases.values())].filter((t) => !steps.has(t));
  const reads: Parsed['reads'] = [];
  // A name before `(` is a function, one before `=>` an argument of a function.
  for (const m of sql.matchAll(/(?<![\w.])(?:([a-z_]\w*)\s*\.\s*)?([a-z_]\w*|\*)(?!\w|\s*\(|\s*\.|\s*=>)/g)) {
    const [, alias, column] = m;
    if (column === '*' || alias === 'excluded') continue;
    if (alias && steps.has(aliases.get(alias) ?? alias)) {
      if (!own.has(column)) reads.push({ column, tables });
    } else if (alias) {
      reads.push({ column, tables: [aliases.get(alias) ?? alias] });
    } else if (!KEYWORDS.has(column) && !aliases.has(column) && !own.has(column) && !steps.has(column)) {
      reads.push({ column, tables });
    }
  }
  // A bare * stands for the tables of its own FROM, behind RETURNING for the table
  // that is written. A WITH step is no table: the statement inside is read itself.
  const wildcards = [...sql.matchAll(/(\bselect\s+(?:distinct\s+)?|\breturning\s+|,\s*)(?:([a-z_]\w*)\s*\.\s*)?\*/g)]
    .flatMap((m) => {
      if (m[2]) return [aliases.get(m[2]) ?? m[2]];
      if (m[1].startsWith('returning')) {
        const target = [...sql.slice(0, m.index).matchAll(/\b(?:update|delete\s+from)\s+([a-z_]\w*)/g)]
          .map((t) => t[1]).filter((t) => !KEYWORDS.has(t)).at(-1) ?? insert?.[1];
        return target ? [target] : [];
      }
      const from = /\bfrom\b[\s\S]*?(?=\b(?:where|group|order|limit|union)\b|\)|$)/.exec(sql.slice(m.index))?.[0] ?? '';
      return [...from.matchAll(/(?:\bfrom|\bjoin|,)\s+([a-z_]\w*)(?!\w|\s*\()/g)].map((t) => t[1]);
    })
    .filter((t) => !steps.has(t));
  return { writes, reads, wildcards };
}

/** Reads without a writer, as `file:line table.column`. Also reports which listed entries were needed. */
function unwritten(all: Statement[], elsewhere: Columns) {
  const parsed = all.map((s) => ({ ...s, ...parse(s.sql) }));
  const written = new Set(parsed.flatMap((p) => p.writes.map(([t, c]) => `${t}.${c}`)));
  const needed = new Set<string>();
  const missing = new Set<string>();
  for (const { where, reads } of parsed) {
    for (const { column, tables } of reads) {
      if (tables.some((t) => written.has(`${t}.${column}`))) continue;
      const listed = tables.filter((t) => elsewhere[t]?.[column]);
      if (listed.length === 0) missing.add(`${where} ${tables.join('|') || '?'}.${column}`);
      for (const t of listed) needed.add(`${t}.${column}`);
    }
  }
  return { missing: [...missing], needed };
}

const source = (readdirSync(ROOT, { recursive: true }) as string[])
  .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
  .flatMap((f) => statements(relative(ROOT, join(ROOT, f)), readFileSync(join(ROOT, f), 'utf8')));

/** Tables read with a wildcard, as `file:line table`. */
const wildcards = (all: Statement[]) =>
  all.flatMap((s) => parse(s.sql).wildcards.map((t) => `${s.where} ${t}`));

const WRITER = "q('INSERT INTO notes (id, body) VALUES ($1, $2)');";
const FIRES: Record<string, [string, string]> = {
  'a column no statement fills': ["q('SELECT envelope FROM notes WHERE id = $1');", 'notes.envelope'],
  'only in WHERE': ["q('SELECT body FROM notes WHERE envelope IS NOT NULL');", 'notes.envelope'],
  'only in ORDER BY': ["q('SELECT body FROM notes ORDER BY sent_at DESC');", 'notes.sent_at'],
  'through an alias': ["q('SELECT n.envelope FROM notes n');", 'notes.envelope'],
  'inside a function': ["q('SELECT count(envelope) FROM notes');", 'notes.envelope'],
  'in a template': ['q(`SELECT envelope FROM notes ${w}`);', 'notes.envelope'],
  'in a joined string': ["q('SELECT envelope FROM notes WHERE ' + col + ' = $1');", 'notes.envelope'],
  'filled in another table only': ["q('INSERT INTO other (envelope) VALUES ($1)'); q('SELECT envelope FROM notes');", 'notes.envelope'],
  'inside a WITH step': ["q('WITH a AS (SELECT envelope FROM notes) SELECT count(*) FROM a');", 'notes.envelope'],
  'taken out of a WITH step': ["q('WITH a AS (SELECT * FROM notes) SELECT x.envelope FROM a x');", 'notes.envelope'],
  'filled by an UPDATE of another table in the same statement': ["q('WITH a AS (UPDATE other o SET envelope = $1 RETURNING 1) INSERT INTO notes (id) SELECT 1 FROM a'); q('SELECT envelope FROM notes');", 'notes.envelope'],
  'a table nobody fills': ["q('SELECT body FROM letters');", 'letters.body'],
};
const SILENT: Record<string, string> = {
  'a filled column': "q('SELECT body FROM notes WHERE id = $1');",
  'filled by an UPDATE': "q('UPDATE notes SET seen = TRUE WHERE id = $1'); q('SELECT seen FROM notes');",
  'filled by an upsert': "q('INSERT INTO notes (id) VALUES ($1) ON CONFLICT (id) DO UPDATE SET seen = EXCLUDED.seen'); q('SELECT seen FROM notes');",
  'filled by an UPDATE with an alias': "q('UPDATE notes n SET seen = TRUE WHERE n.id = $1'); q('SELECT seen FROM notes');",
  'a filled column out of a WITH step': "q('WITH a AS (SELECT * FROM notes), b AS (SELECT count(*) AS n FROM a) SELECT a.body, b.n FROM a, b');",
  'a named argument': "q('SELECT body FROM notes WHERE id > now() - make_interval(days => $1)');",
  'an output name': "q('SELECT count(*)::int AS total FROM notes ORDER BY total');",
  'a value that looks like a column': "q(\"SELECT body FROM notes WHERE body = 'envelope'\");",
  'text that is no SQL': "log('selecting the envelope from the list');",
};
const WILD: Record<string, [string, string[]]> = {
  'all columns': ["q('SELECT * FROM notes');", ['notes']],
  'through an alias': ["q('SELECT n.*, l.body FROM notes n JOIN letters l ON l.id = n.id');", ['notes']],
  'after a named column': ["q('SELECT l.body, n.* FROM notes n JOIN letters l ON l.id = n.id');", ['notes']],
  'returned by an INSERT': ["q('INSERT INTO notes (id) VALUES ($1) RETURNING *');", ['notes']],
  'returned by an UPDATE': ["q('UPDATE notes SET seen = TRUE WHERE id = $1 RETURNING *');", ['notes']],
  'inside a WITH step, once': ["q('WITH a AS (UPDATE notes SET seen = TRUE RETURNING *) SELECT * FROM a');", ['notes']],
  'of a joined table': ["q('SELECT * FROM notes n JOIN letters l ON l.id = n.id WHERE n.id = $1');", ['notes', 'letters']],
  'not of a function': ["q('WITH a AS (SELECT * FROM unnest($1::text[]) AS t(id)) INSERT INTO notes (id) SELECT a.id FROM a');", []],
  'not in a count': ["q('SELECT COUNT(*) FROM notes');", []],
  'not in a product': ["q('SELECT price * amount FROM notes');", []],
};
const check = (code: string) => unwritten(statements('x.ts', `${WRITER}\n${code}`), {}).missing;

describe('no column is read that nobody writes', () => {
  it.each(Object.entries(FIRES))('finds: %s', (_name, [code, column]) => {
    expect(check(code).map((m) => m.split(' ')[1])).toEqual([column]);
  });
  it.each(Object.entries(SILENT))('stays silent: %s', (_name, code) => {
    expect(check(code)).toEqual([]);
  });

  it.each(Object.entries(WILD))('wildcard: %s', (_name, [code, tables]) => {
    expect(wildcards(statements('x.ts', code)).map((w) => w.split(' ')[1])).toEqual(tables);
  });

  const { missing, needed } = unwritten(source, WRITTEN_ELSEWHERE);
  it('every column read in src/ has a writer', () => {
    expect(source.length).toBeGreaterThan(80); // the scan must not pass by finding nothing
    expect(missing).toEqual([]);
  });
  it('a wildcard is read only from the listed tables, and each listed table still is', () => {
    const found = wildcards(source);
    expect(found.filter((w) => !WILDCARDS[w.split(' ')[1]])).toEqual([]);
    const tables = new Set(found.map((w) => w.split(' ')[1]));
    expect(Object.keys(WILDCARDS).filter((t) => !tables.has(t))).toEqual([]);
  });
  it('every listed column is still read and still written only elsewhere', () => {
    const listed = Object.entries(WRITTEN_ELSEWHERE).flatMap(([t, cols]) => Object.keys(cols).map((c) => `${t}.${c}`));
    expect(listed.filter((c) => !needed.has(c))).toEqual([]);
  });
});
