// What the SKILL.md itself decides about a credential
// (docs/invariants/skill-file-before-charge.md).
//
// The route asks GitHub for the file, so this cannot sit with the checks on the
// body in lib/issuance-request.ts. The precheck (middleware/issuance-proof.ts)
// runs it between the check of the payment and its settlement and hands the
// result to the handler. The handler runs it only for a request that comes
// without one. A new refusal goes in here, not into the handler: there it would
// run after the payment.
import type { AuditFinding } from '../schemas/VerifiedSkillCredential.js';
import {
  auditSkill, canonicalSkillHash, fetchSkillMd, getVCByHash, parseFrontmatter, SkillFetchError,
} from './skill.js';

export interface SkillFile {
  name: string;
  version: string;
  skillHash: string;
  audit: { score: number; findings: AuditFinding[] };
}
export type SkillRefusal = {
  ok: false;
  status: 400 | 403 | 404 | 409 | 413 | 422 | 502;
  body: { error: string; message: string } & Record<string, unknown>;
};

declare module 'hono' {
  interface ContextVariableMap {
    /** The file the precheck has read and accepted for this request. */
    skill_file: SkillFile;
  }
}

const refuse = (status: SkillRefusal['status'], body: SkillRefusal['body']): SkillRefusal => ({ ok: false, status, body });

/** Fetch and audit the file, and see whether `authorDID` may have a credential for it. */
export async function readSkillFile(
  authorDID: string, repositoryUrl: string,
): Promise<{ ok: true; file: SkillFile } | SkillRefusal> {
  let fetched: Awaited<ReturnType<typeof fetchSkillMd>>;
  try {
    fetched = await fetchSkillMd(repositoryUrl);
  } catch (e) {
    if (e instanceof SkillFetchError) return refuse(e.status, { error: e.code, message: e.message });
    throw e;
  }
  const { content, name, version } = fetched;
  const skillHash = canonicalSkillHash(content);

  // One credential per skill hash, so whoever is issued first owns the hash.
  // The file itself names its author: `author: <did>` in the SKILL.md
  // frontmatter, inside the hashed bytes. Only that DID can be issued a
  // credential for these bytes. A first payer who is not the author is
  // refused and the hash stays free for the author.
  // Line endings normalised first: the skill hash ignores CRLF, and so must
  // the author line, or a Windows-saved file would name no author.
  const declaredAuthor = parseFrontmatter(content.replace(/\r\n?/g, '\n'))?.author?.trim();
  if (!declaredAuthor) {
    return refuse(422, {
      error: 'author_not_declared',
      message: 'The SKILL.md frontmatter names no author. Add `author: <your DID>` to the frontmatter, '
        + 'then request issuance for that DID.',
      skillHash,
    });
  }
  if (declaredAuthor !== authorDID) {
    return refuse(403, {
      error: 'author_mismatch',
      message: 'authorDID is not the author named in the SKILL.md frontmatter. '
        + 'Only the declared author can be issued a credential for this skill.',
      skillHash,
    });
  }

  const audit = await auditSkill(content, repositoryUrl);
  if (audit.hard_fail) {
    return refuse(403, {
      error: 'hard_fail',
      message: audit.hard_fail_reason || 'Audit hard fail — credential issuance blocked',
      audit: { score: 0, findings: audit.findings },
      passed: false,
    });
  }
  if (audit.score < 70) {
    return refuse(403, {
      error: 'audit_failed',
      message: `Audit score ${audit.score}/100 is below the minimum threshold of 70`,
      audit: { score: audit.score, findings: audit.findings },
      passed: false,
    });
  }
  return { ok: true, file: { name, version, skillHash, audit } };
}

/** The refusal for a file that already has its credential, or null. */
export async function alreadyIssued(skillHash: string): Promise<SkillRefusal | null> {
  const existing = await getVCByHash(skillHash);
  return existing && refuse(409, {
    error: 'already_issued',
    message: 'A VerifiedSkillCredential already exists for this skill hash',
    credential: existing,
  });
}

// ── One issuance per file at a time ──

const issuing = new Set<string>();

/**
 * Reserve a skill hash until the returned function is called, or null when
 * another request holds it. Two paid requests for one file would otherwise both
 * find no credential, both settle, and only the first would get one.
 */
export function reserveSkillHash(skillHash: string): (() => void) | null {
  if (issuing.has(skillHash)) return null;
  issuing.add(skillHash);
  return () => { issuing.delete(skillHash); };
}

// ── Reads that end without a payment ──

/**
 * How often per hour one client, and one DID, can have a file read without a
 * settled payment following. A signed authorization costs nothing to make, so
 * the check of the payment alone does not bound the reads. In the memory of the
 * one MoltGuard process, like the limit on GET /skill/audit.
 */
export const UNPAID_READS_PER_HOUR = 10;
const HOUR = 3600_000;
const reads = new Map<string, { count: number; resetAt: number }>();

/**
 * Count one read against every key. `giveBack` takes it out again once the
 * payment has settled; `retryAfter` is in seconds.
 */
export function takeUnpaidRead(keys: string[]): { ok: true; giveBack: () => void } | { ok: false; retryAfter: number } {
  const now = Date.now();
  for (const [key, entry] of reads) if (now > entry.resetAt) reads.delete(key);
  const entries = keys.map((key) => reads.get(key) ?? { count: 0, resetAt: now + HOUR });
  const full = entries.filter((e) => e.count >= UNPAID_READS_PER_HOUR);
  if (full.length > 0) {
    return { ok: false, retryAfter: Math.max(1, Math.ceil((Math.max(...full.map((e) => e.resetAt)) - now) / 1000)) };
  }
  entries.forEach((entry, i) => {
    entry.count += 1;
    reads.set(keys[i], entry);
  });
  return { ok: true, giveBack: () => { for (const entry of entries) entry.count -= 1; } };
}
