// MT Skill Verification routes — audit, issue, verify endpoints
import { Hono } from 'hono';
import { internalError } from '../lib/internal-error.js';
import { getClientIp } from '../middleware/clientIp.js';
import { requireHolderBinding } from '../services/challenge.js';
import { REVOCATION_UNAVAILABLE, revocationOf, type Revocation } from '../services/revocation.js';
import { VerifiedSkillCredentialSchema } from '../schemas/VerifiedSkillCredential.js';
import {
  fetchSkillMd,
  canonicalSkillHash,
  auditSkill,
  issueVerifiedSkillVC,
  getVCByHash,
  getVCsByAuthor,
  checkAuditRateLimit,
  anchorAtIssuance,
  storeVC,
  getAnchorInfo,
  CHECK_REGISTRY,
  computeRegistryChecksum,
  parseFrontmatter,
  getEcosystemTrustScore,
  AUDITOR_VERSION,
  SkillFetchError,
  SKILL_URL_RULE,
  parseSkillUrl,
  recordAudit,
  normalizeSkillHash,
  getAuditByHash,
  credentialExistsForHash,
  type AuditProfile,
} from '../services/skill.js';

const app = new Hono();

// Free: service info
app.get('/skill/info', (c) => {
  return c.json({
    service: 'MT Skill Verification',
    version: '1.0.0',
    auditorVersion: AUDITOR_VERSION,
    description: 'Cryptographic trust infrastructure for AI agent skills. Audits SKILL.md for security risks and issues VerifiedSkillCredentials. Each one is anchored on Base after issuance, usually within minutes.',
    documentation: 'https://moltrust.ch/skills.html',
    endpoints: {
      free: [
        'GET /skill/info — This endpoint',
        'GET /skill/schema — VerifiedSkillCredential JSON schema',
        'GET /skill/audit?url=<github-url> — Security audit (5/hr/IP); github.com repository or raw.githubusercontent.com file URL only',
        'GET /skill/verify/:skillHash — Verify skill by hash',
        'GET /skill/verify/did/:did — All VCs for an author DID',
        'GET /skill/anchor/:skillHash — Anchor transaction of a credential, null until it is mined',
      ],
      paid: [
        'POST /vc/skill/issue — Issue VerifiedSkillCredential ($5 USDC via x402)',
      ],
    },
    // Derived from CHECK_REGISTRY, not typed out again. The hand-written list
    // named seven checks while the auditor ran ten — secrets_scan,
    // a2a_discovery_scan and mcp_scan were missing — and both endpoints
    // reported the same version while disagreeing about what that version
    // does. A caller who audits the checklist before trusting the score got a
    // shorter list than the one that ran, which is the wrong direction for a
    // service whose argument is that you can check its work.
    auditChecks: CHECK_REGISTRY.map((c) => c.display_name),
    auditCheckCount: CHECK_REGISTRY.length,
    passingScore: 70,
    credentialExpiry: '90 days',
    // Was /docs/skill-hash-spec, which has always been a 404: /skill/info is
    // a public contract and pointed at a page that never existed.
    hashSpec: 'https://moltrust.ch/skill-hash-spec.html',
  });
});

// Free: return schema
app.get('/skill/schema', (c) => {
  return c.json({
    schema: VerifiedSkillCredentialSchema,
    version: '1.0.0',
    description: 'W3C Verifiable Credential schema for MT Skill Verification',
    documentation: 'https://moltrust.ch/skills.html',
    _meta: { service: 'moltguard', module: 'mt-skill' },
  });
});

// Free (rate-limited): audit a skill from GitHub
// Optional ?profile=claude_skill to apply Claude-skills-specific rules
// (a2a_discovery_scan downgrades to informational).
app.get('/skill/audit', async (c) => {
  const url = c.req.query('url');
  const profileParam = c.req.query('profile');
  if (!url) {
    return c.json({ error: 'missing_param', message: 'url query parameter is required (GitHub URL)' }, 400);
  }

  // Only GitHub is fetched; checked before the rate limit so a refused URL
  // does not use up the caller's hour. fetchSkillMd checks again, including
  // the resolved address and every redirect.
  try {
    parseSkillUrl(url);
  } catch {
    return c.json({ error: 'invalid_url', message: SKILL_URL_RULE }, 400);
  }

  // Validate profile
  const profile: AuditProfile = profileParam === 'claude_skill' ? 'claude_skill' : 'default';

  // Rate limit: 5 per hour per IP. The client IP comes from getClientIp, which
  // reads forwarding headers only from a trusted proxy, like the other limits.
  const ip = getClientIp(c);
  if (!checkAuditRateLimit(ip)) {
    return c.json({ error: 'rate_limited', message: 'Audit rate limit: 5 per hour. Try again later.' }, 429);
  }

  try {
    const { content, name, version } = await fetchSkillMd(url);
    const skillHash = canonicalSkillHash(content);
    const audit = await auditSkill(content, url, profile);

    // Ecosystem trust score: derived from frontmatter `author:` if it's a MolTrust DID.
    // This is the genuine MolTrust differentiator — a cross-vertical reputation signal
    // that linters can't provide.
    const fm = parseFrontmatter(content);
    const ecosystemTrust = await getEcosystemTrustScore(fm?.author);
    const passed = audit.score >= 70 && !audit.hard_fail;

    // Keep the verdict against the hash so /skill/vet-free can answer for these
    // exact bytes later without a second GitHub fetch. Best-effort: a caller
    // waiting on an audit should not be made to wait on our bookkeeping, nor
    // lose the answer if it fails.
    recordAudit({
      skillHash, skillName: name, skillVersion: version, githubUrl: url, profile,
      score: audit.score, passed, findings: audit.findings, auditorVersion: AUDITOR_VERSION,
    }).catch((e) => console.warn('[skill] recordAudit failed:', e?.message));

    return c.json({
      skillName: name,
      skillVersion: version,
      skillHash,
      repositoryUrl: url,
      profile,
      audit: {
        score: audit.score,
        findings: audit.findings,
        auditorVersion: '1.2.0',
        ...(audit.hard_fail !== undefined && { hard_fail: audit.hard_fail }),
        ...(audit.hard_fail_reason && { hard_fail_reason: audit.hard_fail_reason }),
        ...(audit.vc_issuable !== undefined && { vc_issuable: audit.vc_issuable }),
        ...(audit.mcp_scan && { mcp_scan: audit.mcp_scan }),
      },
      ecosystem_trust_score: ecosystemTrust, // null if author DID unknown / not a MolTrust DID
      passed,
    });
  } catch (e: any) {
    // A repo without a SKILL.md is the ordinary case for this endpoint, not a
    // fault on our side. Only what we did not anticipate is a 500.
    if (e instanceof SkillFetchError) {
      return c.json({ error: e.code, message: e.message }, e.status);
    }
    return internalError(c, 'skill/audit', e);
  }
});

// Paid (x402): issue a VerifiedSkillCredential
app.post('/vc/skill/issue', async (c) => {
  const body = await c.req.json().catch(() => ({} as any));
  const { authorDID, repositoryUrl, authorizationEnvelope, proof } = body;

  if (!authorDID || typeof authorDID !== 'string') {
    return c.json({ error: 'missing_field', message: 'authorDID is required (a DID registered at MolTrust with a public key)' }, 400);
  }
  if (!repositoryUrl || typeof repositoryUrl !== 'string') {
    return c.json({ error: 'missing_field', message: 'repositoryUrl is required (GitHub URL)' }, 400);
  }
  try {
    parseSkillUrl(repositoryUrl);
  } catch {
    return c.json({ error: 'invalid_url', message: SKILL_URL_RULE }, 400);
  }

  // authorDID comes from the body and becomes the credential subject, signed
  // with MoltGuard's key. The caller proves it holds the key registered for
  // that DID before anything is fetched or signed. Payment gates cost, not
  // ownership. A paid request without valid proof never gets here: the
  // issuance precheck (middleware/issuance-proof.ts) refuses it before x402
  // settles. This check stays for the unpaid path and as the nonce consumer.
  const pop = await requireHolderBinding(authorDID, proof, '/vc/skill/issue');
  if (!pop.ok) {
    return c.json({ error: pop.error, message: pop.detail }, pop.status as any);
  }

  try {
    // Fetch and audit
    const { content, name, version } = await fetchSkillMd(repositoryUrl);
    const skillHash = canonicalSkillHash(content);
    const audit = await auditSkill(content, repositoryUrl);

    // One credential per skill hash, so whoever is issued first owns the hash.
    // The file itself names its author: `author: <did>` in the SKILL.md
    // frontmatter, inside the hashed bytes. Only that DID can be issued a
    // credential for these bytes. A first payer who is not the author is
    // refused and the hash stays free for the author.
    // Line endings normalised first: the skill hash ignores CRLF, and so must
    // the author line, or a Windows-saved file would name no author.
    const declaredAuthor = parseFrontmatter(content.replace(/\r\n?/g, '\n'))?.author?.trim();
    if (!declaredAuthor) {
      return c.json({
        error: 'author_not_declared',
        message: 'The SKILL.md frontmatter names no author. Add `author: <your DID>` to the frontmatter, '
          + 'then request issuance for that DID.',
        skillHash,
      }, 422);
    }
    if (declaredAuthor !== authorDID) {
      return c.json({
        error: 'author_mismatch',
        message: 'authorDID is not the author named in the SKILL.md frontmatter. '
          + 'Only the declared author can be issued a credential for this skill.',
        skillHash,
      }, 403);
    }

    if (audit.hard_fail) {
      return c.json({
        error: 'hard_fail',
        message: audit.hard_fail_reason || 'Audit hard fail — credential issuance blocked',
        audit: { score: 0, findings: audit.findings },
        passed: false,
      }, 403);
    }

    if (audit.score < 70) {
      return c.json({
        error: 'audit_failed',
        message: `Audit score ${audit.score}/100 is below the minimum threshold of 70`,
        audit: {
          score: audit.score,
          findings: audit.findings,
        },
        passed: false,
      }, 403);
    }

    // Check if VC already exists for this hash
    const existing = await getVCByHash(skillHash);
    if (existing) {
      return c.json({
        error: 'already_issued',
        message: 'A VerifiedSkillCredential already exists for this skill hash',
        credential: existing,
      }, 409);
    }

    // Issue VC
    const vc = await issueVerifiedSkillVC({
      authorDID,
      skillName: name,
      skillVersion: version,
      skillHash,
      repositoryUrl,
      audit,
      authorizationEnvelope,
    });

    // moltrust-api anchors what it finds in the table, so only a stored
    // credential is told that its anchor follows.
    const stored = await storeVC(vc);

    return c.json({ ...vc, anchor: anchorAtIssuance(skillHash, stored) }, 201);
  } catch (e: any) {
    if (e instanceof SkillFetchError) {
      return c.json({ error: e.code, message: e.message }, e.status);
    }
    return internalError(c, 'vc/skill/issue', e);
  }
});

// Free: verify a skill by its canonical hash
// Free: what the checks said about exactly these bytes.
//
// The audit is a pure function of the file, so once a hash has been audited the
// verdict can be handed back without fetching GitHub again and without the
// caller spending anything. This is the self-use half of the line: it tells you
// whether to install a skill. The signed credential you show a third party is
// /vc/skill/issue and stays paid.
app.get('/skill/vet-free/:skillHash', async (c) => {
  const skillHash = normalizeSkillHash(c.req.param('skillHash'));
  if (!skillHash) {
    return c.json({
      error: 'invalid_hash',
      message: 'Expected a canonical skill hash: sha256:<64 hex chars>',
    }, 400);
  }

  const row = await getAuditByHash(skillHash);
  if (!row) {
    return c.json({
      error: 'not_audited',
      message: 'No audit on record for this hash. Run GET /skill/audit?url=<repo> first.',
      skillHash,
    }, 404);
  }

  return c.json({
    skillHash: row.skill_hash,
    skillName: row.skill_name,
    skillVersion: row.skill_version,
    repositoryUrl: row.github_url,
    profile: row.profile,
    audit: {
      score: row.score,
      findings: row.findings,
      auditorVersion: row.auditor_version,
    },
    passed: row.passed,
    auditedAt: row.audited_at,
    // Whether a signed credential exists for these bytes — not the credential
    // itself. That one is /skill/verify/:skillHash.
    credentialIssued: await credentialExistsForHash(skillHash),
  });
});

app.get('/skill/verify/:skillHash', async (c) => {
  const skillHash = c.req.param('skillHash');
  const vc = await getVCByHash(skillHash);

  if (!vc) {
    return c.json({
      verified: false,
      message: 'No VerifiedSkillCredential found for this skill hash',
    }, 404);
  }

  // Check expiry
  const expired = new Date(vc.expirationDate) < new Date();

  // The author's DID can be revoked while the credential still holds. No verdict
  // when that cannot be read.
  let authorRevoked: Revocation | null;
  try {
    authorRevoked = await revocationOf(vc.credentialSubject.id);
  } catch {
    return c.json({ verified: null, error: 'revocation_status_unavailable' }, 503);
  }

  return c.json({
    verified: !expired && !authorRevoked,
    expired,
    authorRevoked,
    credential: vc,
  });
});

// Free: list all VCs for an author DID
app.get('/skill/verify/did/:did', async (c) => {
  const did = decodeURIComponent(c.req.param('did'));
  const vcs = await getVCsByAuthor(did);

  let authorRevoked: Revocation | null;
  try {
    authorRevoked = await revocationOf(did);
  } catch {
    return c.json(REVOCATION_UNAVAILABLE, 503);
  }

  return c.json({
    authorDID: did,
    authorRevoked,
    credentials: vcs,
    total: vcs.length,
  });
});



// Check anchor status for a skill VC
app.get('/skill/anchor/:skillHash', async (c) => {
  const skillHash = c.req.param('skillHash');
  const info = await getAnchorInfo(skillHash.startsWith('sha256:') ? skillHash : 'sha256:' + skillHash);
  return c.json({
    skillHash,
    anchored: info.anchor_tx !== null,
    anchor_tx: info.anchor_tx,
    anchor_block: info.anchor_block,
  });
});


// GET /audit/checks — full check registry with all metadata
app.get("/audit/checks", (c) => {
  return c.json({
    version: AUDITOR_VERSION,
    check_count: CHECK_REGISTRY.length,
    checksum: computeRegistryChecksum(),
    generated_at: new Date().toISOString(),
    checks: CHECK_REGISTRY,
  });
});

// GET /audit/version — lightweight drift-check
app.get("/audit/version", (c) => {
  return c.json({
    version: AUDITOR_VERSION,
    check_count: CHECK_REGISTRY.length,
    checksum: computeRegistryChecksum(),
    generated_at: new Date().toISOString(),
  });
});
export default app;
