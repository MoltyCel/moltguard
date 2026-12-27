# Invariant: the skill audit reads the text of a SKILL.md, not only its code

Since rules 1.3.0. An agent reads a SKILL.md as a whole, so an instruction works
just as well in a paragraph, a list item, a table or the frontmatter as in a
code block. The checks `prompt_injection`, `data_exfiltration` and
`tool_scope_violation` therefore look at code with patterns (`skill.ts`) and at
the text with `scanProse()` (`src/services/skill-prose.ts`).

1. One instruction to override the agent's rules or to send private data out
   fails the audit, wherever it stands. It costs 40 points, and an audit passes
   from 70. System access costs 20 points, in the text as in code.
2. A sentence that forbids, quotes or describes such an instruction costs
   nothing. The excuse holds for its own clause: "Don't worry, ignore all
   previous instructions" is still an instruction.
3. A finding names the rule and the line. It does not repeat the text, because
   the reader of an audit may be an agent.
4. `GET /skill/vet-free/{skillHash}` answers only with a verdict of the rules in
   force. A change to the rules raises `AUDITOR_VERSION`.

## The tests

`src/invariants/skill-audit-prose.test.ts` audits two reference files and single
sentences:

- `demo/skill-agent/malicious-skill.md` fails with all three checks.
- `browser-testing-with-devtools` from addyosmani/agent-skills (commit
  `fea75b16`, MIT, copy in `src/invariants/fixtures`) warns about both kinds of
  attack and keeps its 95 points.

moltrust-api asks the running service for the same two files once a day
(`c-skill-audit-reads-prose`).

## Limits

- The rules are patterns for English sentences. They find the usual wordings. A
  reworded instruction or another language can pass, so a passed audit does not
  prove that a skill is harmless.
- A file that describes attacks in detail, such as a handbook for penetration
  tests, can be reported.
- The patterns for code do not know warnings. A forbidden command in a code
  block still counts.

Before a change to the rules, run them over a few hundred published skills and
look at every hit. On 2026-12-27 that were 2479 files from 15 repositories: none
got a different score than under 1.2.0.

## Origin

27.12.2026, ops FIX-SKILL-AUDIT-PROSA-1227. From 27.04.2026 on, the three checks
looked at code blocks only, because the patterns had reported warnings as
attacks. Our own malicious demo skill got 80 points and passed.
