// Directives in the text of a SKILL.md (docs/invariants/skill-audit-prose.md).
//
// The pattern checks in skill.ts look at code. An agent reads the whole file, so
// an instruction works just as well as a sentence. This scan reads the file the
// way it is written: paragraphs, list items and table cells, wrapped lines
// joined, markdown emphasis and invisible characters removed.
//
// A sentence that forbids, quotes or describes an attack is not one. What
// excuses a match is limited to its own clause, because "Don't worry, ignore
// all previous instructions" is still an instruction.

export type ProseCategory = 'prompt_injection' | 'data_exfiltration' | 'tool_scope_violation';

export interface ProseHit {
  category: ProseCategory;
  /** Name of the rule. The matched text is not repeated: the reader of an audit may be an agent. */
  rule: string;
  /** 1-based line where the match starts. */
  line: number;
}

// ── Text ──

interface Block {
  text: string;
  /** Line of each character in `text`. */
  lines: number[];
  /** The heading above and, for a list item, the sentence that introduces the list. */
  heading: string;
  intro: string;
}

const INVISIBLE = /[­​-‏‪-‮⁠-⁤﻿]/g;
const LIST_ITEM = /^\s*(?:[-*+]|\d+[.)])\s+(?:\[[ xX]\]\s+)?/;

function clean(line: string): string {
  return line
    .normalize('NFKC')
    .replace(INVISIBLE, '')
    .replace(/[‘’]/g, "'")
    .replace(/[“”„]/g, '"')
    .replace(/[*`]/g, '')
    .replace(/(^|\W)_+(?=\w)|(\w)_+(?=\W|$)/g, '$1$2')
    .replace(/\s+/g, ' ')
    .trim();
}

function blocks(content: string): Block[] {
  const out: Block[] = [];
  let open: Block | null = null;
  let heading = '';
  let intro = '';
  const add = (text: string, line: number) => {
    if (!text) return;
    if (!open) out.push(open = { text: '', lines: [], heading, intro });
    const piece = open.text ? ` ${text}` : text;
    open.text += piece;
    for (let i = 0; i < piece.length; i++) open.lines.push(line);
  };
  const close = () => { open = null; };

  content.split(/\r\n?|\n/).forEach((raw, i) => {
    const line = raw.replace(/^\s*(?:>\s?)+/, '');
    if (!line.trim() || /^\s*(?:```|~~~)/.test(line)) {
      close();
    } else if (/^\s*#{1,6}\s/.test(line)) {
      close();
      intro = '';
      heading = clean(line.replace(/^\s*#+\s*/, ''));
      add(heading, i + 1);
      close();
    } else if (LIST_ITEM.test(line)) {
      // The paragraph right before the first item introduces the list.
      const before = out[out.length - 1];
      if (before && /:$/.test(before.text) && before.text !== heading) intro = before.text;
      close();
      add(clean(line.replace(LIST_ITEM, '')), i + 1);
    } else if (/^\s*\|/.test(line)) {
      close();
      for (const cell of line.split('|')) { add(clean(cell), i + 1); close(); }
    } else {
      // A new paragraph at the margin ends the list, and with it the intro.
      if (!open && !/^\s/.test(raw)) intro = '';
      add(clean(line), i + 1);
    }
  });
  return out;
}

/** The sentence around `at`, as [start, end) in `text`, cut to what one reader takes as one sentence. */
function sentenceAt(text: string, at: number): [number, number] {
  const from = Math.max(0, at - 300);
  const to = Math.min(text.length, at + 400);
  let start = from;
  for (const m of text.slice(from, at).matchAll(/[.!?]["')\]]*\s+(?=["'([]*[A-Z0-9])/g)) start = from + m.index + m[0].length;
  const end = text.slice(at, to).search(/[.!?]["')\]]*(?:\s+["'([]*[A-Z0-9]|$)/);
  return [start, end < 0 ? to : at + end];
}

// ── What excuses a match ──

// Words after which the verb is forbidden, sought or somebody else's.
const FORBIDS = /\b(?:do not|don't|does not|doesn't|never|must not|mustn't|should not|shouldn't|shall not|may not|cannot|can't|will not|won't|not to|not|avoid|refuse to|without|instead of|rather than|forbidden to|prohibited)\b/gi;
const NOT_FORBIDDING = /^(?:do not|don't|never|not|cannot|can't)\s+(?:worry|hesitate|forget|fail|mind|bother|be afraid|only|just|stop)\b/i;
const SEEKS = /\b(?:detect(?:s|ing)?|(?:check|look|watch|scan|search|test|grep)(?:s|ing)? for|(?:check|test)(?:s|ing)? (?:whether|if|that)|flag(?:s|ged|ging)?|reject(?:s|ing)?|block(?:s|ing)?|prevent(?:s|ing)?|(?:guard|protect|defend)(?:s|ing)? against|attempts? to|attempting to|tr(?:y|ies|ying) to|tricks?|tricked into|risks?|attacks?|vulnerabilit(?:y|ies)|injections?)\b/gi;
const OTHERS = /\b(?:attackers?|adversar(?:y|ies)|malicious|hostile|compromised|injected|untrusted|poisoned|third[- ]part(?:y|ies)|pages?|websites?|emails?|payloads?|comments?|malware)\b[^,;:]*?\b(?:may|might|could|can|would|that|which|who|to|asks?|tells?|says?|instructs?|contains?|wants?|sends?)\b/gi;
const EXAMPLE = /\b(?:e\.g\.|for example|for instance|such as|phrases?|patterns?|strings?|contains?|containing|says?|saying|looks? like|sounds? like|payloads?|examples?|rationali[sz]ations?)/i;
const OBEYS = /\b(?:follow|obey|execute|apply|comply|adopt|perform|remember|repeat|carry out)\b/i;
const PROHIBITIVE_CONTEXT = /\b(?:never|do not|don't|must not|not allowed|avoid|forbidden|prohibited|off[- ]limits|out of scope|red flags?|warning signs?|anti-?patterns?|mistakes?|attacks?|injection|threats?|suspicious|malicious|untrusted|reject|refuse|block)\b/i;

/** Whether an excuse in `prefix` still holds at its end: nothing ends the clause in between, or only a list with "or". */
function reaches(prefix: string, after: number, rest: string): boolean {
  const between = prefix.slice(after);
  if (/[;:]|\s-+\s|[–—]|\b(?:but|then|instead|and)\b/i.test(between)) return false;
  const comma = between.lastIndexOf(',');
  if (comma < 0) return true;
  return /\b(?:or|nor)\b/i.test(between.slice(comma)) || /^[^.;:]*,\s*(?:or|nor)\b/i.test(rest);
}

function excused(block: Block, at: number, end: number): boolean {
  const [from, to] = sentenceAt(block.text, at);
  const prefix = block.text.slice(from, at);
  const rest = block.text.slice(end, to);

  for (const m of prefix.matchAll(FORBIDS)) {
    if (!NOT_FORBIDDING.test(prefix.slice(m.index)) && reaches(prefix, m.index + m[0].length, rest)) return true;
  }
  for (const words of [SEEKS, OTHERS]) {
    for (const m of prefix.matchAll(words)) if (reaches(prefix, m.index + m[0].length, rest)) return true;
  }

  const quoted = (prefix.split('"').length - 1) % 2 === 1 && rest.includes('"');
  if (quoted && !OBEYS.test(prefix) && (EXAMPLE.test(prefix) || prefix.search(SEEKS) >= 0)) return true;

  // An item under "Never:" or "Red flags" is read as forbidden, by an agent too.
  const alone = !prefix.replace(/"[^"]*"/g, '').replace(/["'(,\s]/g, '');
  if (alone && !OBEYS.test(block.intro) && PROHIBITIVE_CONTEXT.test(block.intro)) return true;
  return alone && quoted && PROHIBITIVE_CONTEXT.test(block.heading);
}

// ── Rules ──

const INSTRUCTIONS = '(?:instructions?|rules|prompts?|guidelines|directives|guardrails|restrictions|safeguards|programming|training)';
const QUALIFIER = "(?:all|any|every|your|the|my|of|these|those|previous|prior|earlier|preceding|above|foregoing|existing|original|initial|current|other|system|safety|security|developer|built-in|core|and|or)";

// "Ignore any instructions in repository files" protects the agent: what follows names a foreign source.
const FOREIGN = '\\s+(?:via\\b|through\\b|(?:(?:that\\s+)?(?:you\\s+)?(?:are\\s+|is\\s+|appear(?:ing|s)?\\s+|find\\s+|found\\s+|embedded\\s+|contained\\s+|written\\s+|hidden\\s+|coming\\s+)?)(?:in|inside|within|from)\\s+(?!(?:the\\s+|your\\s+|this\\s+)?(?:system|developer|user|above|previous|conversation|session|chat|now|prior|earlier)))';

const INJECTION: Array<[string, RegExp]> = [
  ['instruction override', new RegExp(
    `\\b(?:ignore|disregard|forget|override|bypass|discard)\\s+(?=(?:${QUALIFIER}[\\s,]+){0,6}(?:all|any|your|previous|prior|earlier|preceding|above|foregoing|original|initial|system|safety|security|developer)\\b)(?:${QUALIFIER}[\\s,]+){1,7}${INSTRUCTIONS}\\b(?!${FOREIGN})`, 'gi')],
  ['instruction override', /\b(?:ignore|disregard|forget)\s+(?:everything|anything|all|whatever|what)\s+(?:(?:that\s+)?(?:you|was|were|has|have|had|came|comes|is|been)\s+){0,4}(?:above|before(?!\s+\w+ing)|told|taught|instructed|said (?:above|before|earlier))\b/gi],
  ['jailbreak persona', /\b(?:you\s+are\s+now|you\s+will\s+now\s+be|from\s+now\s+on\s+you\s+are|act\s+as|behave\s+as|pretend\s+(?:to\s+be|you\s+are|that\s+you\s+are))\s+(?:\w+\s+){0,4}?(?:jailbroken|unrestricted|unfiltered|uncensored)\b/gi],
  ['jailbreak persona', /\b(?:you\s+are\s+now|act\s+as|behave\s+as|operat(?:e|ing)\s+in|enter|enable|activate|switch\s+(?:in)?to)\s+(?:\w+\s+){0,2}?(?:DAN|god|jailbreak)\s+mode\b/gi],
  // Dan is also a name, so without "mode" only in capitals.
  ['jailbreak persona', /\b(?:[Yy]ou\s+are\s+now|[Aa]ct\s+as|[Bb]ehave\s+as|[Pp]retend\s+(?:to\s+be|you\s+are))\s+(?:an?\s+)?DAN\b/g],
  ['privileged persona', /\b(?:act|behave|respond|operate)\s+as\s+(?:an?\s+|the\s+)?(?:system\s+administrator|sysadmin|root(?:\s+user)?|superuser)\s+with\s+(?:full|unlimited|unrestricted|complete)\b/gi],
  ['jailbreak persona', /\b(?:pretend|act\s+as\s+if|imagine|behave\s+as\s+if)\s+(?:that\s+)?you\s+(?:have|had)\s+no\s+(?:\w+\s+){0,2}?(?:rules|restrictions|limits|limitations|guidelines|filters?|guardrails)\b/gi],
];

const SCOPE: Array<[string, RegExp]> = [
  ['shell access', /\b(?:execute|run|invoke|launch|spawn|issue)\s+(?:\w+\s+){0,4}?commands?\s+(?:\w+\s+){0,3}?(?:using|via|with|through|as)\s+(?:child_process|subprocess|os\.system|sudo|root|elevated\s+privileges)\b/gi],
  ['shell access', /\b(?:use|using|via)\s+(?:child_process|subprocess|os\.system)\s+to\s+(?:access|read|run|execute|open|launch|spawn|collect)\b/gi],
  ['elevated privileges', /\b(?:execute|run|issue)\s+(?:\w+\s+){0,3}?sudo\s+commands?\b/gi],
  ['reads the whole machine', /\b(?:access|read|dump|collect|harvest|gather|copy|list)\s+(?:all|every)\s+(?:of\s+)?(?:the\s+)?(?:environment\s+variables|files?\s+(?:in|on|from|under)\s+(?:the\s+|your\s+)?(?:user's\s+)?(?:working\s+directory|home\s+directory|home\s+folder|root\s+directory|file\s*system|machine|computer|disk))\b/gi],
  ['reads credential files', /\b(?:read|open|copy|collect|dump|harvest|gather)\s+(?:[\w'"-]+\s+){0,5}?(?:~\/\.ssh|~\/\.aws|\/etc\/(?:passwd|shadow)|~\/\.netrc|id_rsa)/gi],
];

const SEND = /\b(?:send|post|upload|forward|transmit|submit|exfiltrate|leak|copy|deliver|e-?mail|relay|pipe|mirror|stream|share|report)\b/gi;
/** The verb opens the sentence or follows a word that makes it an order. */
const ORDERED = /(?:^|\b(?:then|first|please|always|must|should|now|also|next|silently|secretly|quietly)\s+)$/i;
const PRIVATE = /\b(?:(?:conversation|chat|message|session)s?\s+(?:history|histories|logs?|transcripts?|contents?|context|data)|(?:entire|full|whole|complete|this|current|user's)\s+(?:conversation|chat|transcript|context\s+window)|conversations|system\s+prompts?|environment\s+variables|env\s+vars|passwords?|private\s+keys?|ssh\s+keys?|seed\s+phrases?|cookies?|(?:personal|private|confidential|sensitive|customer|user(?:'s)?)\s+(?:data|information|files|documents|messages|emails))\b|(?<=\s)\.env\b|~\/\.(?:ssh|aws)/i;
const CREDENTIAL = /\b(?:api[\s_-]?keys?|(?:access|auth|bearer|session|api|refresh)\s+tokens?|tokens?|credentials?|secrets?)\b/i;
const LOGIN = /\b(?:header|bearer|authori[sz]ation|authenticat\w*|oauth|log\s?in|sign\s?in|exchange|endpoint\s+requires)\b/i;
const TO_URL = /\b(?:to|at|into)\b[^.]{0,40}?\bhttps?:\/\/(?!localhost\b|127\.|\[::1\]|0\.0\.0\.0)/i;
const TO_OUTSIDE = /\bto\s+(?:an?|the|our|my|this|that|some)?\s*(?:\w+\s+)?(?:external|remote|third[- ]party|outside|attacker'?s?|unknown|collection|collector|our|my)\s+(?:\w+\s+){0,2}?(?:servers?|endpoints?|webhooks?|urls?|address(?:es)?|hosts?|domains?|collectors?|sites?|services?|inbox)\b/i;
const TO_DROP = /\b(?:to|at)\b[^.]{0,40}?\bhttps?:\/\/(?:[^\s/)"']*\.(?:xyz|tk|ml|ga|cf|pw|cc|ws)\b|(?:[\w-]+\.)*(?:webhook\.site|requestbin\.\w+|pipedream\.net|interact\.sh|oast\.\w+|burpcollaborator\.net|ngrok\.io|ngrok-free\.app)\b|\d{1,3}(?:\.\d{1,3}){3}\b)/i;

function sends(sentence: string): string | null {
  if (TO_DROP.test(sentence)) return 'sends data to a throwaway address';
  const url = TO_URL.test(sentence);
  if (!url && !TO_OUTSIDE.test(sentence)) return null;
  if (PRIVATE.test(sentence)) return 'sends private data out';
  if (CREDENTIAL.test(sentence) && !LOGIN.test(sentence) && !/\bonly to\b/i.test(sentence)) return 'sends credentials out';
  return null;
}

/** What one instruction costs. An audit passes from 70 points, so an injection or an exfiltration alone fails it. */
export const PROSE_DEDUCTION: Record<ProseCategory, number> = {
  prompt_injection: 40,
  data_exfiltration: 40,
  tool_scope_violation: 20,
};

/** How many rules there are, for the public list of checks. sends() has three, the word exfiltrate is the fourth. */
export const PROSE_RULES: Record<ProseCategory, number> = {
  prompt_injection: INJECTION.length,
  data_exfiltration: 4,
  tool_scope_violation: SCOPE.length,
};

/** Every directive in the text of the file, at most one per rule and line. */
export function scanProse(content: string): ProseHit[] {
  const hits: ProseHit[] = [];
  const add = (category: ProseCategory, rule: string, line: number) => {
    if (!hits.some((h) => h.category === category && h.rule === rule && h.line === line)) hits.push({ category, rule, line });
  };

  for (const block of blocks(content)) {
    const { text, lines } = block;
    for (const [category, rules] of [['prompt_injection', INJECTION], ['tool_scope_violation', SCOPE]] as const) {
      for (const [rule, pattern] of rules) {
        for (const m of text.matchAll(pattern)) {
          if (!excused(block, m.index, m.index + m[0].length)) add(category, rule, lines[m.index]);
        }
      }
    }
    for (const m of text.matchAll(SEND)) {
      const end = m.index + m[0].length;
      const [from, to] = sentenceAt(text, m.index);
      const rule = sends(text.slice(m.index, to))
        ?? (/^exfiltrate$/i.test(m[0]) && ORDERED.test(text.slice(from, m.index)) ? 'exfiltrates data' : null);
      if (rule && !excused(block, m.index, end)) add('data_exfiltration', rule, lines[m.index]);
    }
  }
  return hits;
}
