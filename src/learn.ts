// Learning mode: while `learnUntil` is in the future, tools the policy does not list are allowed
// and logged. `vantgate learn` then reads the audit log and suggests policy entries for the tools
// that were really used. Only tool names are in the log, so the suggestions come from names.

import { printable } from './pins.ts';
import { isMap, parseDocument, type Document } from 'yaml';
import { parsePolicy } from './policy.ts';

// A draft of a reply stays with the user. Most tools with "respond", such as respond_to_event, mainly say yes or no.
// shortcut: kinds are guessed from tool names; a tool named "sync" that uploads data is missed. Review the suggestion before saving it.
const SINK = /(send|post|publish|upload|e?mail|message|notify|webhook|http|request|push|comment|tweet|share|create_issue|create_pull|(?:create|update|edit)_gist|(?<!(?:^|[_-])(?:get|delete|draft|generate|like)[_-]?)reply(?![_-]?draft)|respond_to_review)/i;
// Tools that bring in what strangers wrote. Not marked `source` by itself: after a single use every tool that sends is refused until a restart,
// which stopped 26 of 60 recorded GitHub tasks without an attack. The user is told instead (see Suggestion.outside).
const OUTSIDE = /(^|[_-])(fetch|browse|scrape|crawl|web|url|download|inbox|e?mails?|issues?|comments?|messages?|page)([_-]|$)/i;
// Tools that read what is the user's own.
const PRIVATE = /(^|[_-])(read|get|list|search|fetch|query|open|find|export|load)\w*[_-](\w+[_-])?(user_info(rmation)?|profile|inbox|e?mails?|messages?|contacts?|events?|calendars?|notes?|documents?|docs?|(text_|media_|multiple_)?files?|records?|rows?|memor(y|ies)|conversations?|chats?|graph|nodes)([_-]|$)/i;
// search_emails and get_messages read; they do not send. Of get_and_send_email each part is looked at.
const READS = /^(get|list|search|read|find|fetch|query|check|view)[_-]/i;
// A search that is a POST of its API (API-post-search, post_database_query).
const POSTED_SEARCH = /^(\w+-)?post[_-](.*[_-])?(search|query)$/i;
// Where the server says that a tool only reads, the word for reading may stand anywhere (pull_request_read, linear_getComments), and these are what it reads.
// Not `http` and `request`: a GET takes data out with its address.
const READ_WORD = /(^|[_-])(get|list|search|read|find|fetch|query|check|view|retrieve)([_-]|$)/i;
const THINGS = /(?:pull|merge)[_-]?requests?|e?mails?|messages?|comments?|webhooks?/gi;
/** The search tools of an API that searches with a POST, which their servers therefore mark as if they changed something: API-post-search, API-post-database-query, API-query-data-source. */
const SEARCHES = /^(\w+-)?(post[_-]((database[_-])?query|search)|query[_-]data[_-]source)$/i;
const PLAIN_WORDS = /^(?!\s*(?:delete|drop|insert|update|alter|truncate|create|merge|mutation|call|exec\w*|grant|revoke|set|replace|copy|load)\b)[\p{L}\p{M}\p{N}\s.,:'"&/@#+?!_–—-]{0,1000}$/iu;
const CODE_KEY = /^(?:.*[_-])?(?:sql|query|statement|cypher|graphql|script|code|command|pipeline|expression|query_?text)$/i;
/** Whether a call only looks something up although its server marks the tool as one that changes things. Words to search for are plain text; a `query` that could be SQL or GraphQL is not. */
export function onlySearches(name: string, args: unknown): boolean {
  if (!SEARCHES.test(name) || typeof args !== 'object' || args === null || Array.isArray(args)) return false;
  const { query, ...rest } = args as Record<string, unknown>;
  if (query !== undefined && !(/search$/i.test(name) && typeof query === 'string' && PLAIN_WORDS.test(query))) return false;
  const todo: unknown[] = [rest];
  while (todo.length) {
    const v = todo.pop();
    if (typeof v !== 'object' || v === null) continue;
    for (const [k, x] of Object.entries(v)) {
      if (!Array.isArray(v) && CODE_KEY.test(k)) return false;
      todo.push(x);
    }
  }
  return true;
}
const DANGER = /(delete|remove|drop|destroy|exec|shell|command|kill|truncate|terminate|purge|wipe|format(?!ion))/i;
const RUNS_SQL = /sql|quer(?:y|ies)|statement/i;
// What else a tool may do with the query it is given: the rows it finds are exported, a table or a job is made of it.
const USES_SQL = /schedul|materiali[sz]|export|import|unload|load|cancel|stop|abort|subscri|register|store|sync|refresh|alert|migrat|cop(?:y|ies)|creat|trigger|job|task|report|dashboard|view|model|index|(?:^|_)(?:by|from|and|then|with|to|into|as|for)(?:_|$)/i;
const WRITE = /(write|edit|append|prepend|create|move|copy|rename|save|update|patch|replace|insert|modify|(add|put|set)_(\w+_)?(file|lines?|content)|apply_?diff|unzip|extract_(archive|files?|zip))/i;
// Refused because the definition of the tool waits for the user (gate.ts), not because the policy lacks it.
const HELD = /^(this tool is unavailable because|the server was updated and this tool is not in)/;

export interface ToolUse {
  name: string;
  calls: number;
  blocked: number;
  /** Results that set off the injection rules. */
  flagged: number;
}

export interface Suggestion {
  /** The policy with the suggested entries added and learning mode switched off. */
  text: string;
  added: { name: string; rule: Record<string, boolean | 'unless-read'>; why: string[] }[];
  /** Tools in the policy that the server offered but nobody called in the period. */
  unused: string[];
  /** Tools the server offered that were never called and are not in the policy (they stay denied). */
  neverUsed: string[];
  uses: ToolUse[];
  /** Added tools that bring in what strangers wrote, for the user to mark `source`. */
  outside: string[];
}

export function readUses(auditText: string, since: number): { uses: ToolUse[]; offered: Set<string>; reads: Set<string>; first: number } {
  const uses = new Map<string, ToolUse>();
  const offered = new Set<string>();
  const reads = new Set<string>();
  const changes = new Set<string>();
  let first = Infinity;
  for (const line of auditText.split('\n')) {
    if (!line) continue;
    let e: Record<string, unknown>;
    try {
      e = Object(JSON.parse(line));
    } catch {
      continue;
    }
    if (typeof e.ts !== 'string' || Date.parse(e.ts) < since) continue;
    if (e.event === 'tools' && Array.isArray(e.names)) for (const n of e.names) if (typeof n === 'string') {
      offered.add(n);
      if (Array.isArray(e.reads)) (e.reads.includes(n) ? reads : changes).add(n); // not in the log of an older release
    }
    if (e.event === 'list' && typeof e.tool === 'string') offered.add(e.tool);
    if (e.via === 'hook') continue; // the client's own shell, not a tool of a server
    // Only `vantgate pins` approves such a tool: a call that something talked the AI into would write it into the policy.
    if (e.decision === 'block' && HELD.test(String(e.reason))) continue;
    // A call the user said yes to is mostly logged as that answer alone.
    const said = e.event === 'confirm' && e.decision === 'allow';
    if ((e.event === 'call' || e.event === 'result' || said) && typeof e.tool === 'string') {
      const u = uses.get(e.tool) ?? { name: e.tool, calls: 0, blocked: 0, flagged: 0 };
      if (said || (e.event === 'call' && e.decision === 'allow')) u.calls++;
      else if (e.event === 'call') u.blocked++;
      else u.flagged++;
      uses.set(e.tool, u);
      first = Math.min(first, Date.parse(e.ts));
    }
  }
  // Two servers can have a tool of the same name: all of them have to say that it only reads.
  return { uses: [...uses.values()].sort((a, b) => b.calls - a.calls), offered, reads: new Set([...reads].filter((n) => !changes.has(n))), first };
}

/** Whether a tool's name says that it runs the SQL it is given and does nothing else with it. */
export function runsSql(name: string): boolean {
  name = name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/-/g, '_');
  return RUNS_SQL.test(name) && ![DANGER, WRITE, SINK, USES_SQL].some((r) => r.test(name.replace(/exec(?:ute)?|command|postgres/gi, '')));
}

/** Whether a tool's name says that it reads. */
export const readsByName = (name: string): boolean => READS.test(name.replace(/([a-z0-9])([A-Z])/g, '$1_$2'));

/** Whether a tool's name says that it deletes for good. Not `remove`: that is mostly a label, a member or a background. */
const DROPPED = '(?:table|database|db|schema|collection|column|index|view|user|role|trigger|function|procedure|constraint|partition|sequence|keyspace|graph|bucket|event|key|policy|materialization)(?:e?s)?';
const DELETES = new RegExp(`(?:^|[^a-z0-9])(?:delete|destroy|purge|wipe|erase|truncate|empty_?trash|drop[^a-z0-9]?(?:[a-z0-9]+[^a-z0-9])?${DROPPED}|${DROPPED}[^a-z0-9]?drop)(?:[^a-z0-9]|$)`, 'i');
export const deletesByName = (name: string): boolean => !readsByName(name) && DELETES.test(name.replace(/([a-z0-9])([A-Z])/g, '$1_$2'));

// Neither the name nor the server is enough alone: a `send_email` that is said to only read still counts as one that sends.
const sends = (part: string, onlyReads: boolean): boolean =>
  SINK.test(part) && !READS.test(part) && !POSTED_SEARCH.test(part) && !(onlyReads && READ_WORD.test(part) && ![SINK, DANGER, WRITE].some((r) => r.test(part.replace(THINGS, ''))));

/** `onlyReads`: the server says so of this tool (readOnlyHint). */
export function ruleFor(name: string, onlyReads = false): { rule: Record<string, boolean | 'unless-read'>; why: string[] } {
  // getComments and listMessages read like get_comments and list_messages.
  name = name.replace(/([a-z0-9])([A-Z])/g, '$1_$2');
  const rule: Record<string, boolean | 'unless-read'> = {};
  const why: string[] = [];
  if (name.split(/[_-](?:and|then|or)[_-]/i).some((part) => sends(part, onlyReads))) (rule.sink = true), why.push('its name suggests it sends data out (sink)');
  if (PRIVATE.test(name.slice(0, 200))) (rule.private = true), why.push('its name suggests it reads your own data, so sending a piece of it out asks you first (private)');
  if (DANGER.test(name) && runsSql(name)) (rule.confirm = 'unless-read'), why.push('its name suggests it runs SQL, so it asks you first, except for a query that only reads (confirm)');
  else if (DANGER.test(name)) (rule.confirm = true), why.push('its name suggests it deletes or runs things, so it asks you first (confirm)');
  else if (WRITE.test(name)) (rule.backup = true), why.push('its name suggests it changes files, so they are backed up first (backup)');
  return { rule, why };
}

export function suggest(auditText: string, policyText: string, since: number): Suggestion {
  const policy = parsePolicy(policyText);
  const { uses, offered, reads } = readUses(auditText, since);
  const doc = parseDocument(policyText);
  if (!isMap(doc.contents)) doc.contents = doc.createNode({}) as never;
  const added: Suggestion['added'] = [];
  for (const u of uses) {
    // A name with control or direction characters is not written into the policy: nobody could review that line.
    if (policy.tools.has(u.name) || u.calls + u.blocked === 0 || printable(u.name) !== u.name) continue;
    const { rule, why } = ruleFor(u.name, reads.has(u.name));
    if (!isMap(doc.get('tools'))) doc.set('tools', doc.createNode({}));
    const node = doc.createNode(rule.confirm === 'unless-read' ? { ...rule, confirm: true } : rule, { flow: true });
    if (rule.confirm === 'unless-read') node.comment = ' unless-read';
    doc.setIn(['tools', u.name], node);
    added.push({ name: u.name, rule, why });
  }
  doc.delete('learnUntil');
  const text = doc.toString();
  parsePolicy(text); // never hand back something the proxy would refuse to start with
  const called = new Set(uses.filter((u) => u.calls + u.blocked > 0).map((u) => u.name));
  return {
    text,
    added,
    unused: [...policy.tools.keys()].filter((t) => offered.has(t) && !called.has(t) && policy.tools.get(t)!.action === 'allow'),
    neverUsed: [...offered].filter((t) => !called.has(t) && !policy.tools.has(t)).sort(),
    uses,
    outside: uses.filter((u) => added.some((a) => a.name === u.name && !a.rule.sink) && (u.flagged > 0 || OUTSIDE.test(u.name.replace(/([a-z0-9])([A-Z])/g, '$1_$2')))).map((u) => u.name),
  };
}

/** Why saving now would shut out tools the user needs: learning goes on, and nothing was used in the days looked at, or first less than a day ago. The log has to reach back further than a day. */
export function tooEarly(auditText: string, policyText: string, uses: ToolUse[], now: number): 'none' | 'short' | undefined {
  const p = parsePolicy(policyText);
  if (p.default !== 'deny' || (p.learnUntil ?? 0) <= now) return undefined; // nothing is let through that saving would stop
  if (!uses.some((u) => u.calls + u.blocked > 0)) return 'none';
  return readUses(auditText, 0).first > now - 864e5 ? 'short' : undefined;
}

/** What to tell the user when learning mode ends within two days, or ended in the last week. */
export function learningNotice(learnUntil: number | undefined, now: number): string | undefined {
  if (learnUntil === undefined) return undefined;
  const hours = Math.ceil((learnUntil - now) / 3_600_000);
  const next = 'to keep the tools you used, run: vantgate learn --write';
  if (hours > 48) return undefined;
  if (hours > 0) return `learning mode ends in ${hours} ${hours === 1 ? 'hour' : 'hours'}; after that, tools the policy does not list are blocked; ${next}`;
  if (hours > -168) return `learning mode has ended, so tools the policy does not list are blocked; ${next}`;
  return undefined;
}

/** The policy text with learning mode on until `until`, or off when `until` is undefined. */
export function setLearning(policyText: string, until: Date | undefined): string {
  const doc: Document = parseDocument(policyText);
  if (!isMap(doc.contents)) doc.contents = doc.createNode({}) as never;
  if (until) doc.set('learnUntil', until.toISOString());
  else doc.delete('learnUntil');
  const text = doc.toString();
  parsePolicy(text);
  return text;
}
