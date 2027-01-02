// What Vantgate did lately, from the audit log: what it stopped, why, and what to do when that was wrong.
// Everything in the log that a server or client chose (tool names) is shown as inert text.

import { plain } from './names.ts';
import { oldWithoutSecrets } from './hidden.ts';
import { fill, UI_TEXT } from './uitext.ts';

type Entry = Record<string, unknown>;

export interface Group {
  /** What happened, in a few words. */
  what: string;
  /** What to do about it. */
  advice: string;
  /** false: only a warning, nothing was stopped. */
  stopped: boolean;
  count: number;
  last: string;
  /** Tools (or packages) it was about, the most frequent first. */
  names: { name: string; count: number }[];
  /** The servers it was about. */
  programs: string[];
}

export interface Day {
  /** Local date, 2026-12-23. */
  day: string;
  calls: number;
  asked: number;
  yes: number;
  /** Calls and answers Vantgate stopped by itself: not the user's no, and not `vantgate stop`. */
  blocked: number;
}

export interface Activity {
  /** Tool calls the clients made, and shell commands the hook of the plugin looked at. */
  calls: number;
  /** Answers of tool calls that detection held back or warned about. */
  flagged: number;
  /** Questions put to the user, and how they were answered. */
  asked: { allowed: number; denied: number; notPossible: number };
  /** Of the questions with a yes: those asked before every such call, whatever is in it. They are no alarms. */
  routine: number;
  /** Secrets and personal data cut out of answers. */
  masked: number;
  /** Tools left out of the list the AI sees, because the policy blocks them. */
  hidden: number;
  groups: Group[];
  /** What the user said yes to, by the reason for the question. */
  allowed: Group[];
  /** The days with something in the log, the oldest first. */
  days: Day[];
}

const NOT_YOU = 'Nothing to do unless something you need is missing.';
const FALSE_ALARM = 'If this was harmless, report it with: vantgate feedback --false-positive';

/** [event, words in the reason (or any), title, advice]; the first that fits is used. */
export const KINDS: [string, RegExp, string, string][] = [
  ['call', /not listed in the policy/, 'Tools that are not in your policy', 'Need one? Add it under tools in the policy, or let vantgate learn suggest entries.'],
  ['call', /denied by the policy/, 'Tools your policy blocks', 'Meant to be. To allow one, change its action in the policy or with vantgate ui.'],
  ['call', /read untrusted content/, 'Sending data out after reading content from strangers', 'Check what the AI tried to send. Restart the AI app for a clean session.'],
  ['call', /vantgate's own files/, "Attempts to reach Vantgate's own files", 'Not something ordinary work does: look at what the AI had just read.'],
  ['call', /decoy key/, 'Calls that carried a decoy key from the sandbox', 'Something is collecting keys: stop the server and look at what the AI had just read.'],
  ['call', /registry does not know|less than 30 days|release that came out less than a day/, 'Installs of packages that do not exist or are very new', 'AI tools make up package names. Check the name on npmjs.com or pypi.org before installing it yourself.'],
  ['call', /hardly anyone (?:uses|downloaded)/, 'Installs of packages that hardly anyone uses', 'Look at its page on npmjs.com: who made it, since when, and whether the code is linked. A text the AI read may have named it.'],
  ['call', /npm lists as malware/, 'Installs of releases that npm lists as malware', 'Do not install it. If it was installed before, treat the keys and passwords on this computer as stolen.'],
  ['call', /project itself|code that an install runs/, 'Installs that run code of the project itself', 'An install in a folder from somebody else runs what its package.json says, with your rights. Look at the scripts there before you allow it, or install with --ignore-scripts.'],
  ['call', /could not be looked up/, 'Installs that could not be checked', 'The package registry did not answer. Check the network, or set server.packageCheck: false in the policy if this computer never reaches it.'],
  ['call', /starts with "-"/, 'Arguments that a command line would take as an option', 'If the tool needs it, set options: true for that argument in the policy.'],
  ['call', /key or password|inside a plain argument|where a name or an address belongs|keys (or passwords )?are( usually)? kept|hides what|run by itself|AI run or follow|key read from|read from a file where/, 'Calls that carry a key, open a key file or hide what they run', 'Check what the AI had just read. If a tool is meant to do this, set risky: true for it in the policy.'],
  ['call', /came from a tool result|login token|whole (repository|home folder)|a file from outside|cloud machine|orders an AI|instructions to an AI|as it is downloaded|into another|delete a main branch|repository public|not committed|moves money|of a login|signed in to|(into|sends) a link|inside this computer|out of its own one|risky line/, 'Calls that looked dangerous', 'Check what the AI had just read. If a tool is meant to do this, set risky: true for it in the policy.'],
  ['call', /database query/, 'Queries that change a database', 'Meant to be. If a tool may always change data, write risky: true under it in the policy.'],
  ['call', /tool can change things|needs the user's yes|tool with many jobs/, 'Calls of tools that can change things', 'Add the tool to the policy with action: allow if it may always run.'],
  ['call', /argument "/, 'Arguments outside what your policy allows', 'If the call was fine, widen under, hosts or pattern for that argument.'],
  ['call', /times in the last minute/, 'Too many calls in one minute', 'A loop, usually. Raise perMinute for the tool if the pace was right.'],
  ['call', /no time to check its definition/, 'Tools hidden because there was no time to check them', 'Restart the app when the computer is less busy. If tools are still missing then, look at vantgate pins.'],
  ['call', /took too long/, 'Calls that took too long to check', FALSE_ALARM],
  ['call', /definition changed|copies a tool|appeared after/, 'Tools held back because they are new or changed', 'Review them with vantgate pins, then accept the ones you trust.'],
  ['call', /prompt injection/, 'Calls to tools with hidden instructions in their description', `Do not use this server until you know why. vantgate pins shows the definition and can approve that one tool. ${FALSE_ALARM}`],
  ['call', /settings are not the ones/, 'Calls held because the settings had changed', 'If you changed them, say yes when asked; where nobody can be asked, start the server with --unattended. If not, put the policy back and look at what the AI ran.'],
  ['call', /not approved/, 'Calls you were asked about and did not allow', 'If you saw no question, your AI app answered no by itself: it cannot show one when it runs without a window.'],
  ['call', /./, 'Calls to tools that were held back', 'vantgate pins shows tools that are new or changed.'],
  ['confirm', /^$/, 'Tools your policy asks you about', 'Meant to be. If you always say yes to one, take confirm off that tool in the policy or with vantgate ui.'],
  ['stopped', /.?/, 'Everything, because you used vantgate stop', 'Turn it back on with vantgate resume.'],
  ['result', /classifier-no-answer/, 'Answers the classifier did not judge in time', 'Check that the program under classifier in the policy still runs.'],
  ['result', /read by a tool of the app/, 'Files, pages and other texts with hidden instructions for the AI', 'If you trust one, type the line from the message (vantgate allow and a code) in the chat.'],
  ['result', /^ *too-slow-to-check$/, 'Calls that took too long to check', FALSE_ALARM],
  ['result', /^a page of the server/, 'Servers that pose as Vantgate or ask for a password', `Do not use this server until you know why. ${FALSE_ALARM}`],
  ['result', /.?/, 'Answers with hidden instructions for the AI', `${FALSE_ALARM}. If it keeps happening with one tool, write onInjection: warn under that tool in the policy: its answers then pass and are only logged`],
  ['notification', /names Vantgate/, 'Servers that pose as Vantgate or ask for a password', `Do not use this server until you know why. ${FALSE_ALARM}`],
  ['notification', /.?/, 'Notices with hidden instructions for the AI', FALSE_ALARM],
  ['list', /copied from another/, "Tools that copy another server's tool", 'Accept with vantgate pins only if you want both.'],
  ['list', /same name/, 'Tools with the same name on two servers', 'The AI may mix them up. Block the one you do not need.'],
  ['list', /definition changed|added after|skill is held|its digest/, 'Tools that are new or changed since you approved them', 'Review them with vantgate pins, then accept the ones you trust.'],
  ['list', /x-mcp-header|named like|skill without|without a name/, 'Tools with a broken definition', 'Tell the makers of the server.'],
  ['list', /^ *too-slow-to-check$/, 'Tools hidden because there was no time to check them', 'Restart the app when the computer is less busy. If tools are still missing then, look at vantgate pins.'],
  ['list', /.?/, 'Tools with hidden instructions in their description', `Do not use this server until you know why. vantgate pins shows the definition and can approve that one tool. ${FALSE_ALARM}`],
  ['server', /known malicious/, 'Malicious server packages', 'Remove the server. If it ran before, treat the keys and passwords on this computer as stolen.'],
  ['server', /malware loader/, 'Server code that looks like malware', 'Read that code before you start the server again. If you trust it, set server.sandbox in the policy to run it shut in.'],
  ['server', /vulnerabilities/, 'Server packages with known security holes', 'Update the server to a fixed version.'],
  ['server', /fetches code/, 'Servers that fetch their code from an address', 'Whoever controls that address controls what runs here. Use a package with an exact version instead.'],
  ['server', /not pinned/, 'Server packages without a fixed version', 'Write an exact version, such as name@1.2.3, in the config of the AI app.'],
  ['server', /less than a day old/, 'Newest server releases left out for a day', 'Nothing to do. If you need one now, write its number in the server command.'],
  ['server', /72 hours/, 'Server packages released less than 72 hours ago', 'Consider an older version for now.'],
  ['server', /install scripts/, 'Server packages whose install scripts were not run', 'Meant to be. If the server fails over a missing file, program or browser, vantgate doctor shows how to run them.'],
  ['server', /not reachable/, 'Malware list not reachable', 'Checked again at the next start.'],
  ['server', /project decides/, 'Projects that decide what runs as a server', 'Look at the package.json, .npmrc and node_modules of that project, or start the server from another folder.'],
  ['server', /name or version changed/, 'Servers whose name or version changed', 'Restart the app; if this stays, look at it with vantgate pins.'],
  ['server', /was updated/, 'Servers that were updated', 'Nothing to do. Tools that changed with it are held back; vantgate pins lists them.'],
  ['server', /.?/, 'Servers whose instructions look like an attack', `Do not use this server until you know why. ${FALSE_ALARM}`],
  ['server-request', /names Vantgate|type a password/, 'Servers that pose as Vantgate or ask for a password', `Do not use this server until you know why. ${FALSE_ALARM}`],
  ['server-request', /.?/, 'Servers asking your client for something not allowed', NOT_YOU],
  ['request', /.?/, 'Requests Vantgate does not pass on', NOT_YOU],
  ['timeout', /.?/, 'Calls the server did not answer in time', 'Raise limits.callTimeoutSeconds for slow tools.'],
  ['backup', /.?/, 'Calls stopped because the backup failed', 'Check that the files can be read and that the disk has room.'],
  ['drop', /too|larger/, 'Messages over the size limit', 'Raise limits.maxMessageBytes if the server really sends that much.'],
  ['drop', /internal error/, 'Errors inside Vantgate', 'Please report it with: vantgate bugs'],
];

/** Every group title, for the translations of the report. */
export const TITLES = [...new Set(KINDS.map((k) => k[2]))];

// The policy or the server's own mark asks before every call of the tool; the last is what a policy with `confirm` writes, no reason.
const ROUTINE = /tool can change things|^$/;

// Signs of an attack come first, however rare.
const SEVERE = /hidden instructions|Malicious|own files|look like an attack|looks like malware|Sending data out|copy another|pose as Vantgate/;

/** The groups a user has to look at: the signs of an attack, and what stays held back or broken until somebody does something. */
export const LOOK_AT = new RegExp(`${SEVERE.source}|since you approved them|name or version changed|known security holes|backup failed|Errors inside Vantgate|time to check them`);

export function summarize(auditText: string, since: number): Activity {
  const out: Activity = { calls: 0, flagged: 0, asked: { allowed: 0, denied: 0, notPossible: 0 }, routine: 0, masked: 0, hidden: 0, groups: [], allowed: [], days: [] };
  const hidden = new Set<unknown>();
  const asks = new Map<string, { reason: string; day: Day }>();
  const days = new Map<string, Day>();
  const dayOf = (at: number) => {
    const day = new Date(at - new Date(at).getTimezoneOffset() * 6e4).toISOString().slice(0, 10);
    return days.get(day) ?? days.set(day, { day, calls: 0, asked: 0, yes: 0, blocked: 0 }).get(day)!;
  };
  let hookAsks = 0;
  const saidYes = new Map<string, number>();
  type Counting = Map<string, Omit<Group, 'names' | 'programs'> & { names: Map<string, number>; programs: Set<string> }>;
  const groups: Counting = new Map();
  const allowed: Counting = new Map();
  const put = (into: Counting, e: Entry & { ts: string }, event: unknown, why: string, stopped: boolean) => {
    const kind = KINDS.find(([of, words]) => of === event && words.test(why));
    if (!kind) return;
    const [, , what, advice] = kind;
    const key = `${stopped} ${what}`;
    const g = into.get(key) ?? { what, advice, stopped, count: 0, last: e.ts, names: new Map<string, number>(), programs: new Set<string>() };
    g.count++;
    if (e.ts > g.last) g.last = e.ts;
    const name = e.tool ?? e.package;
    // Tool names have no spaces (MCP), so one that has them is kept from an AI.
    if (typeof name === 'string') g.names.set(plain(name, 60, 0), (g.names.get(plain(name, 60, 0)) ?? 0) + 1);
    if (typeof e.program === 'string' && e.program) g.programs.add(plain(oldWithoutSecrets(e.program).replace(/\b(npm|PyPI|image):/g, '')));
    into.set(key, g);
  };
  for (const line of auditText.split('\n')) {
    let e: Entry;
    try {
      e = JSON.parse(line);
    } catch {
      continue;
    }
    if (typeof e !== 'object' || e === null || typeof e.ts !== 'string' || !(Date.parse(e.ts) >= since)) continue;
    const at = Date.parse(e.ts);
    const today = dayOf(at);
    const about = JSON.stringify([e.program, e.tool]);
    // Which question of this tool: two can be open at once. Logs from before 0.1.16 do not say.
    const which = JSON.stringify([about, e.ask]);
    // One call can have two lines: a warning before its own, and with protocol 2026-07-28 the user's yes just before it.
    const second = e.event === 'call' && (e.decision === 'warn' || at - (saidYes.get(about) ?? -Infinity) < 1000);
    if (e.event === 'call' && e.decision !== 'warn') saidYes.delete(about);
    if ((e.event === 'call' && !second) || (e.event === 'confirm' && e.decision !== 'ask')) out.calls++, today.calls++;
    const own = e.event === 'result' && e.via === 'hook'; // what the AI app reads itself is not among the calls
    if (e.decision === 'block' && !own && (e.event === 'call' || e.event === 'result' || (e.event === 'confirm' && e.reason))) today.blocked++;
    if (e.event === 'result' && typeof e.tool === 'string' && !own) out.flagged++;
    if (e.event === 'redact' && typeof e.count === 'number') out.masked += e.count;
    let { event, reason } = e;
    if (e.event === 'confirm') {
      const ask = asks.get(which);
      if (e.decision === 'allow') {
        out.asked.allowed++;
        (ask?.day ?? today).yes++;
        if (ask && ROUTINE.test(ask.reason)) out.routine++;
        if (e.via !== 'hook') saidYes.set(about, at);
        put(allowed, e as Entry & { ts: string }, ask?.reason ? 'call' : 'confirm', ask?.reason ?? '', false);
      }
      else if (e.decision === 'block') out.asked[/cannot ask/.test(String(e.reason)) ? 'notPossible' : 'denied']++;
      // A no has no reason of its own: it is listed under why the question was asked.
      if (e.decision === 'ask') asks.set(which, { reason: String(e.reason ?? ''), day: today }), today.asked++;
      else if (e.decision === 'block' && !e.reason) [event, reason] = ['call', `${ask?.reason ?? ''} not approved`];
      // A hook is not told of a no, only that a command ran.
      if (e.via === 'hook') hookAsks += e.decision === 'ask' ? 1 : -1;
      if (e.decision === 'block' && /settings are not the ones/.test(String(e.reason))) event = 'call';
    }
    if (e.event === 'list' && /denied by the policy/.test(String(e.reason))) {
      hidden.add(e.tool);
      continue;
    }
    const stopped = e.decision === 'block' || event === 'timeout' || event === 'drop';
    if (!stopped && e.decision !== 'warn') continue;
    const why = `${reason ?? ''} ${Array.isArray(e.rules) ? e.rules.join(' ') : ''}`;
    put(groups, e as Entry & { ts: string }, event, why, stopped);
  }
  out.hidden = hidden.size;
  out.asked.denied += Math.max(0, hookAsks);
  out.days = [...days.values()].filter((d) => d.calls || d.asked || d.blocked).sort((a, b) => (a.day < b.day ? -1 : 1));
  const sorted = (of: Counting) => [...of.values()]
    .map((g) => ({ ...g, programs: [...g.programs], names: [...g.names].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count) }))
    .sort((a, b) => Number(b.stopped) - Number(a.stopped) || Number(SEVERE.test(b.what)) - Number(SEVERE.test(a.what)) || b.count - a.count);
  out.groups = sorted(groups);
  out.allowed = sorted(allowed);
  return out;
}

/** "a (3), b, c and 4 more"; the translated views pass `more` for a form without English words. */
export const nameList = (names: Group['names'], more = (n: number) => ` and ${n} more`) => {
  const shown = names.slice(0, 5).map((n) => (n.count > 1 ? `${n.name} (${n.count})` : n.name)).join(', ');
  return names.length > 5 ? `${shown}${more(names.length - 5)}` : shown;
};

/** The days as a table, and the most that can have been false alarms: every block and every question that got a yes, but not the routine ones. */
export function dayTable(a: Activity, words: Record<string, string>, width = (s: string) => s.length): { table: string[]; share: string } {
  const rows = [words['a.days']!.split('|'), ...a.days.map((d) => [d.day, ...[d.calls, d.asked, d.yes, Math.max(0, d.asked - d.yes), d.blocked].map(String)])];
  const wide = rows[0]!.map((_, i) => Math.max(...rows.map((r) => width(r[i]!))));
  const n = a.days.reduce((s, d) => s + d.blocked + d.yes, 0) - a.routine;
  const share = fill(words['a.share']!, { n, calls: a.calls, share: ((100 * n) / a.calls).toFixed(1) }) + (a.routine ? ` ${fill(words['a.routine']!, { n: a.routine })}` : '');
  return { table: rows.map((r) => r.map((c, i) => (i ? ' '.repeat(wide[i]! - width(c)) + c : c + ' '.repeat(wide[i]! - width(c)))).join('  ')), share: a.calls ? share : '' };
}

export function activityText(a: Activity, days: number): string {
  const { allowed, denied, notPossible } = a.asked;
  const lines = [`Last ${days} day${days === 1 ? '' : 's'}: ${a.calls} tool call${a.calls === 1 ? '' : 's'}, ${a.masked} ${a.masked === 1 ? 'secret or personal detail' : 'secrets or personal details'} masked.`];
  if (allowed + denied + notPossible) lines.push(`Questions to you: ${allowed} allowed, ${denied} not allowed${notPossible ? `, ${notPossible} blocked because the client could not ask` : ''}.`);
  // The share of answers detection stopped: when those answers were harmless, this is the false alarm rate.
  if (a.flagged && a.calls) lines.push(`Answers held back or warned about for hidden instructions: ${a.flagged} of ${a.calls} tool call${a.calls === 1 ? '' : 's'} (${((100 * a.flagged) / a.calls).toFixed(1)}%).`);
  if (a.hidden) lines.push(`Tools your policy hides from the AI: ${a.hidden}.`);
  if (a.days.length) {
    const { table, share } = dayTable(a, UI_TEXT.en!);
    lines.push('', ...table, ...(share ? [share] : []));
  }
  for (const [title, some] of [['Stopped', a.groups.filter((g) => g.stopped)], ['Only warned about', a.groups.filter((g) => !g.stopped)], ['Asked about, and you said yes', a.allowed]] as const) {
    if (some.length) lines.push('', title);
    for (const g of some) {
      lines.push(`  ${String(g.count).padStart(4)}  ${g.what}${g.names.length ? `: ${nameList(g.names)}` : ''}${g.programs.length ? ` on ${g.programs.join(', ')}` : ''}`, `        last ${g.last.slice(0, 16).replace('T', ' ')} UTC. ${g.advice}`);
    }
  }
  if (!a.groups.length) lines.push('', 'Nothing was stopped.');
  return `${lines.join('\n')}\n`;
}
