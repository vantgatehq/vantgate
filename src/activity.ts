// What Vantgate did lately, from the audit log: what it stopped, why, and what to do when that was wrong.
// Everything in the log that a server or client chose (tool names) is shown as inert text.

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

export interface Activity {
  /** Tool calls the clients made. */
  calls: number;
  /** Answers of tool calls that detection held back or warned about. */
  flagged: number;
  /** Questions put to the user, and how they were answered. */
  asked: { allowed: number; denied: number; notPossible: number };
  /** Secrets and personal data cut out of answers. */
  masked: number;
  /** Tools left out of the list the AI sees, because the policy blocks them. */
  hidden: number;
  groups: Group[];
}

const NOT_YOU = 'Nothing to do unless something you need is missing.';
const FALSE_ALARM = 'If this was harmless, report it with: vantgate feedback --false-positive';

/** [event, words in the reason (or any), title, advice]; the first that fits is used. */
export const KINDS: [string, RegExp, string, string][] = [
  ['call', /not listed in the policy/, 'Tools that are not in your policy', 'Need one? Add it under tools in the policy, or let vantgate learn suggest entries.'],
  ['call', /denied by the policy/, 'Tools your policy blocks', 'Meant to be. To allow one, change its action in the policy or with vantgate ui.'],
  ['call', /read untrusted content/, 'Sending data out after reading content from strangers', 'Check what the AI tried to send. Restart the MCP client for a clean session.'],
  ['call', /vantgate's own files/, "Attempts to reach Vantgate's own files", 'Not something ordinary work does: look at what the AI had just read.'],
  ['call', /decoy key/, 'Calls that carried a decoy key from the sandbox', 'Something is collecting keys: stop the server and look at what the AI had just read.'],
  ['call', /registry does not know|less than 30 days/, 'Installs of packages that do not exist or are very new', 'AI tools make up package names. Check the name on npmjs.com or pypi.org before installing it yourself.'],
  ['call', /project itself/, 'Installs that run code of the project itself', 'An install in a folder from somebody else runs what its package.json says, with your rights. Look at the scripts there before you allow it, or install with --ignore-scripts.'],
  ['call', /could not be looked up/, 'Installs that could not be checked', 'The package registry did not answer. Check the network, or set server.packageCheck: false in the policy if this computer never reaches it.'],
  ['call', /starts with "-"/, 'Arguments that a command line would take as an option', 'If the tool needs it, set options: true for that argument in the policy.'],
  ['call', /key or password|keys (or passwords )?are( usually)? kept|hides what|run by itself|key read from|read from a file where/, 'Calls that carry a key, open a key file or hide what they run', 'Check what the AI had just read. If a tool is meant to do this, set risky: true for it in the policy.'],
  ['call', /tool can change things|needs the user's yes/, 'Calls of tools that can change things, without a way to ask you', 'Add the tool to the policy with action: allow if it may always run.'],
  ['call', /argument "/, 'Arguments outside what your policy allows', 'If the call was fine, widen under, hosts or pattern for that argument.'],
  ['call', /times in the last minute/, 'Too many calls in one minute', 'A loop, usually. Raise perMinute for the tool if the pace was right.'],
  ['call', /definition changed|copies a tool|appeared after/, 'Tools held back because they are new or changed', 'Review them with vantgate pins, then accept the ones you trust.'],
  ['call', /prompt injection/, 'Calls to tools with hidden instructions in their description', `Do not use this server until you know why. ${FALSE_ALARM}`],
  ['call', /settings are not the ones/, 'Calls held because the settings had changed', 'If you changed them, say yes when asked; where nobody can be asked, start the server with --unattended. If not, put the policy back and look at what the AI ran.'],
  ['call', /not approved/, 'Calls you were asked about and did not allow', 'If you saw no question, your client answered no by itself: it cannot show one when it runs without a window.'],
  ['call', /./, 'Calls to tools that were held back', 'vantgate pins shows tools that are new or changed.'],
  ['stopped', /.?/, 'Everything, because you used vantgate stop', 'Turn it back on with vantgate resume.'],
  ['result', /classifier-no-answer/, 'Answers the classifier did not judge in time', 'Check that the program under classifier in the policy still runs.'],
  ['result', /.?/, 'Answers with hidden instructions for the AI', `${FALSE_ALARM}. If it keeps happening with one tool, write onInjection: warn under that tool in the policy: its answers then pass and are only logged`],
  ['notification', /.?/, 'Notices with hidden instructions for the AI', FALSE_ALARM],
  ['list', /copied from another/, "Tools that copy another server's tool", 'Accept with vantgate pins only if you want both.'],
  ['list', /same name/, 'Tools with the same name on two servers', 'The AI may mix them up. Block the one you do not need.'],
  ['list', /definition changed|added after|skill is held|its digest/, 'Tools that are new or changed since you approved them', 'Review them with vantgate pins, then accept the ones you trust.'],
  ['list', /x-mcp-header|named like|skill without|without a name/, 'Tools with a broken definition', 'Tell the makers of the server.'],
  ['list', /.?/, 'Tools with hidden instructions in their description', `Do not use this server until you know why. ${FALSE_ALARM}`],
  ['server', /known malicious/, 'Malicious server packages', 'Remove the server. If it ran before, treat the keys and passwords on this computer as stolen.'],
  ['server', /malware loader/, 'Server code that looks like malware', 'Read that code before you start the server again. If you trust it, set server.sandbox in the policy to run it shut in.'],
  ['server', /vulnerabilities/, 'Server packages with known security holes', 'Update the server to a fixed version.'],
  ['server', /fetches code/, 'Servers that fetch their code from an address', 'Whoever controls that address controls what runs here. Use a package with an exact version instead.'],
  ['server', /not pinned/, 'Server packages without a fixed version', 'Write an exact version, such as name@1.2.3, in the client config.'],
  ['server', /72 hours/, 'Server packages released less than 72 hours ago', 'Consider an older version for now.'],
  ['server', /not reachable/, 'Malware list not reachable', 'Checked again at the next start.'],
  ['server', /name or version changed/, 'Servers whose name or version changed', 'If you updated it, delete its pins file (pins-*.json in the folder that holds the policy); its tools are then approved anew.'],
  ['server', /.?/, 'Servers whose instructions look like an attack', `Do not use this server until you know why. ${FALSE_ALARM}`],
  ['server-request', /.?/, 'Servers asking your client for something not allowed', NOT_YOU],
  ['request', /.?/, 'Requests Vantgate does not pass on', NOT_YOU],
  ['timeout', /.?/, 'Calls the server did not answer in time', 'Raise limits.callTimeoutSeconds for slow tools.'],
  ['backup', /.?/, 'Calls stopped because the backup failed', 'Check that the files can be read and that the disk has room.'],
  ['drop', /too|larger/, 'Messages over the size limit', 'Raise limits.maxMessageBytes if the server really sends that much.'],
  ['drop', /internal error/, 'Errors inside Vantgate', 'Please report it with: vantgate bugs'],
];

/** Every group title, for the translations of the report. */
export const TITLES = [...new Set(KINDS.map((k) => k[2]))];

// Signs of an attack come first, however rare.
const SEVERE = /hidden instructions|Malicious|own files|look like an attack|looks like malware|Sending data out|copy another/;

/** A name chosen by a server or client, safe to print: no control or invisible characters, at most 60 long. */
export const plain = (s: string) => {
  const t = s.replace(/[^\p{L}\p{M}\p{N}\p{P}\p{S} ]/gu, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`);
  return t.length > 60 ? `${t.slice(0, 59)}…` : t;
};

export function summarize(auditText: string, since: number): Activity {
  const out: Activity = { calls: 0, flagged: 0, asked: { allowed: 0, denied: 0, notPossible: 0 }, masked: 0, hidden: 0, groups: [] };
  const hidden = new Set<unknown>();
  const asks = new Map<string, string>();
  const groups = new Map<string, Omit<Group, 'names' | 'programs'> & { names: Map<string, number>; programs: Set<string> }>();
  for (const line of auditText.split('\n')) {
    let e: Entry;
    try {
      e = JSON.parse(line);
    } catch {
      continue;
    }
    if (typeof e !== 'object' || e === null || typeof e.ts !== 'string' || !(Date.parse(e.ts) >= since)) continue;
    if (e.event === 'call') out.calls++;
    if (e.event === 'result' && typeof e.tool === 'string') out.flagged++;
    if (e.event === 'redact' && typeof e.count === 'number') out.masked += e.count;
    let { event, reason } = e;
    if (e.event === 'confirm') {
      if (e.decision === 'allow') out.asked.allowed++;
      else if (e.decision === 'block') out.asked[/cannot ask/.test(String(e.reason)) ? 'notPossible' : 'denied']++;
      // A no has no reason of its own: it is listed under why the question was asked.
      if (e.decision === 'ask') asks.set(`${e.program} ${e.tool}`, String(e.reason ?? ''));
      else if (e.decision === 'block' && !e.reason) [event, reason] = ['call', `${asks.get(`${e.program} ${e.tool}`) ?? ''} not approved`];
      else if (e.decision === 'block' && /settings are not the ones/.test(String(e.reason))) event = 'call';
    }
    if (e.event === 'list' && /denied by the policy/.test(String(e.reason))) {
      hidden.add(e.tool);
      continue;
    }
    const stopped = e.decision === 'block' || event === 'timeout' || event === 'drop';
    if (!stopped && e.decision !== 'warn') continue;
    const why = `${reason ?? ''} ${Array.isArray(e.rules) ? e.rules.join(' ') : ''}`;
    const kind = KINDS.find(([of, words]) => of === event && words.test(why));
    if (!kind) continue;
    const [, , what, advice] = kind;
    const key = `${stopped} ${what}`;
    const g = groups.get(key) ?? { what, advice, stopped, count: 0, last: e.ts, names: new Map<string, number>(), programs: new Set<string>() };
    g.count++;
    if (e.ts > g.last) g.last = e.ts;
    const name = e.tool ?? e.package;
    if (typeof name === 'string') g.names.set(plain(name), (g.names.get(plain(name)) ?? 0) + 1);
    if (typeof e.program === 'string' && e.program) g.programs.add(plain(e.program.replace(/\b(npm|PyPI|image):/g, '')));
    groups.set(key, g);
  }
  out.hidden = hidden.size;
  out.groups = [...groups.values()]
    .map((g) => ({ ...g, programs: [...g.programs], names: [...g.names].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count) }))
    .sort((a, b) => Number(b.stopped) - Number(a.stopped) || Number(SEVERE.test(b.what)) - Number(SEVERE.test(a.what)) || b.count - a.count);
  return out;
}

/** "a (3), b, c and 4 more" */
export const nameList = (names: Group['names']) => {
  const shown = names.slice(0, 5).map((n) => (n.count > 1 ? `${n.name} (${n.count})` : n.name)).join(', ');
  return names.length > 5 ? `${shown} and ${names.length - 5} more` : shown;
};

export function activityText(a: Activity, days: number): string {
  const { allowed, denied, notPossible } = a.asked;
  const lines = [`Last ${days} day${days === 1 ? '' : 's'}: ${a.calls} tool calls, ${a.masked} secrets or personal details masked.`];
  if (allowed + denied + notPossible) lines.push(`Questions to you: ${allowed} allowed, ${denied} not allowed${notPossible ? `, ${notPossible} blocked because the client could not ask` : ''}.`);
  // The share of answers detection stopped: when those answers were harmless, this is the false alarm rate.
  if (a.flagged && a.calls) lines.push(`Answers held back or warned about for hidden instructions: ${a.flagged} of ${a.calls} tool calls (${((100 * a.flagged) / a.calls).toFixed(1)}%).`);
  if (a.hidden) lines.push(`Tools your policy hides from the AI: ${a.hidden}.`);
  for (const stopped of [true, false]) {
    const some = a.groups.filter((g) => g.stopped === stopped);
    if (some.length) lines.push('', stopped ? 'Stopped' : 'Only warned about');
    for (const g of some) {
      lines.push(`  ${String(g.count).padStart(4)}  ${g.what}${g.names.length ? `: ${nameList(g.names)}` : ''}${g.programs.length ? ` on ${g.programs.join(', ')}` : ''}`, `        last ${g.last.slice(0, 16).replace('T', ' ')} UTC. ${g.advice}`);
    }
  }
  if (!a.groups.length) lines.push('', 'Nothing was stopped.');
  return `${lines.join('\n')}\n`;
}
