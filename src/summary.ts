// The short form of `vantgate setup` and `vantgate doctor` for a person at a terminal: the first line says whether the
// servers are protected, the second whether there is something to do. `--all` shows every line, and piped output is those same lines as before.

import type { Facts } from './onboard.ts';
import { printable } from './pins.ts';
import { columns, hang, paint } from './term.ts';

const many = (n: number, one: string, more = `${one}s`) => `${n} ${n === 1 ? one : more}`;
const none = (n: number) => (n === 1 ? 'your MCP server is not' : `none of your ${n} MCP servers is`);
const some = (names: string[], max = 5) => names.slice(0, max).join(', ') + (names.length > max ? ` +${names.length - max}` : '');
/** The one way a time is written in all three commands: on this computer's clock, without a year. */
export const when = (at: Date | number, lang = 'en') => new Date(at).toLocaleString(lang, { weekday: 'short', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
export const learnText = (until: Date | number) => `Learning until ${when(until)}: every tool works and is recorded. After that, tools that are not in your policy are blocked.`;

type Tone = 'good' | 'part' | 'bad';
const top = (tone: Tone, first: string, second: string) => [hang('', first, 0, tone === 'good' ? ['green', 'bold'] : tone === 'part' ? ['yellow', 'bold'] : ['red', 'bold']), hang('', second, 0, 'bold')];
const row = (head: string, text: string, wide: number) => hang(`  ${paint('dim', head)}${' '.repeat(Math.max(1, wide - columns(head)))}`, text, wide + 2);

export function setupView(f: Facts, home: string): string {
  const short = (p: string) => (p.startsWith(home) ? `~${p.slice(home.length)}` : p);
  const list = (of: (x: Facts['files'][number]) => unknown[]) => f.files.reduce((n, x) => n + of(x).length, 0);
  const put = list((x) => x.put);
  const already = list((x) => x.already);
  const left = list((x) => x.left);
  const broken = f.files.filter((x) => x.problem);
  const all = put + already + left;
  const out: string[] = [];
  const say = (tone: Tone, first: string, second: string) => void out.push(...top(tone, first, second));
  const run = `${f.missing ? 'Install Vantgate first (npm install -g vantgate). Then close' : 'Close'} your AI apps and run: vantgate setup ${f.undo ? '--undo ' : ''}--write`;
  const rest = left || broken.length ? ' What setup left alone is below.' : '';
  const stays = f.stays?.length ? 'What you put in without setup is still there, see below.' : '';
  if (f.undo) {
    if (!put) say(broken.length ? 'part' : 'good', broken.length ? 'Not everything could be taken out of Vantgate.' : 'No server is behind Vantgate.', broken.length ? 'Look at the files below.' : stays || 'Nothing to do.');
    else if (f.write) say(broken.length ? 'part' : 'good', `Done: ${many(put, 'server')} no longer ${put === 1 ? 'goes' : 'go'} through Vantgate.`, `Restart your AI apps.${rest}`);
    else say('part', `${many(put, 'server')} would be taken out of Vantgate.`, run);
  } else if (!all && !broken.length && f.own) say('bad', 'Not protected yet: Vantgate\'s own entry guards nothing by itself.', 'Add an MCP server in your app, then run: vantgate setup --write');
  else if (!all && !broken.length) say('part', 'No MCP server was found in your AI apps, so there is nothing to protect yet.', 'Add one in your app (for Claude Code: claude mcp add <name> -- <server command>), then run vantgate setup again.');
  else if (f.write && put) say(left || broken.length ? 'part' : 'good', `Done: ${already + put} of ${many(all, 'MCP server')} ${already + put === 1 ? 'is' : 'are'} behind Vantgate.`, `Restart your AI apps: until then they use ${put === 1 ? 'it' : 'them'} without Vantgate.${rest}`);
  else if (put) say(already ? 'part' : 'bad', `${already ? `Partly protected: ${already} of ${many(all, 'MCP server')} ${already === 1 ? 'is' : 'are'}` : `Not protected yet: ${none(all)}`} behind Vantgate.`, run);
  else if (left || broken.length) say(already ? 'part' : 'bad', already ? `Partly protected: ${already} of ${many(all, 'MCP server')} ${already === 1 ? 'is' : 'are'} behind Vantgate.` : 'Not protected: setup could not put a server behind Vantgate.', 'Setup cannot do the rest by itself; what to do is below.');
  else say('good', `Protected: ${all === 1 ? 'your MCP server is' : `all ${all} of your MCP servers are`} behind Vantgate.`, f.policy?.next && !f.write ? 'One setting is missing, see below. To add it, run: vantgate setup --write' : 'Nothing to do. To see whether each one starts: vantgate doctor');

  if (!f.write && put) out.push(paint('dim', 'Nothing was changed yet.'));
  const wide = 10;
  const blocks: string[] = [];
  for (const x of f.files) {
    if (!x.put.length && !x.left.length && !x.problem) continue;
    blocks.push(row('File', short(x.file), wide));
    if (x.put.length) blocks.push(row(f.write ? (f.undo ? 'Taken out' : 'Added') : f.undo ? 'Take out' : 'To add', x.put.join(', '), wide));
    for (const l of x.left) blocks.push(row('Left', `${l.name}: ${l.reason}`, wide));
    if (x.problem) blocks.push(row('Problem', x.problem, wide));
  }
  const p = f.policy;
  if (p && (p.fresh || p.next || p.notes.length)) {
    blocks.push(row('Policy', short(p.file), wide));
    if (p.env.length && p.next) blocks.push(row('', `${f.write ? 'Passes' : 'Would pass'} the variables your servers need: ${p.env.join(', ')}`, wide));
    for (const n of p.notes) blocks.push(row('', n, wide));
  }
  if (p?.learnUntil) blocks.push(row('Learning', learnText(p.learnUntil).replace('Learning until', 'Until'), wide));
  if (f.write && f.backups.length) blocks.push(row('Old file', `kept: ${f.backups.map(short).join(', ')}`, wide));
  if (blocks.length) out.push('', ...blocks);
  if (stays) {
    out.push('', paint('bold', 'Take out yourself, before you uninstall Vantgate'));
    for (const s of f.stays!) out.push(hang('  ', `${s.what}${s.folder ? `, in ${short(s.folder)}` : ''}`, 2), `    ${paint('cyan', s.how)}`); // not wrapped: a command to copy
  }
  if (f.write && put && !f.undo) {
    out.push('', paint('bold', 'Next'));
    const steps: [string, string][] = [['vantgate doctor', 'checks that every server starts']];
    for (const url of f.logins) steps.push([`vantgate login --url ${url}`, 'if this server needs a login']);
    if (p?.learnUntil) steps.push(['vantgate learn --write', `before ${when(p.learnUntil)}: allows the tools you used (without --write it only shows them)`]);
    steps.push(['vantgate setup --undo --write', 'takes Vantgate out again']);
    for (const [cmd, what] of steps) out.push(hang(`  ${paint('cyan', cmd)}${' '.repeat(Math.max(2, 32 - columns(cmd)))}`, what, 34));
  }
  return `${out.join('\n')}\n`;
}

// What a warning asks of the user. The others are worth knowing, and nothing breaks when they stay.
const NEED = /which is release|can write in|can read|be read by other|open to|learning mode|held back|security holes|looks like a malware|loader|which the sandbox hides|server\.sandboxes/;
// Warnings that come once per tool or per server, said once.
const SAME: [RegExp, string][] = [
  [/another server in this settings folder has a tool/, 'Same tool name on two servers, so a call can reach the wrong one'],
  [/is not pinned to one exact release/, 'No fixed version, so a start can fetch a new release; write name@1.2.3 in the app\'s config'],
  [/could not ask the malware list/, 'Not looked up in the malware list, which did not answer; Vantgate asks again at the next start'],
  [/reaches the network through a proxy/, 'Not told about the network proxy of this computer, which matters only if the server goes online; vantgate doctor --all names the setting'],
  [/not in the policy, so allowed/, 'Tools that are not in your policy are allowed (default: allow)'],
  [/onInjection: warn/, 'Answers with hidden instructions for the AI are only reported, not held back (onInjection: warn)'],
  [/onToolChange: warn/, 'Tools that change after you approved them are only reported, not held back (onToolChange: warn)'],
  [/default: allow/, 'Tools that are not in your policy are allowed (default: allow)'],
];

export interface Behind {
  name: string;
  /** What to type to look at the tools held back of this server. */
  pins: string;
  /** Whether an app started it through vantgate since it was put behind it. */
  started: boolean;
}

/** Takes the lines of `doctor` and says at the end what they come to. */
export function doctorSummary() {
  let at: Behind | undefined;
  const servers: { of: Behind; tools: number; blocked: number; fails: string[] }[] = [];
  const fails: string[] = [];
  const todo: string[] = [];
  const hidden = new Map<Behind, string[]>();
  const notes = new Map<string, Set<string>>();
  let stopped = false;
  let open = 0;
  let fresh = false;
  return {
    server(of: Behind) {
      at = of;
      servers.push({ of, tools: 0, blocked: 0, fails: [] });
    },
    line(line: string) {
      const m = /^\[( ok |warn|FAIL|info)\] (.*)$/s.exec(line);
      if (!m) return;
      const [, mark, text] = m as unknown as [string, string, string];
      const here = at && servers.at(-1)!;
      const tool = /^tool (.+?): /s.exec(text)?.[1];
      if (tool && here && !/another server in this/.test(text)) here.tools++;
      if (tool && here && /not in the policy, so blocked/.test(text)) here.blocked++;
      const changed = here && /^server: (.*) \(CHANGED since/.exec(text)?.[1];
      if (changed) return void here.fails.push(`its name or version changed (now ${changed}), so Vantgate blocks it until you approve that. If you updated it: ${at!.pins}`);
      if (!here && /^no policy file at/.test(text)) return void (fresh = true);
      if (mark === 'FAIL') return void (here ? here.fails : fails).push(text);
      if (/^not in a sandbox/.test(text)) open++;
      if (mark !== 'warn') return;
      if (/^everything is stopped/.test(text)) return void (stopped = true);
      if (tool && at && /: hidden \(/.test(text)) return void hidden.set(at, [...(hidden.get(at) ?? []), tool]);
      const same = SAME.find(([re]) => re.test(text))?.[1];
      if (!same && NEED.test(text)) return void todo.push(at ? `${at.name}: ${text}` : text[0]!.toUpperCase() + text.slice(1));
      const key = same ?? text;
      const about = tool ?? at?.name;
      notes.set(key, (notes.get(key) ?? new Set()).add(about ?? ''));
    },
    end(outside: string[], learnUntil: number | undefined): string {
      const n = servers.length;
      const all = n + outside.length;
      if (fresh && !n && !fails.length && !stopped) return `${[...top('bad', 'Not protected yet: no MCP server is behind Vantgate.', 'To set it up, run: vantgate setup'), ...(all ? ['', row('Found', some(outside.map(printable), 12), 10)] : [])].join('\n')}\n`;
      if (fresh) fails.unshift('The policy file is gone, and no server starts without it. To write a new one: vantgate setup --write, or vantgate init');
      const idle = servers.filter((s) => !s.of.started && !s.fails.length).map((s) => s.of.name);
      const dead = servers.filter((s) => s.fails.length);
      // Learning mode ran out without `learn --write`: the server starts, and the AI sees none of its tools.
      const shut = servers.filter((s) => s.tools && s.blocked === s.tools);
      const first = [
        ...(stopped ? ['You stopped everything with vantgate stop. To go on: vantgate resume'] : []),
        ...fails,
        ...(outside.length ? [`Not behind Vantgate, so not checked: ${outside.map(printable).join(', ')}. To add ${outside.length === 1 ? 'it' : 'them'}: vantgate setup`] : []),
        ...dead.map((s) => `${s.of.name}: ${s.fails.join('; ')}`),
        ...[...hidden].map(([s, tools]) => `${s.name}: ${many(tools.length, 'tool')} hidden from the AI (${some(tools)}), because ${tools.length === 1 ? 'it is' : 'they are'} new, changed or suspicious. Look, then approve: ${s.pins}`),
        ...(shut.length ? [`${some(shut.map((s) => printable(s.of.name)))}: every tool is blocked, because none is in your policy. To allow the ones you used: vantgate learn --write. To learn anew: vantgate learn --start`] : []),
        ...(shut.length ? todo.filter((t) => !/learning mode has ended/i.test(t)) : todo),
        // Asked for only when no server was started at all: an app that is not used any more may have one of its own.
        ...(n && idle.length === n - dead.length && idle.length ? ['Restart your AI apps. No app has started a server through Vantgate yet; one that was open before setup goes on without it'] : []),
      ];
      const is = n === 1 ? 'is' : 'are';
      const waiting = n > 0 && idle.length === n - dead.length && idle.length > 0;
      const [tone, verdict]: [Tone, string] = stopped ? ['bad', 'Stopped: Vantgate blocks every tool call.']
        : fails.length ? ['bad', 'Not working: Vantgate has a problem, so your servers may not start.']
        : !all ? ['part', 'No MCP server was found in your AI apps, so there is nothing to protect yet.']
        : !n ? ['bad', `Not protected: ${none(all)} behind Vantgate.`]
        : waiting ? ['part', `Almost: ${outside.length ? `${n} of ${all}` : 'your'} MCP server${all === 1 ? ' is' : 's are'} set up, but no app has used ${n === 1 ? 'it' : 'one'} yet.`]
        : outside.length ? ['part', `Partly protected: ${n} of ${all} MCP servers ${is} behind Vantgate.`]
        : [dead.length ? 'part' : 'good', `Protected: ${all === 1 ? 'your MCP server is' : `all ${all} of your MCP servers are`} behind Vantgate${dead.length ? `, but ${dead.length === 1 ? '1 does' : `${dead.length} do`} not work` : ''}.`];
      const out = top(tone, verdict, first.length ? `${many(first.length, 'thing')} to do:` : all ? 'Nothing to do.' : 'Add one in your app, then run: vantgate setup');
      first.forEach((t, i) => out.push(hang(`  ${i + 1}. `, printable(t), 5)));
      const wide = 10;
      const fine = servers.filter((s) => !s.fails.length && !shut.includes(s)).map((s, i) => `${printable(s.of.name)} (${i ? s.tools - s.blocked : many(s.tools - s.blocked, 'tool')}${s.blocked ? `, ${s.blocked} blocked` : ''})`);
      out.push('');
      if (fine.length) out.push(row('Works', some(fine, 12), wide));
      if (learnUntil) out.push(row('Learning', learnText(learnUntil).replace('Learning until', 'Until'), wide));
      if (idle.length && !waiting) notes.set('Not started by an app through Vantgate yet', new Set(idle));
      if (notes.size) {
        const lines = [...notes].map(([text, names]) => text + ([...names].some(Boolean) ? `: ${some([...names].filter(Boolean).map(printable))}` : ''));
        lines.slice(0, 4).forEach((l, i) => out.push(row(i ? '' : 'Notes', l, wide)));
        if (lines.length > 4) out.push(row('', `${lines.length - 4} more, see vantgate doctor --all`, wide));
      }
      if (open) out.push(row('Sandbox', `${many(open, 'server')} can read all your files. To see which can be shut off from them: vantgate doctor --sandbox`, wide));
      out.push(row('Not seen', 'what an app does without MCP, such as its own shell, and the config files of projects (vantgate audit reads those)', wide));
      out.push('', paint('dim', 'Every check, tool by tool: vantgate doctor --all'));
      return `${out.join('\n')}\n`;
    },
  };
}
