// Terminal output for people: colour, alignment and wrapping, and `vantgate activity` in the user's
// language. Used only when stdout is a terminal: piped or redirected output stays the plain English
// text it was, so scripts and bug reports that read it keep working.

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { styleText } from 'node:util';
import { type Activity, dayTable, LOOK_AT, nameList } from './activity.ts';
import { actText } from './acttext.ts';
import { fill, matchLang, UI_TEXT } from './uitext.ts';

export const isTerminal = () => process.stdout.isTTY === true;

type Format = Parameters<typeof styleText>[0];
/** Colour that goes away by itself with NO_COLOR or a terminal without colours. */
export const paint = (format: Format, text: string) => styleText(format, text, { stream: process.stdout });

// Characters two columns wide. shortcut: the main CJK blocks only, use a width table if other scripts are added
const WIDE = /[\u1100-\u115f\u2e80-\u303e\u3041-\ua4cf\uac00-\ud7a3\uf900-\ufaff\ufe30-\ufe6f\uff00-\uff60\uffe0-\uffe6]/;
export const columns = (s: string) => [...s].reduce((n, c) => n + (WIDE.test(c) ? 2 : 1), 0);

/** Breaks at spaces, and between Chinese or Japanese characters; a word longer than the line is left whole. */
export function wrap(text: string, width: number): string[] {
  const parts = text.match(/ +|[\u3041-\u9fff\uff00-\uff60\u3000-\u303f][\u3001\u3002\u300d\u300f\uff01\uff09\uff0c\uff1a\uff1b\uff1f\u30fc]*|[^ \u3000-\u9fff\uff00-\uff60]+/g) ?? [];
  const lines: string[] = [];
  let line = '';
  let begun = false; // something but blanks in it
  for (const p of parts) {
    if (begun && columns(line + p.trimEnd()) > width) {
      lines.push(line.trimEnd());
      line = p.trimStart();
      begun = line !== '';
    } else {
      line += p;
      begun ||= p.trim() !== '';
    }
  }
  if (begun || !lines.length) lines.push(line.trimEnd());
  return lines;
}

/** The width to write in: the terminal's, but at most 100 so that lines stay readable. */
const room = () => Math.max(40, Math.min(100, process.stdout.columns || 80));

/** `text` wrapped so that every line starts at column `indent`; the first line starts with `lead`. */
export const hang = (lead: string, text: string, indent: number, format?: Format) =>
  wrap(text, room() - indent)
    .map((l, i) => (i ? ' '.repeat(indent) : lead) + (format ? paint(format, l) : l))
    .join('\n');

/** Asks at the terminal. Anything but y, no answer in a minute, Ctrl+C and Ctrl+D are a no. */
export async function saysYes(question: string, wait = 60_000): Promise<boolean> {
  const { createInterface } = await import('node:readline');
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  const timer = setTimeout(() => rl.close(), wait);
  let answer = '';
  await new Promise<void>((done) => {
    rl.on('close', done);
    rl.question(`${question} `, (a) => {
      answer = a;
      rl.close();
    });
  });
  clearTimeout(timer);
  if (!answer) process.stderr.write('\n');
  return /^y(es)?$/i.test(answer.trim());
}

/** VANTGATE_LANG, then the language picked on the settings page. */
export function chosenLang(dir: string): string | undefined {
  const file = join(dir, 'lang');
  return matchLang(process.env.VANTGATE_LANG) ?? matchLang(existsSync(file) ? readFileSync(file, 'utf8').trim() : undefined);
}

/** --lang, then VANTGATE_LANG, then the language picked on the settings page, then the system's; English otherwise. */
export function pickLang(dir: string, flag?: string): string {
  return matchLang(flag) ?? chosenLang(dir) ?? matchLang(Intl.DateTimeFormat().resolvedOptions().locale) ?? 'en';
}

const LOOK: Record<string, [string, Format]> = { ' ok ': ['ok  ', 'green'], warn: ['warn', 'yellow'], FAIL: ['FAIL', ['red', 'bold']], info: ['    ', 'dim'] };

/** Prints doctor's lines ("[ ok ] text") for a terminal, and a count at the end. A line without a mark is a heading. */
export function doctorView(out: (text: string) => void = (t) => void process.stdout.write(t)) {
  const count: Record<string, number> = { ' ok ': 0, warn: 0, FAIL: 0, info: 0 };
  return {
    line(line: string) {
      const m = /^\[( ok |warn|FAIL|info)\] (.*)$/s.exec(line);
      if (!m) return out(line.trim() ? `${paint('bold', line)}\n` : '\n');
      const [, mark, text] = m as unknown as [string, string, string];
      count[mark]!++;
      const [word, format] = LOOK[mark]!;
      const lead = `  ${paint(format, word)}  `;
      const dim = mark === 'info' ? 'dim' : undefined;
      // A policy line to copy: neither wrapped nor dimmed.
      if (mark === 'info' && text.startsWith('  ')) return out(`        ${paint('cyan', text.trim())}\n`);
      const tool = /^tool ([^:]+): (.*)$/s.exec(text);
      if (tool && columns(tool[1]!) <= 24) return out(`${hang(`${lead}${tool[1]!}${' '.repeat(26 - columns(tool[1]!))}`, tool[2]!, 34, dim)}\n`);
      out(`${hang(lead, text, 8, dim)}\n`);
    },
    end() {
      const part = (n: number, word: string, format: Format) => paint(n ? format : 'dim', `${n} ${word}`);
      out(`\n${part(count.FAIL!, 'failed', ['red', 'bold'])}   ${part(count.warn!, count.warn === 1 ? 'warning' : 'warnings', 'yellow')}   ${part(count[' ok ']!, 'ok', 'green')}\n`);
    },
  };
}

/** `vantgate activity` for a terminal: in the user's language, wrapped, times in the local zone. */
export function activityView(a: Activity, days: number, lang: string, all = false, changed?: string): string {
  const t = (key: string, values: Record<string, string | number> = {}) => fill(UI_TEXT[lang]?.[key] ?? UI_TEXT.en![key]!, values);
  const sum = (stopped: boolean) => a.groups.filter((g) => g.stopped === stopped).reduce((n, g) => n + g.count, 0);
  const stat = (n: number, key: string, format: Format) => `${paint(n ? format : 'dim', String(n))} ${paint('dim', t(key, { n }))}`;
  // First whether it is at work, then whether the user has to look at something. The groups that count are marked "!".
  const look = a.groups.filter((g) => LOOK_AT.test(g.what)).length;
  const lines = [
    ...(changed ? [hang('', t('a.v.changed', { reason: changed }), 0, ['red', 'bold'])] : []),
    hang('', a.calls ? t(sum(true) ? 'a.v.some' : 'a.v.quiet', { calls: a.calls, n: sum(true), days }) : t('a.v.idle', { days }), 0, a.calls ? ['green', 'bold'] : ['yellow', 'bold']),
    ...(changed && !look ? [] : [hang('', look ? t('a.v.look', { n: look }) : t(a.calls ? 'a.v.fine' : 'a.v.start'), 0, 'bold')]),
    '',
  ];
  lines.push(paint('bold', t('activity', { days })), [stat(a.calls, 'a.calls', 'bold'), stat(sum(true), 'a.stopped', 'red'), stat(sum(false), 'a.warned', 'yellow'), stat(a.masked, 'a.masked', 'bold')].join('   '));
  const { allowed, denied, notPossible } = a.asked;
  if (allowed + denied + notPossible) lines.push(hang('', t('a.asked', a.asked), 0, 'dim'));
  if (a.flagged && a.calls) lines.push(hang('', t('a.flagged', { n: a.flagged, calls: a.calls, share: ((100 * a.flagged) / a.calls).toFixed(1) }), 0, 'dim'));
  if (a.hidden) lines.push(hang('', t('a.hidden', { n: a.hidden }), 0, 'dim'));
  if (a.days.length) {
    const { table, share } = dayTable(a, { ...UI_TEXT.en, ...UI_TEXT[lang] }, columns);
    // More days than fit are for --all, and with nothing to subtract from there is no share to speak of.
    const alarms = a.routine > 0 || a.days.some((d) => d.blocked || d.yes);
    lines.push('', paint('bold', table[0]!), ...(all ? table.slice(1) : table.slice(1).slice(-7)), ...(share && (all || alarms) ? [hang('', share, 0, 'dim')] : []));
  }
  for (const [title, some, format] of [['a.h.stopped', a.groups.filter((g) => g.stopped), 'red'], ['a.h.warned', a.groups.filter((g) => !g.stopped), 'yellow'], ['a.h.allowed', a.allowed, 'yellow']] as const) {
    if (some.length) lines.push('', paint('bold', t(title)));
    // The ones to look at are never folded away.
    const first = some.filter((g) => LOOK_AT.test(g.what));
    const shown = all || some.length <= 6 ? some : [...first, ...some.filter((g) => !first.includes(g))].slice(0, Math.max(5, first.length));
    for (const g of shown) {
      lines.push(hang(`${paint(format, `${LOOK_AT.test(g.what) ? '!' : ' '}${String(g.count).padStart(4)}`)}  `, actText(lang, g.what), 7));
      // Tool, package and server names are a server's or client's words: summarize made them printable.
      const about = [nameList(g.names, (n) => ` +${n}`), ...(g.programs.length ? [`[${g.programs.join(', ')}]`] : [])].filter(Boolean).join('  ');
      if (about) lines.push(hang('       ', about, 7, 'cyan'));
      lines.push(hang('       ', actText(lang, g.advice), 7, 'dim'), `       ${paint('dim', t('a.last', { when: new Date(g.last).toLocaleString(lang) }))}`, '');
    }
    if (some.length) lines.pop();
    if (shown.length < some.length) lines.push('', hang('       ', t('a.v.more', { n: some.length - shown.length }), 7));
  }
  return `${lines.join('\n')}\n`;
}

/** `vantgate explain` for a terminal. The verdict words stay English: people search for them. */
export function explainView(r: { verdict: string; why: string }, tool: string, policyFile: string): string {
  const colour: Format = r.verdict === 'BLOCKED' ? ['red', 'bold'] : r.verdict === 'ALLOWED' ? ['green', 'bold'] : ['yellow', 'bold'];
  return [`${paint(colour, r.verdict)}  ${tool}`, hang(`  ${paint('dim', 'why     ')}`, r.why, 10), hang(`  ${paint('dim', 'policy  ')}`, policyFile, 10), hang(`  ${paint('dim', 'not covered  ')}`, 'tools held back because they changed, and what happened earlier in a session', 15, 'dim')].join('\n') + '\n';
}
