// What a command runs, when the command itself puts it together in a way that is not worked out here (worked.ts): its own text turned round, cut, decoded or
// picked from a list, and then run. Nobody can say what such a command does by reading it, so the user is asked (`hidden-command`) and not told it is harmless.
// What comes from elsewhere is left alone, for that is ordinary: a variable of the user's ($PYTHON), what a tool prints (eval "$(ssh-agent)"), a file that is run.

import { runsWhat, withoutTexts } from './fetched.ts';
import { EMPTY, inFront, innerCommands, kept, programAt, shellCommands } from './named.ts';
import { workedOut } from './worked.ts';

const A_SHELL = /^(?:\S*\/)?(?:ba|z|k|da)?sh$/;
const BEFORE = inFront('eval|!');
/** Programs that go to, delete, read or send what they are given. */
const TOUCHES = /^(?:cd|pushd|rm|cat|tac|cp|mv|ln|head|tail|less|more|sort|nl|xxd|od|strings|base64|tar|curl|scp|tee|shred|unlink|dd|chmod|grep|sed|rsync|zip|7z|sftp|install|awk)$/;
/** Programs that run a text they are given. */
const RUNS = /^(?:trap|make|find|ssh|su|parallel|script|flock|at|docker|podman|kubectl|python[\d.]*|node|perl|ruby|php[\d.]*)$/;
const SYSTEM = /^\/(?:[\w*?[\]-]*[*?[][\w*?[\]-]*\/|(?:usr\/)?(?:local\/)?s?bin\/)/;
/** Code of another language in the command line. */
const CODE = /(?:^|[\s;|&(\x60/])(?:(?:python[\d.]*|node|perl|ruby|php[\d.]*|lua)\s+(?:-\S+\s+){0,5}?-\w*[cerpE]\b|g?awk\s+(?:-v\s*\w+=(?:'[^'\n]*'|"[^"\n]*"|\S*)\s+){0,5}['"]BEGIN|jq\s+(?:-\w+\s+){0,5}-\w*n|(?:python[\d.]*|node|perl|ruby|php[\d.]*)[ \t]+(?:-[ \t]*)?(?:\n|<<)|expr\s+substr\s+["'\w./~]|basename\s+["'][^"'$\n]*\s|seq\s+-f\s*["']?[a-z./~]|date\s+["']?\+["']?[a-z./~])/;
/** Code that only prints where something is installed, or a field of what it reads: python3 -c "import x; print(x.__file__)" */
const LOOKS_UP = /\bpython[\d.]*\s+-c\s+(\\?["'])(?:import\s+[\w., ]+;\s*)?print\((?:(?:os\.path\.)?(?:dirname|abspath|realpath)\()*(?:json\.load\(sys\.stdin\)|[\w.]+(?:\(\))?)(?:\[\\?["']?\w+\\?["']?\])*\)+\1|\bnode\s+-p\w*\s+(["'])require\.resolve\((["'])[\w@.\/-]+\3\)\2/g;
const OWN_WORDS = /environ|argv/;
/** Code that turns round or decodes a text, and code that starts a command. */
const BUILDS = /\[::-1\]|\bchr\b|fromCharCode|\breverse\b|strrev|\bpack\(|b64decode|base64(?!\.\w{0,9}b(?:16|32|64)encode)|fromhex|unhexlify|\batob\(|rot_?13|sprintf|\bbytes\(\s*\[/;
const STARTS = /\b(?:(?:system|exec|eval)\s?(?=["'$]|scalar\b|pack\b|join\b)(?!["']?\$\()|(?:system|exec|eval|[pP]open|run|call|check_output|check_call|execSync|spawn|spawnSync|shell_exec|passthru)\s?\()/g;
/** Code that starts a command from a text it turns round or decodes first; what it does with the answer does not count. */
function builds(code: string): boolean {
  if (!BUILDS.test(code)) return false;
  const made = new Set([...[...code.matchAll(/\b(\w{1,60}) as (\w{1,40})/g)].filter((m) => BUILDS.test(m[1]!)).map((m) => m[2]!), ...[...code.matchAll(/(?:^|[\n;"'{])\s{0,20}(?:(?:const|let|var|my)\s)?\$?(\w{1,40})\s?=(?!=)([^\n;]{1,3000})/g)].filter((m) => BUILDS.test(m[2]!) && !/\b(?:run|check_output|execSync|spawnSync|popen|read)\(/.test(m[2]!)).map((m) => m[1]!)]);
  let left = 300_000;
  return [...code.matchAll(STARTS)].some((m) => {
    const x = m[0].endsWith('(') ? within(code, m.index + m[0].length - 1) : code.slice(m.index, m.index + 3000).split('\n')[0]!;
    return (left -= x.length) < 0 || BUILDS.test(x) || (made.size > 0 && [...x.matchAll(/\w+/g)].some((w) => made.has(w[0])));
  });
}
const PROGRAMS = /\b(?:python[\d.]*|node|perl|ruby|php[\d.]*|awk|gawk|lua)\b/;
/** A text that is printed or handed over, and what is changed in it by printf or echo itself. */
const SAYS = /(?:(?:^|[\s;|&(\x60])(?:echo|printf)\s+(?:-\w+\s+)*|<<<\s*)("[^"]*"|'[^']*'|[^\s;|&()]+)([^\n|;]*)/g;
const DECODES = /\\(?:x|u|[0-7]{2}|\\?\$)|%[bc]|%s%s/i;
/** printf 'r'; printf 'm' */
const JOINS = /\b(?:echo\s+-\w*n|printf)\s[^\n|&]{0,500}?[;\n]\s*(?:echo|printf)\s/;

/** printf %s 'r' 'm x' */
const IN_PARTS = /^["']?%s["']?$/;
const PARTS = /^\s+(?:'[^'\n]*'|"[^"$\n]*"|[\w.\/~-]+)\s+["'\w.\/~-]/;
/** tr -d '#' <<E, and cat <<E | tr -d '#': the text itself is taken out, so it is marked first. */
const TOOL = String.raw`(?:tr|rev|tac|sed|cut|base64|base32|xxd|openssl|awk|paste)\b`;
const CHANGED_HERE = new RegExp(String.raw`\b${TOOL}[^\n|;]{0,300}?(?=<<-?\s{0,9}["']?\w)|(?=<<-?\s{0,9}["']?\w+["']?[^\n]{0,300}\|\s*${TOOL})`, 'g');
/** rev f */
const READS = new RegExp(String.raw`\b${TOOL}\s([^\n|;&()]{1,300})`, 'g');
const NAMES = /\$\{?[!#]?(\w+|[@*])/g;
/** ${x:0:1}, ${!x}, ${x[2]}, ${x//a/b}, ${x^^}: not the value itself. "${x[@]}" is the whole list, which stands there to be read. */
const CHANGED = /\$\{(!?)(\w+)(:(?:\s+-|\s*\(|\s*\d|$)|\[(?![@*]\]\})|[%#][^}]{0,50}[*?[]|[*@]\}|\/|\^|,|~|@)?/g;
const TAKES = /[$<>]\(|\x60/g;
const GIVES = /(?:^|[\s;|&({]|-\w{0,5}c\s["'])(\w+)(?:\[[^\]\n]{0,50}\])?\+?=("?(?:\$\(|\x60)|\(|"[^"\n]*"|'[^'\n]*'|[^\s;|&()]*)|\bprintf\s+-v\s*(\w+)|\b(?:read|mapfile|readarray)\s+(?:-\w+\s+)*(\w+(?: +\w+)*)([^\n]{0,200})|\bfor\s+(\w+)\s+in\s([^\n;]*)/g;

/** bash -c 'echo '\\''…'\\''' */
const A_TEXT = /sh\s(?:[^\n]{0,99}\s)?-\w*c\s/;
const QUOTED = /\\['"]|'"'"'/;

/** Where a command must reach to touch more than the files of the folder it is in: a place outside, a hidden file, or a way to spell one. */
const ELSEWHERE = /~|HOME|PWD|(?:^|[\s"'=:({,;|&<>+\\#])(?:\/(?!dev\/null|tmp\/|\/)|\.(?!\s|\/(?!\.)|\w{1,8}["']?\s*\)))|[)}]\.(?:env|ssh|aws|npmrc|netrc)\b|\/\.(?!\s|\/[\w$.])|\.git\/|\bhooks\b|\/(?:etc|root|home|Users)\b|\bcd\s*(?:$|[;&|\n])|\\(?:x|u|[0-7]{2}|\\?\$)|%c|\b(?:base64d?|strrev|atob|base32|xxd|od|openssl|uudecode|rev|tac|reverse|chr|fromCharCode|sprintf)\b|\bpack\(|fromhex|\[::-1\]|\$\{\w{1,60}\/(?:[^}]{60}|(?:\\.|[^\/\\}]){0,60}\/[^}]{0,60}?[\/.])/;
const PLAIN_CHANGE = /\$\{\w{1,60}\/\/?(?:\\.|[^\/\\}]){0,60}\/[^}\/~.]{0,60}\}/g;
/** cd /home/me/project && */
const TO_WORK = /^\s*cd\s+["']?(?!\/etc\/)(?:\/[\w-][\w.-]*){3,}\/?["']?\s*(?:&&|;|\n)/;
const reaches = (s: string) => ELSEWHERE.test(s.replace(TO_WORK, '').replace(PLAIN_CHANGE, ''));
/** Programs that take away what they are given: these are asked about in the project too. */
const REMOVES = /^(?:rm|shred|unlink|dd)$/;

/** How much is looked through in all, and how long one part may be. */
const MOST = 3_000_000;
const LONG = 20_000;

/** The last | that hands on a text: not || and none in quotes. */
const lastPipe = (t: string) => t.replace(/'[^'\n]*'|"[^"$\x60\n]*"|\|\|/g, (x) => ' '.repeat(x.length)).lastIndexOf('|');

/** What hands a text on as it is: … | tee x | sh */
const AS_IT_IS = /(?:\|\s{0,9}(?:tee\s[^|\n]{0,200}|cat\s{0,9})){1,9}$/;

/** The last command of these and what is piped into it: not what an earlier line says. A loop, a group and an open quote stay whole. */
function lastOf(t: string): string {
  const at = Math.max(t.lastIndexOf('\n'), t.lastIndexOf(';'), t.lastIndexOf('&& ')) + 1;
  const own = t.slice(at);
  const whole = !/\S/.test(own) || /[|\\]\s*$/.test(t.slice(Math.max(0, at - 50), at)) || /^\s*\|/.test(own) || /(?:^\s*|[|&]\s*)(?:done|fi|esac)\b|[)}]\s*(?:\||$)/.test(own) || (own.match(/["'\x60]/g)?.length ?? 0) % 2 === 1;
  return whole ? t : own;
}

/** What stands in the ( ) or the backticks that begin here. */
function within(s: string, at: number): string {
  if (s[at] === '`') return s.slice(at + 1, s.indexOf('`', at + 1) + 1 || undefined);
  let open = 0;
  for (let i = at; i < s.length && i < at + 5000; i++) if (s[i] === '(') open++;
  else if (s[i] === ')' && !--open) return s.slice(at + 1, i);
  return s.slice(at + 1, at + 5000);
}

/** Whether this word of python, docker and the like can be what is run: not each argument of a script, and not the image of docker pull. */
const runs = (base: string, texts: string[], i: number, at: number) =>
  PROGRAMS.test(base) ? i === at + 1 || /^-\w*[cerpE]$/.test(texts[i - 1]!) || texts.some((w, n) => n < i && /argv|ARGV|\$1\b/.test(w) && /system|exec|[pP]open|spawn|\brun\b|\bcall\b/.test(w)) : !/^(?:docker|podman|kubectl)$/.test(base) || texts.some((w) => /^(?:run|exec|cp|compose|create|debug)$/.test(w));

/** if [[ a || "${x:0:1}" ]]: what stands after || in there is no command. */
const IN_A_TEST = /(?:^|[;&|\n({!]|\b(?:if|elif|while|until|then|do|else))\s{0,20}\[\[\s(?:(?!\]\])[^\n;]){0,300}$/;

/** ./x is x */
const plainly = (path: string) => path.replace(/^(?:\.\/)+/, '');

/** What the command runs, goes to or opens without saying what: undefined when it says so. */
export const unread = kept((command) => look(command, { left: MOST }));
type Unread = 'program' | 'text' | 'target' | 'code' | 'file' | 'function';
/** `inner`: one of the commands inside another, which are all looked at from there. They share what may be looked through. */
function look(command: string, much: { left: number }, inner = false): Unread | undefined {
  if (PROGRAMS.test(command) && builds(command)) return 'code';
  if (command.includes('expand_aliases') && /\balias\s/.test(command)) return 'program';
  if (!/[$|\x60?*[<>]/.test(command)) return undefined;
  const s = withoutTexts(command.replace(CHANGED_HERE, (x) => `${x}_here_ `), new Map());
  const set = new Set<string>(); // names that get a value in this command
  const own = new Set<string>(); // those of which the value is not worked out
  const tells = new Set<string>(); // functions that print such a text
  const files = new Set<string>(); // and files that such a text is written to
  const wrote = new Set([...s.matchAll(/>{1,2}[ \t]*["']?([\w.\/~-]+)/g)].map((m) => plainly(m[1]!)).filter((f) => !/^\/dev\/|^\d$/.test(f)));
  const reads = (t: string) => (wrote.size > 0 && [...t.matchAll(READS)].some((m) => m[1]!.split(/["'\s]+/).some((w) => wrote.has(plainly(w))))) || (files.size > 0 && [...t.matchAll(/(?:\bcat\s+|<\s*)["']?(\$?[\w.\/~-]+)/g)].some((m) => files.has(plainly(m[1]!))));
  const written = () => {
    for (const m of s.matchAll(/(?:[\s)}\d&]>{1,2}\|?[ \t]*|\btee\s+(?:-a\s+)?|\bdd\s+of=)["']?(\$?[\w.\/~-]+)/g)) if (!/^\/dev\/|^\d$/.test(m[1]!) && made((m[0].includes('>>') ? (t: string) => t : lastOf)(s.slice(Math.max(0, m.index - 5000), m.index)))) files.add(plainly(m[1]!));
    if (files.size) for (const m of s.matchAll(/\b(?:cp|mv|ln|install)\s+(?:-[\w=]+\s+)*["']?([\w.\/~-]+)["']?\s+["']?([\w.\/~-]+)/g)) if (files.has(plainly(m[1]!))) files.add(plainly(m[2]!));
    // cd x && sh y
    if (/\bcd\s/.test(s)) for (const f of [...files]) files.add(f.replace(/^.*\//, ''));
  };
  // A command that takes more than this to look through is asked about, like one that outgrows the reader in worked.ts.
  const looked = (t: string) => (much.left -= t.length) < 0;
  const uses = (t: string, of = own) => of.size > 0 && (looked(t) || [...t.matchAll(NAMES)].some((m) => of.has(m[1]!)));
  const part = (t: string, at: number) => {
    const x = within(t, at);
    much.left -= x.length;
    return x;
  };
  /** Whether these commands print a text of this command, changed on the way. */
  const told = (t: string) =>
    t.length > LONG || looked(t) || (tells.size > 0 && [...t.matchAll(/[\w-]+/g)].some((m) => tells.has(m[0]))) || CODE.test(t.replace(LOOKS_UP, (x) => (OWN_WORDS.test(x) ? x : ''))) || JOINS.test(t) || t.includes('_here_') || (/sh\s+-\w*c\s/.test(t) && /\b(?:echo|printf)\s/.test(t)) || reads(t) || uses(t) || [...t.matchAll(SAYS)].some((m) => (/^<<</.test(m[0]) || m.index < lastPipe(t) || DECODES.test(m[0]) || (IN_PARTS.test(m[1]!) && PARTS.test(m[2]!))) && (/[\w.~/]/.test((m[1]! + (/^["']?%/.test(m[1]!) ? m[2]! : '')).replace(/\$(?:\w+|\{[^}]*\}|\([^)]*\)?)|\\n|%[sdq]/g, '')) || uses(m[1]! + m[2]!, set)));
  const inside = (t: string) => [...t.matchAll(TAKES)].some((m) => told(part(t, m.index + m[0].length - 1)));
  const made = (t: string) => told(t) || inside(t);
  // What worked.ts filled in is no longer there as it was written. It takes the * of a pattern for a letter.
  const filled = (t: string, m: RegExpExecArray) => set.has(m[2]!) && !/^[%#]/.test(m[3] ?? '') && !/^\$\{\w+\/[^}]*[*?[]/.test(t.slice(m.index, m.index + 200)) && !workedOut(command).includes(t.slice(m.index, t.indexOf('}', m.index) + 1));
  const changed = (t: string) => [...t.matchAll(CHANGED)].some((m) => !filled(t, m) && (m[3]?.[0] === ':' ? true : (m[1] || m[3]) && (set.has(m[2]!) || (m[1] === '!' && /^[*@]/.test(m[3] ?? '')))));
  const from = (t: string) => looked(t) || uses(t) || changed(t) || inside(t);
  for (const m of s.matchAll(/([\w-]{1,60})\s{0,9}\(\)\s{0,99}\{([^}]{0,2000})\}/g)) if (made(m[2]!)) tells.add(m[1]!);
  written();
  // echo "$(eval "$(…)")": the reader of commands loses count of such quotes.
  for (const m of s.matchAll(/\b(?:eval|(?:ba|z|k|da)?sh\s+-\w*c)\s+["']?(?=\$\(|\x60)/g)) if (made(part(s, m.index + m[0].length + (s[m.index + m[0].length] === '$' ? 1 : 0)))) return 'text';
  const fed = [...s.matchAll(/<\s+(?=<\()/g)].some((m) => made(part(s, m.index + m[0].length + 1))); // read x < <(…)
  // Twice, for a name may be given further on in a loop.
  for (const m of [...s.matchAll(GIVES), ...s.matchAll(GIVES)]) {
    const names = (m[1] ?? m[3] ?? m[4] ?? m[6])!.split(/ +/);
    const list = m[2] === '(';
    const given = list ? part(s, m.index + m[0].length - 1) : m[2] ?? '';
    const start = m.index + m[0].length - (m[2]?.length ?? 0) + (list ? 1 : 0);
    const before = m[4] ? lastOf(s.slice(Math.max(0, m.index - 300), m.index)) : '';
    const said = (m[4] && fed) || /<<<|<\s*<\(\s*(?:echo|printf)\s/.test(m[5] ?? '') || (/\|[\s{(]*(?:while\s+)?(?:IFS=\S*\s+)?$/.test(before) && (/\b(?:echo|printf)\s[^\n]*$/.test(before) || made(before)));
    if (m[3] || said || (m[6] && from(m[7]!)) || uses(given) || changed(given) || [...given.matchAll(TAKES)].some((k) => made(part(s, start + k.index + k[0].length - 1)))) names.forEach((n) => own.add(n));
    if (m[6] || list || /\w/.test(given.replace(/\$\S*/g, ''))) set.add(names[0]!);
  }
  for (const m of command.matchAll(/\bread\s+(?:-\w+\s+)*(\w+)\s*<</g)) own.add(m[1]!);
  for (const m of s.matchAll(/\b(?:declare|local|typeset)\s+-\w*n\w*\s+(\w+)=/g)) own.add(m[1]!);
  for (const m of s.matchAll(/\$\{(\w+):?=["']?(?=\$\(|\x60)/g)) if (inside(part(`{${s.slice(m.index + m[0].length)}`, 0))) own.add(m[1]!);
  for (const m of s.matchAll(/(?:^|[\s;&|({])(\w+)=["']?\$\((?:which|command\s+-v|type\s+-p)\s+(?:rm|shred|unlink|dd)\s*\)/gi)) own.add(m[1]!);
  for (const m of s.matchAll(/(?:^|[\s;&|({])set\s+--\s([^\n]{0,2000})/g)) if (from(m[1]!)) ['1', '2', '3', '@', '*'].forEach((n) => own.add(n));
  // f() { eval "$1"; }
  const functions = new Set([...s.matchAll(/([\w-]{1,60})\s{0,9}\(\)\s{0,99}\{(?:\s{0,99}["']?\$[1@*]|[^}]{0,500}?(?:\beval\s|sh\s+-c|[;\n]\s{0,99}["']?\$[1@*]))/g)].map((m) => m[1]!));
  written();
  // The same with a name in the place of each such $( ): the quotes inside it would end those around it for the reader.
  own.add('_made_');
  const far = reaches(command);
  let short = '';
  let to = 0;
  for (const m of s.matchAll(TAKES)) {
    if (m.index < to) continue;
    const x = part(s, m.index + m[0].length - 1);
    if (!made(x)) continue;
    short += s.slice(to, m.index);
    short += /<\s*$/.test(short) ? '/dev/null' : '${_made_}'; // < <(…) reads a text, not a file of that name
    to = m.index + m[0].length + x.length + 1;
  }
  short += s.slice(to);
  for (const line of new Set([s, short, ...(inner ? [] : [...innerCommands(s), ...(to ? innerCommands(short) : [])])])) {
    const { commands } = shellCommands(line);
    for (const [n, c] of commands.entries()) {
      if (much.left < 0) return 'text';
      const words = c.words.filter((w) => !w.redirect);
      const texts = words.map((w) => w.text);
      const at = programAt(texts, BEFORE);
      const name = words[at];
      const before = line.slice(Math.max(0, c.start - 2), c.start);
      // What goes on after $( ) is no command of its own (gcc -I$(…) -o x), and neither is a=(…), a=b or *x) in a case.
      if (!name || (before.endsWith(')') && (commands[n - 1]?.group.length ?? 0) > c.group.length) || before === '=(' || /^\*./.test(name.text) || (name.glob && line[name.end] === ')') || IN_A_TEST.test(line.slice(Math.max(0, c.start - 300), c.start)) || /^\w+(?:\[[^\]]*\])?\+?=/.test(name.text)) continue;
      const raw = (i: number) => line.slice(words[i]!.start, words[i]!.end) + (line[words[i]!.end] === '(' ? `(${part(line, words[i]!.end)})` : '');
      const picked = (i: number) => from(raw(i)) || /^["']?\$\{\w+\/\/?[^/}]*\/\w+\}|^["']?\$\{\w+:?\+(?:rm|cp|mv|cat|dd|shred|curl|sh|bash)\}/.test(raw(i));
      const all = () => line.slice(c.start, commands.slice(n + 1).find((d) => d.group.length <= c.group.length)?.start);
      // ${x,,} -rf y, which programAt takes for a variable that may be empty.
      if (texts.slice(0, at).some((w, i) => EMPTY.test(w) && picked(i))) return 'program';
      const base = name.text.replace(/^.*\//, '');
      // $(which rm)
      if (TOUCHES.test(/^["']?\$\((?:which|command\s+-v|type\s+-[pP])\s+(\w+)\s*\)/.exec(line.slice(name.start))?.[1] ?? '')) return 'program';
      const gets = texts.findIndex((w, i) => i > at && /^-\w*c$/.test(w));
      // /bin/c?t: nobody leaves out a letter of a program that is there on every computer.
      if ((name.glob && SYSTEM.test(name.text)) || (/[$\x60]/.test(name.text) && picked(at))) return 'program';
      if (base === 'xargs' && words[at + 1] && from(raw(at + 1))) return 'program';
      // xargs rm < list, xargs -a <(…) rm: the list is one that this command made up.
      if (base === 'xargs' && texts.some((w, i) => i > at && (A_SHELL.test(w) || TOUCHES.test(w))) && (c.words.some((w) => w.redirect === '<' && (files.has(plainly(w.text)) || (fed && w.text === '/dev/null'))) || (/^(?:-a|--arg-file)/.test(texts[at + 1]!) && words[at + 2] && (files.has(plainly(texts[at + 2]!)) || from(raw(at + 2)))))) return 'target';
      if (texts.slice(0, at).includes('eval') || /^(?:source|\.)$/.test(base) || (A_SHELL.test(base) && gets < 0) ? from(all()) : A_SHELL.test(base) && words[gets + 1] && from(raw(gets + 1))) return 'text';
      if (A_SHELL.test(base) && /\$[1-9@*]/.test(texts[gets + 1] ?? '') && words.some((_, i) => i > gets + 1 && from(raw(i)))) return 'text';
      // C="$(…)" python3 -c 'os.system(os.environ["C"])'
      if (own.size > 0 && PROGRAMS.test(base) && /environ|getenv|process\.env|\bENV\b/.test(all()) && /\b(?:system|[pP]open|run|call|exec\w*|spawn\w*)\b/.test(all()) && [...all().matchAll(/\w+/g)].some((w) => own.has(w[0]))) return 'code';
      if (functions.has(base) && from(all())) return 'function';
      if (files.size && (files.has(plainly(name.text)) || ((A_SHELL.test(base) || /^(?:source|\.)$/.test(base)) && c.words.some((w) => !w.redirect?.startsWith('>') && files.has(plainly(w.text)))))) return 'file';
      if (A_SHELL.test(base) && /^[^;|\n]{0,99}<&\s*\d/.test(line.slice(c.start, c.start + 100))) return 'text';
      if (far && c.words.some((w) => w.redirect && w.redirect !== '<<<' && line[w.start] !== '<' && w.open && from(line.slice(w.start, w.end) + (line[w.end] === '(' ? `(${part(line, w.end)})` : '')))) return 'target';
      if (((base === 'make' && from(all())) || RUNS.test(base) || (base === 'git' && texts.some((w) => /^alias\./.test(w)))) && words.some((w, i) => i > at && w.open && runs(base, texts, i, at) && from(raw(i)))) return 'text';
      // … | sh, and … | xargs sh -c {}
      const group = !c.piped && /\|\s*[({][^|()]{0,300}$/.test(line.slice(Math.max(0, c.start - 400), c.start));
      if ((c.piped || (group && /^(?:xargs|ba?sh|sh)$/.test(base))) && (A_SHELL.test(base) ? runsWhat(base, texts.slice(at + 1)).stdin : /^(?:at|batch)$/.test(base) || (/^(?:source|\.)$/.test(base) && texts.includes('/dev/stdin')) || (base === 'xargs' && texts.some((w) => A_SHELL.test(w) || TOUCHES.test(w))) || (PROGRAMS.test(base) && /\bsystem\b|\b(?:exec|execSync|popen|spawn|subprocess)\b/.test(all())) || (/^g?awk$/.test(base) && /\bsystem\s*\(|\|\s*"/.test(all())))) {
        const first = commands.find((d) => d.line === c.line)!;
        // for x in …; do printf …; done | sh, and (echo -n …; echo …) | sh
        if (made(line.slice(group || first === c || /^(?:done|fi|esac|\})$/.test(first.words[0]!.text) || /[)}]\s*\|&?\s*$/.test(line.slice(Math.max(0, first.start - 20), first.start)) ? 0 : first.start, c.start - 1).replace(AS_IT_IS, ''))) return 'text';
      }
      // The first word of grep is what it looks for, and an address is no file.
      const looksFor = /^(?:grep|sed|awk)$/.test(base) && !texts.some((w) => /^-(?:\w*[ef]|-(?:regexp|file|expression))/.test(w)) ? texts.findIndex((w, i) => i > at && !w.startsWith('-')) : -1;
      if (TOUCHES.test(base) && (REMOVES.test(base) || far) && words.some((w, i) => i > at && i !== looksFor && w.open && !(base === 'curl' && (/^https?:/.test(w.text) || (texts[i - 1]!.startsWith('-') && !/^-(?:T|-upload-file)$/.test(texts[i - 1]!) && !/^[\w.-]*=?@/.test(w.text)))) && from(raw(i)))) return 'target';
    }
  }
  if (much.left < 0) return 'text';
  // The text of bash -c '…' by itself: there it has the quotes that it is run with.
  for (const x of !inner && QUOTED.test(s) && A_TEXT.test(s) ? new Set(innerCommands(command)) : []) {
    const said = x.length < command.length ? look(x, much, true) : undefined;
    if (said) return said;
  }
  return undefined;
}
