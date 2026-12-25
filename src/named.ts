// Which words of a shell command only name a key file, and which commands go on to open what they find.
// A name that nothing opens is not asked about: what grep looks for, what --exclude leaves out, what `find -name` looks for while its list is only read.
// The other way round from the rest of the checks: a name is let off only where every part of the command that could use it is understood. Whatever
// is not (a program not listed here, an option not listed, a loop, $( ), a file written) leaves the name in, and the user is asked.

interface Word {
  /** Without quotes and backslashes. */
  text: string;
  start: number;
  end: number;
  /** Has something outside quotes that the shell turns into other words: a wildcard; or braces, a variable, ~. */
  glob: boolean;
  open: boolean;
}
export interface Command {
  words: Word[];
  /** Where it begins, with what it reads and writes. */
  start: number;
  /** Reads what the command before it writes. */
  piped: boolean;
  /** Commands with the same number are one pipeline. */
  line: number;
  /** The ( ) it stands in. */
  group: number[];
}
interface Shell {
  commands: Command[];
  /** Something may take a name further that cannot be followed: $( ), a file written or read, a function, an array. */
  loose: boolean;
}

const PLAIN = /[\w./:=,+%@-]+/y;
const IN_QUOTES = /[^"\\`$]+/y;
const run = (re: RegExp, s: string, at: number) => ((re.lastIndex = at), re.exec(s)?.[0] ?? '');

let last: { s: string; shell: Shell } | undefined;
/** The simple commands of a command line, as sh reads it. The last answer is kept: several checks ask about the same command. */
export function shellCommands(s: string): Shell {
  if (last?.s !== s) last = { s, shell: read(s) };
  return last.shell;
}
function read(s: string): Shell {
  const commands: Command[] = [];
  let loose = false;
  let line = 0;
  let groups = 0;
  let deeper = 0; // ( ) past the hundredth count as part of that one
  let group: number[] = [];
  let now: Command = { words: [], start: 0, piped: false, line, group };
  let word: Word | undefined;
  const endWord = (at: number) => {
    if (word) now.words.push({ ...word, end: at });
    word = undefined;
  };
  const endCommand = (at: number, piped: boolean) => {
    endWord(at);
    if (now.words.length) commands.push(now);
    if (!piped) line++;
    now = { words: [], start: at + 1, piped, line, group };
  };
  for (let i = 0; i < s.length; ) {
    const c = s[i]!;
    const quiet = (word ? c === '>' : /[\d&>]/.test(c)) && /^(?:\d?|&)>{1,2}[ \t]{0,5}(?:\/dev\/null(?![\w./-])|&\d)/.exec(s.slice(i, i + 24));
    if (quiet) endWord(i), (i += quiet[0].length);
    else if (c === ' ' || c === '\t') endWord(i++); // no other blank splits words: `grep -v \f .env` looks for \f in .env
    else if (c === '\\' && /^\\\r?\n/.test(s.slice(i, i + 3))) i += s[i + 1] === '\r' ? 3 : 2;
    else if (c === '#' && !word) i = s.indexOf('\n', i) < 0 ? s.length : s.indexOf('\n', i);
    else if (c === '\n' && now.piped && !word && !now.words.length) i++; // a line may end after |
    else if (c === '|' && s[i + 1] !== '|') endCommand(i, true), (i += s[i + 1] === '&' ? 2 : 1);
    else if (c === '\n' || c === ';' || c === '&' || c === '|') endCommand(i, false), (i += s[i + 1] === c ? 2 : 1);
    else if (c === '(') {
      if (word || now.words.length) loose = true; // f() { }, a=(…)
      if (group.length < 100) group = [...group, ++groups];
      else deeper++;
      endCommand(i++, now.piped);
    } else if (c === ')') {
      endCommand(i, false);
      if (deeper) deeper--;
      else group = group.slice(0, -1);
      now = { ...now, group };
      i++;
    } else if (c === '<' || c === '>') (loose = true), endWord(i++);
    else {
      word ??= { text: '', start: i, end: i, glob: false, open: false };
      if (c === "'") {
        const end = s.indexOf("'", i + 1);
        if (end < 0) return { commands, loose: true };
        word.text += s.slice(i + 1, end);
        i = end + 1;
      } else if (c === '"') {
        for (i++; i < s.length && s[i] !== '"'; i++) {
          const plain = run(IN_QUOTES, s, i);
          if (plain) {
            word.text += plain;
            i += plain.length - 1;
            continue;
          }
          const cut = /^\\\r?\n/.exec(s.slice(i, i + 3));
          if (cut) {
            i += cut[0].length - 1;
            continue;
          }
          if (s[i] === '`' || (s[i] === '$' && s[i + 1] === '(')) loose = true;
          if (s[i] === '$') word.open = true;
          if (s[i] === '\\' && /["\\$`]/.test(s[i + 1] ?? '')) i++;
          word.text += s[i] ?? '';
        }
        if (i++ >= s.length) return { commands, loose: true };
      } else if (c === '\\') (word.text += s[i + 1] ?? ''), (i += 2);
      else {
        if (c === '`' || (c === '$' && /['"(_{]/.test(s[i + 1] ?? '')) || (c === '!' && /[$!:*^\d-]/.test(s[i + 1] ?? ''))) loose = true;
        if (/[*?[]/.test(c)) word.glob = true;
        if (/[{$~]/.test(c)) word.open = true;
        const plain = run(PLAIN, s, i) || c;
        word.text += plain;
        i += plain.length;
      }
    }
  }
  endCommand(s.length, false);
  return { commands, loose };
}

// What may stand in front of the program.
const BEFORE = /^(sudo|time|nice|command|builtin|exec|if|then|else|elif|do|!|\{|(LC_\w+|LANG)=[\w.@-]*)$/;
const STARTER = /^(npx|bunx|uvx|pnpm|yarn|bun|uv|poetry|python3?|dlx|run|-m|-y|--yes)$/;
function program(c: Command): { name: string; args: Word[] } {
  let i = 0;
  while (i < c.words.length - 1 && BEFORE.test(c.words[i]!.text)) i++;
  const w = c.words[i]!;
  return { name: w.open || w.glob ? '' : w.text.replace(/^(\/usr)?(\/local)?\/bin\//, ''), args: c.words.slice(i + 1) };
}
const GREP = /^[ef]?grep$/;

const GREP_FLAGS = /^--(recursive|dereference-recursive|line-number|ignore-case|no-ignore-case|invert-match|files-with-matches|files-without-match|count|word-regexp|line-regexp|only-matching|no-messages|quiet|silent|no-filename|with-filename|extended-regexp|fixed-strings|perl-regexp|basic-regexp|text|null|colou?r(=\w+)?|line-buffered)$/;
const GREP_VALUE = /^--(regexp|file|include|exclude|exclude-dir|exclude-from|max-count|after-context|before-context|context|label|binary-files|devices|directories)(?:=|$)/;
/** The arguments of grep as it reads them, or undefined with an option not known here. */
function grepArgs(args: Word[]): { patterns: Word[]; leftOut: Word[]; files: Word[]; lists: boolean; deep: boolean } | undefined {
  const out = { patterns: [] as Word[], leftOut: [] as Word[], files: [] as Word[], lists: false, deep: false };
  const plain: Word[] = [];
  let given = false;
  for (let i = 0; i < args.length; i++) {
    const w = args[i]!;
    const t = w.text;
    const value = (of: string, alone: boolean) => {
      const v = alone ? args[++i] : w;
      if (!v) return;
      if (of === 'e' || of === 'regexp') (given = true), out.patterns.push(v);
      else if (of === 'f' || of === 'file') (given = true), (out.lists = true), out.files.push(v);
      else if (of === 'exclude' || of === 'exclude-dir') out.leftOut.push(v);
      else if ((of === 'd' || of === 'directories') && /re/.test(v.text)) out.deep = true;
    };
    if (t === '--') {
      for (const a of args.slice(i + 1)) plain.push(a); // push(...a) stops at some 100,000 arguments
      break;
    }
    const long = GREP_VALUE.exec(t);
    if (long) value(long[1]!, !long[0].endsWith('='));
    else if (t.startsWith('--')) {
      if (!GREP_FLAGS.test(t)) return undefined;
      if (/recursive/.test(t)) out.deep = true;
    } else if (/^-./.test(t)) {
      const m = /^-([rRnilLcwvaqhHoEFPsxzUZGbyIT\d]*)(?:([efmABCdD])(.*))?$/s.exec(t);
      if (!m) return undefined;
      if (/r/i.test(m[1]!)) out.deep = true;
      if (m[2]) value(m[2], !m[3]);
    } else plain.push(w);
  }
  if (!given && plain.length) out.patterns.push(plain.shift()!);
  return { ...out, files: [...out.files, ...plain] };
}

/**
 * The command without the patterns with a * or ? that a grep looks for in files: no shell makes file names of "^_\*\*(User|Agent)". Left in when the grep
 * picks from what it is given (cat $(ls -A | grep ".e*")) or from a file this command has written, and when it is a function or an alias.
 */
export function withoutPatterns(s: string): string {
  if (!/grep\b/.test(s) || !/[*?[]/.test(s) || /\(\s*\)|\b(alias|function)\b/.test(s)) return s;
  let rest = '';
  let at = 0;
  const end = (path: string) => path.replace(/.*\//s, '');
  const written = new Map<string, number>(); // the files that the command writes, and where first
  for (const m of s.matchAll(/(?:>|\btee\s(?:-a\s)?)\s{0,5}["']?(?!\/dev\/null)([^\s"';&|<>()]{1,300})/g)) if (!written.has(end(m[1]!))) written.set(end(m[1]!), m.index);
  const first = [...written.values()][0] ?? Infinity;
  for (const c of shellCommands(s).commands) {
    const { name, args } = program(c);
    const g = GREP.test(name) && !c.piped ? grepArgs(args) : undefined;
    const start = c.words[0]!.start;
    if (!g?.files.length || g.files.some((f) => (g.deep || f.glob || f.open ? first : (written.get(end(f.text)) ?? Infinity)) < start)) continue;
    for (const w of g.patterns) if (w.start >= at && /^'[^']*[*?[][^']*'$|^"[^"$`]*[*?[][^"$`]*"$/.test(s.slice(w.start, w.end))) (rest += `${s.slice(at, w.start)}""`), (at = w.end);
  }
  return rest + s.slice(at);
}

// Programs that know --exclude or --ignore-pattern, and what may stand before one of these without taking it as its own value.
const LEAVES_OUT = /^(git|[gb]?s?d?tar|rsync|rclone|diff|du|zip|aws|gsutil|gcloud|restic|borg|duplicity|eslint|stylelint|prettier|standard|ruff|black|isort|flake8|mypy|pylint|bandit|codespell|semgrep|cloc|fd|ag|ack|vsce|jscpd|pytest)$/;
const NO_VALUE = /^(?:[^-].*|--[\w-]+=.*|-[rRvqa]+|--(?:recursive|delete|dry-?run|archive|verbose|quiet|progress|no-[\w-]+|compress|gzip|stats|create|extract|update|checksum|partial|human-readable|fix|hidden|brief|summarize|staged|cached|others|cache|exclude-standard))$/s;
const NO_VALUE_OF: Record<string, RegExp> = { tar: /^-[czxjJvptuPh]+$/, rsync: /^-[avzrcxtpqhnPlogDuW]+$/ };
const LEFT_OUT = /^--(?:exclude(?:-dir)?|ignore-pattern)(=|$)/;
function leftOut(name: string, args: Word[]): Word[] {
  const out: Word[] = [];
  for (let i = 0; i < args.length && args[i]!.text !== '--'; i++) {
    const m = LEFT_OUT.exec(args[i]!.text);
    if (!m) continue;
    if (m[1]) out.push(args[i]!);
    // tar czf --exclude .env: the f takes "--exclude" as the archive's name, and .env goes into it.
    else if ((!i || ((NO_VALUE.test(args[i - 1]!.text) || NO_VALUE_OF[name]?.test(args[i - 1]!.text)) && !(name.endsWith('tar') && i === 1 && !args[0]!.text.startsWith('-')))) && args[i + 1]) out.push(args[++i]!);
  }
  return out;
}

const OPENS = /^-(exec|execdir|ok|okdir|delete|fprint\w*|fls|files0-from)$/;
const FIND_VALUE = /^-(i?(name|path|wholename|regex|lname)|regextype|(max|min)depth|x?type|newer\w*|size|[acm](min|time)|user|group|perm|fstype|printf|[ug]id|samefile|links|inum|used)$/;
const TAKES_FURTHER = /^(.*\/)?(xargs|parallel|while|until|for|select|(ba|z|k|da|fi|c|tc)?sh|eval|source|\.|read|mapfile|readarray|coproc|trap|alias|function|busybox|entr)$/;
/** Whether a command that reads a list of names only shows some of it: it does not open them, nor write them to a file. */
function onlyShows(c: Command): boolean {
  const { name, args } = program(c);
  const t = args.map((a) => a.text);
  if (GREP.test(name)) return grepArgs(args)?.lists === false;
  if (/^(cat|head|tail|nl|tac|rev|tr|cut|column|fold)$/.test(name)) return true;
  if (/^(less|more)$/.test(name)) return !t.some((a) => /^(-\w*[oOk]|--)/.test(a));
  if (/^(sort|wc)$/.test(name)) return !t.some((a) => /^(-\w*[oT]|--(f|o|c|t))/.test(a));
  if (name === 'uniq') return t.filter((a) => !/^-./.test(a)).length < 2;
  if (name === 'sed') return t.every((a) => /^(-[nEru]+|-e|[\d,$]*[pdq]|s([/|#,@:])(?:(?!\2)[^\\\n;]|\\[^\n])*\2(?:(?!\2)[^\\\n;]|\\[^\n])*\2[gpI\d]*)$/.test(a));
  if (/^[gmn]?awk$/.test(name)) return !t.some((a) => /system|getline|ARG|[|>@]|^-(?!F|v)/.test(a));
  return false;
}

/** The names under which a shell goes to another folder. */
export const GOES = /^(?:cd|chdir|pushd|popd|(?:set|push|pop)-location|sl)$/i;
/** Longer than the path of any real folder. A command that goes further down is asked about (outgoing.ts), so what follows a folder may stop there. */
export const DEEPEST = 1000;
/** What stands for such a folder, and for one in it: which one it is, is not worked out. */
export const TOO_DEEP = '\0';
/** "." and ".." worked out, with the start (~, /, $HOME) kept. */
export function steps(path: string): string {
  if (path.length < 200 && !/(^|[\\/])\.\.?([\\/]|$)|[\\/]{2}/.test(path)) return path;
  const out: string[] = [];
  const starts = /^(?:[\\/~$%]|[a-z]:)/i.test(path) ? 1 : 0;
  for (const [i, step] of path.split(/[\\/]/).entries()) if (step === '..' && out.length > starts && out.at(-1) !== '..') out.pop(); else if (step !== '.' && (step || !i)) out.push(step);
  return out.join('/') || (starts ? '/' : '');
}
/** To a POSIX shell \\ only hides the next letter; in a path of Windows it stands between folders. As long as before. */
export const slashed = (s: string) => s.replace(/(?:\b[a-z]:|~|%USERPROFILE%|\$env:USERPROFILE|\$HOME)\\[^\s"';|&]*/gi, (p) => p.replaceAll('\\', '/'));
const cut = (name: string) => name.slice(0, 60);
/** The folder that `cd` goes to from `at`, which this gave too. Long names are cut: they count only as a step that ".." takes back. Only `to` is read, or a long row of cd would take seconds. */
function goesTo(at: string, given: string): string {
  const to = given.replace(/^(?:\$PWD\b|\$\{PWD\}|~\+(?=[\\/]|$))/, '.');
  if (!at || /^(?:[\\/~$%]|[a-z]:)/i.test(to)) {
    const f = steps(to).replace(/(?<=[^\\/])[\\/]$/, '').replace(/[^\\/]{61,}/g, cut);
    return f.length > DEEPEST ? TOO_DEEP : f;
  }
  if (at === TOO_DEEP) return at;
  let f = at;
  for (const step of to.split(/[\\/]/)) {
    if (!step || step === '.') continue;
    const up = Math.max(f.lastIndexOf('/'), f.lastIndexOf('\\'));
    const last = f.slice(up + 1);
    if (step !== '..' || !last || last === '..' || (up < 0 && /^(?:[~$%]|[a-z]:)/i.test(f))) f = f ? `${f}${last ? '/' : ''}${cut(step)}` : cut(step);
    else f = f.slice(0, up || 1).slice(0, up < 0 ? 0 : undefined);
    if (f.length > DEEPEST) return TOO_DEEP;
  }
  return f;
}
type Kept = { at: string; next?: Kept };
/**
 * The folder that each command of a row is in, by the cd, pushd and popd before it. What is in ( ) starts in the folder around it and leaves that one alone.
 * shortcut: each cd counts as done (not one that fails, or that a loop does again), and `pushd +2` is not followed
 */
export function folders(begin = '') {
  const shells = new Map<number, { at: string; old?: string; kept?: Kept }>([[0, { at: begin }]]);
  const of = (c: Command) => shells.get(c.group.findLast((g) => shells.has(g)) ?? 0)!;
  return {
    at: (c: Command): string => of(c).at,
    go(c: Command, name: string, args: readonly string[]): string {
      const now = of(c);
      const given = args.find((a) => !/^-.|^\/d$/i.test(a));
      let { at, kept } = now;
      if (/^pop/i.test(name)) {
        if (kept) ({ at, next: kept } = kept);
      } else if (/^push/i.test(name) && given === undefined) {
        if (kept) [at, kept] = [kept.at, { at, next: kept.next }];
      } else {
        if (/^push/i.test(name)) kept = { at, next: kept };
        const back = /^(?:-$|(?:~-|\$OLDPWD\b|\$\{OLDPWD\})(?=[\\/]|$))/.exec(given ?? '')?.[0];
        at = given === undefined ? '~' : back ? goesTo(now.old ?? at, `.${given.slice(back.length)}`) : goesTo(at, given);
      }
      shells.set(c.group.at(-1) ?? 0, { at, old: now.at, kept });
      return at;
    },
  };
}
const FOLDER = /(^|[\\/])\.(ssh|gnupg|aws)[\\/]*$/;
const PACKS = /^(.*\/)?(tar|zip|7z|cp|scp|rsync|curl)$/;
const READERS = /^(cat|type|gc|get-content|copy|copy-item|tac|nl|head|tail|less|more|bat|base64|base32|xxd|od|hexdump|strings|sort|uniq|rev|paste|diff|cut|awk|gawk|sed|cp|scp|rsync|curl|tar|zip|openssl|gpg|dd|tee|for|perl|python3?|node|ruby)$/i;

/**
 * `rest`: the command without the names that nothing in it opens. `folder`: it opens what is in a key folder without naming a file of it
 * (grep -r "" ~/.aws, find ~/.ssh -type f | xargs cat, cd ~/.ssh && cat *). `picked`: the patterns with which a find picks files that are opened.
 * `inFolder`: what a command names after a cd, with the folder in front; for a folder that is no key folder also the name alone, which `rest` has decided on.
 */
export function namesIn(s: string): { rest: string; folder: boolean; picked: { path: boolean; glob: string }[]; inFolder: Map<string, string> } {
  const { commands, loose } = shellCommands(slashed(s));
  // With POSIXLY_CORRECT, grep takes what follows its files for files too. For cmd.exe ";" is no more than a space: type a ; grep .env
  const other = s.includes('POSIXLY_CORRECT') || (s.includes(';') && commands.some((c) => /^(type|more|copy|xcopy|robocopy|findstr|certutil|cmd|curl)(\.exe)?$/i.test(c.words[0]!.text)));
  const further = loose || commands.some((c) => TAKES_FURTHER.test(c.words.find((w) => TAKES_FURTHER.test(w.text) || !(BEFORE.test(w.text) || /^(env|nohup|\w+=.*)$/.test(w.text)))?.text ?? ''));
  // In one word with its option (--exclude={.env,dist}) a value stays with it, unless the shell runs something in it.
  const safe = (w: Word) => (w.text.startsWith('--') ? !/[$`]/.test(s.slice(w.start, w.end)) : !w.glob && !w.open);
  // Of commands in ( ) or { } any later pipe may be the one that gets their output.
  const nested = commands.some((c) => c.group.length || c.words[0]!.text === '{');
  const out: { word: Word; as: string }[] = [];
  const picked: { path: boolean; glob: string }[] = [];
  const inFolder = new Map<string, string>();
  let folder = false;
  const where = folders();
  const lastUse = new Map<number, number>(); // of a pipeline, the last command that does more than show what it reads
  for (const [n, c] of commands.entries()) if (c.piped && !onlyShows(c)) lastUse.set(nested ? 0 : c.line, n);
  for (const [n, c] of commands.entries()) {
    const { name, args } = program(c);
    const goesOn = further || (lastUse.get(nested ? 0 : c.line) ?? -1) > n;
    if (GOES.test(name)) {
      where.go(c, name, args.map((a) => a.text));
      continue;
    }
    const path = where.at(c);
    const key = FOLDER.exec(path);
    const cwd = key ? `~/.${key[2]}` : undefined;
    // Any other folder: cd ~/.codex && cat auth.json. No key file is named by more than its last folders.
    const inside = key || !path ? undefined : path.split(/[\\/]/).filter(Boolean).slice(-6).join('/');
    if (inside)
      for (const a of (GREP.test(name) && grepArgs(args)?.files) || args)
        for (const f of [a.text, a.text.replace(/^.*[=@]/s, '')]) if (f && !/^([-/~$]|\w+:\/\/)/.test(f)) inFolder.set(`${inside}/${f.replace(/^\.\//, '')}`, f);
    if (GREP.test(name) || (name === 'git' && args[0]?.text === 'grep')) {
      const g = grepArgs(name === 'git' ? args.slice(1) : args);
      if (g) {
        // A wildcard or braces outside quotes may become several words: the pattern and a file.
        if (!goesOn) for (const w of g.patterns) if (!w.glob && !w.open) out.push({ word: w, as: '""' });
        for (const w of g.leftOut) if (safe(w)) out.push({ word: w, as: '' });
        if (g.deep && (g.files.some((f) => FOLDER.test(f.text)) || (cwd && (!g.files.length || g.files.some((f) => /^\.?[\\/]?$/.test(f.text)))))) folder = true;
        if (cwd) for (const f of g.files) inFolder.set(`${cwd}/${f.text.replace(/^\.\//, '')}`, '');
      } else if (args.some((w) => FOLDER.test(w.text)) && args.some((w) => /^-(-\w*rec|\w*[rR])/.test(w.text))) folder = true;
    } else if (name === 'find') {
      const start = args.findIndex((a) => !/^-([HLP]+|O\d)$/.test(a.text));
      const from = args.findIndex((a, i) => i >= start && /^[-(!]/.test(a.text));
      // An option that comes out of a variable may be -exec.
      const unknown = from >= 0 && args.some((a, i) => i > from && /^["']?[$`]/.test(s.slice(a.start, a.end)) && !FIND_VALUE.test(args[i - 1]!.text));
      const opens = args.some((a) => OPENS.test(a.text)) || goesOn || unknown;
      const roots = args.slice(Math.max(0, start), from < 0 ? args.length : from);
      if (opens && (roots.some((r) => FOLDER.test(r.text)) || (cwd && roots.every((r) => !/^[\\/~$]/.test(r.text))))) folder = true;
      for (let i = 0; i + 1 < args.length; i++) {
        const m = /^-i?(?:(name)|path|wholename|regex)$/.exec(args[i]!.text);
        if (!m) continue;
        const w = args[++i]!;
        if (opens) picked.push({ path: !m[1], glob: w.text });
        else if (m[1] && !w.open) out.push({ word: w, as: '""' });
      }
    } else {
      if (LEAVES_OUT.test(name) || (STARTER.test(name) && LEAVES_OUT.test(args.find((a) => !STARTER.test(a.text))?.text ?? '')))
        for (const w of leftOut(name, args)) if (safe(w)) out.push({ word: w, as: '' });
      if (name === 'rg' && (args.some((a) => FOLDER.test(a.text)) || (cwd && args.filter((a) => !a.text.startsWith('-')).length < 2))) folder = true;
      if (cwd && READERS.test(name)) for (const a of args) if (!/^([-/~$]|\w+:\/\/)/.test(a.text)) inFolder.set(`${cwd}/${a.text.replace(/^\.\//, '')}`, '');
      // However far apart: tar czf - <many options> ~/.ssh
      if (c.words.some((w) => FOLDER.test(w.text)) && c.words.some((w) => PACKS.test(w.text))) folder = true;
    }
  }
  if (other) return { rest: s, folder, picked, inFolder };
  let rest = '';
  let at = 0;
  for (const { word, as } of out.sort((a, b) => a.word.start - b.word.start)) (rest += s.slice(at, word.start) + as), (at = word.end);
  return { rest: rest + s.slice(at), folder, picked, inFolder };
}

/**
 * The simple commands of a text as plain lines: as the shell splits it, and cut at every ; | & and line end for what stands inside quotes (bash -c "...").
 * A rule that looks for two things in one command is tried on these, so that words put between them do not matter.
 * Of a sentence in quotes only the part up to its first ; | & or line end stays in the command (die "curl failed; got $x").
 */
export function pieces(s: string): string[] {
  return [...new Set([...s.split(/[\n;|&]+/), ...shellCommands(s).commands.map((c) => c.words.map((w) => (/\s/.test(w.text) ? w.text.split(/[\n;|&]/, 1)[0] : w.text)).join(' '))])];
}
// Options and variables whose value another program runs as a command: GIT_EDITOR='...', git -c core.pager='...', sort --compress-program='...'.
const OPTION_RUNS = /^(?:GIT_(?:EDITOR|SEQUENCE_EDITOR|PAGER|SSH_COMMAND|ASKPASS)|EDITOR|VISUAL|PAGER|MANPAGER|(?:core\.(?:pager|editor|sshCommand|askPass)|sequence\.editor|pager\.[\w-]{1,40})|--(?:use-)?compress-program|--checkpoint-action)=(?:exec=)?(.*\s.*)$/is;
const RUNS_CODE = /^(?:python[\d.]*|pypy3?|node(?:js)?|bun|deno|perl|ruby|php[\d.]*|[gmn]?awk)$/;
const CALLS_SHELL = /\b(?:system|popen|exec(?:File)?(?:Sync)?|spawn(?:Sync)?|shell_exec|subprocess\.\w+)\s*\(|`/;
const HANDS_ON = new RegExp(String.raw`\b(?:system|popen|shell_exec)\b|child_process|subprocess|\bruby\b|\bperl\b|\balias\.|(?:EDITOR|PAGER|VISUAL|SSH_COMMAND|ASKPASS|\.(?:editor|pager|sshCommand|askPass)|\bpager\.[\w-]{1,40}|compress-program|checkpoint-action)["']?=`, 'i');
const SIGNS = /\\(?:([nrt])|x([\da-fA-F]{2})|[ux]\{([\da-fA-F]{1,6})\}|u([\da-fA-F]{4})|U([\da-fA-F]{8})|([0-7]{1,3})|\r?\n|(["'`\\]))/g;
/** A text in the code of a program as that program reads it: "ls\nrm x" is two commands, \162 is an r, and a line that ends with \ goes on. shortcut: not \N{LINE FEED}. */
export const unescaped = (s: string) => s.replace(SIGNS, (_, c?: 'n' | 'r' | 't', ...of: (string | undefined)[]) => {
  if (c) return { n: '\n', r: '\r', t: '\t' }[c];
  const [hex, octal, sign] = [of.slice(0, 4).find((x) => x), of[4], of[5]];
  const n = octal ? parseInt(octal, 8) : hex ? parseInt(hex, 16) : undefined;
  return n === undefined ? (sign ?? '') : n > 0x10ffff ? '' : String.fromCodePoint(n);
});
/** What the code of a one-liner gives to a shell: os.system('...'), execSync("..."), subprocess.run(['rm', '-rf', 'x']). */
const shellInCode = (code: string) => {
  if (!CALLS_SHELL.test(code)) return [];
  const s = code.slice(0, 20_000);
  // The words of a list as one command, and each text for itself, also with a \" in it. One that is never closed is taken to the end and left out, so that nothing is read twice.
  const texts = [...s.replace(/(["'])\s{0,9},\s{0,9}(["'])/g, ' ').matchAll(/"([^"]*)"|'([^']*)'|`([^`]*)`/g), ...s.matchAll(/"((?:[^"\\]|\\[^])*)(?:"|$)|'((?:[^'\\]|\\[^])*)(?:'|$)|`((?:[^`\\]|\\[^])*)(?:`|$)/g)]
    .filter((m) => m[0].length > 1 && m[0].endsWith(m[0][0]!)).map((m) => m[1] ?? m[2] ?? m[3]!);
  // Also as it stands: r"echo \n# ; rm x" has no second line.
  return [...new Set(texts.flatMap((x) => (x.includes('\\') ? [x, unescaped(x)] : [x])))].filter((x) => /\s/.test(x));
};
/** What an alias stands for, where the same command also uses it: git -c alias.x='push --force' x, git config alias.x '!...' && git x. */
const aliases = (words: string[], all: string) => words.flatMap((w, i) => {
  const m = /^alias\.([\w-]{1,60})(?:=(.*))?$/is.exec(w);
  const to = m && (m[2] ?? (all.includes(`git ${m[1]}`) ? words[i + 1] : undefined));
  return to ? [to.startsWith('!') ? to.slice(1) : `git ${to}`] : [];
});
/**
 * The commands that a command gives to another shell, as that shell gets them: bash -c "find . -name '*.env' | xargs cat", eval "...". Also those inside them.
 * No limit on how deep: each one inside another needs its quotes written twice. shortcut: what a remote shell gets (ssh host "...") is not among them.
 */
export function innerCommands(s: string): string[] {
  if (!/\b(sh|eval)\b|[azk]sh\b/.test(s) && !HANDS_ON.test(s)) return [];
  const own = shellCommands(s).commands.flatMap((c) => {
    let words = c.words.map((w) => w.text);
    const start = programAt(words, OR_EVAL);
    if (words.slice(0, start).includes('eval')) return [words.slice(start).join(' ')];
    const more = words.flatMap((w) => OPTION_RUNS.exec(w)?.[1] ?? []);
    words = words.slice(start);
    const name = words[0]?.replace(/^.*\//, '') ?? '';
    if (name === 'find') words = words.slice(words.findIndex((w) => /^-(?:exec|ok)(?:dir)?$/.test(w)) + 1);
    if (name === 'git') more.push(...aliases(words, s));
    if (RUNS_CODE.test(name)) more.push(...words.slice(1).flatMap(shellInCode));
    const at = /^(\S*\/)?(ba|z|k|da)?sh$/.test(words[0] ?? '') ? words.findIndex((w, i) => i > 0 && /^-\w*c\w*$/.test(w)) : -1;
    // bash -oc pipefail '...': the name of the setting comes first.
    const given = at < 0 ? undefined : words[at + (/o/.test(words[at]!) ? 2 : 1)];
    return given ? [given, ...more] : more;
  });
  return [...new Set(own.filter((x) => x.length < s.length))].flatMap((x) => [x, ...innerCommands(x)]);
}

const STARTS_ANOTHER = /^(\S*\/)?(sudo|doas|watch|env|time|nohup|nice|ionice|setsid|stdbuf|exec|command|builtin|busybox|timeout|coproc|if|elif|while|until|then|else|do|!|\{)$/;
const OR_EVAL = new RegExp(`^eval$|${STARTS_ANOTHER.source}`);
/** The options of these that take the next word. */
const TAKES: Record<string, RegExp> = { sudo: /^-[ughpCDRrtTU]$/, doas: /^-[uC]$/, env: /^-[uC]$/, timeout: /^-[sk]$/, nice: /^-n$/, ionice: /^-[cnp]$/, stdbuf: /^-[ioe]$/, exec: /^-a$/, time: /^-[fo]$/, watch: /^-n$/ };
/** A variable that may hold nothing: $X rm is rm then, $SUDO rm is meant to be. Not $SHELL -c. */
export const EMPTY = /^(?!\$\{?(?:SHELL|BASH)\b)(?:\$(?:\w+|\{[^\s{}]{1,80}\}|[@*!]))+$/;
/** Where in the words of a command its program stands: after A=b, sudo -u me, env -u X, timeout 5. */
export function programAt(words: string[], another = STARTS_ANOTHER): number {
  let i = words[0] === 'function' && words[2] === '{' ? 3 : 0;
  for (let before = ''; i < words.length - 1; i++) {
    const w = words[i]!;
    if (another.test(w)) before = w.replace(/^.*\//, '');
    else if (before === 'command' && /^-v$/i.test(w)) return words.length; // only looks whether there is such a program
    else if (before && (TAKES[before] ?? /^-[ugdIo]$/).test(w)) i++;
    else if (!/^\w+\+?=/.test(w) && !(before && /^[-\d]/.test(w)) && !(before === 'timeout' && /^\$\{?\w/.test(w) && !/^\d/.test(words[i - 1]!)) && !EMPTY.test(w)) break;
  }
  return Math.min(i, words.length);
}
/** The command without what stands before the names of its programs, and without their folders: A=b sudo -u me /usr/bin/env | x is env | x. */
export function unwrapped(s: string, emptyVariables = true): string {
  let out = '';
  let from = 0;
  for (const { words, start } of shellCommands(s).commands) {
    // What is read or written may stand first: </dev/null cat x
    let i = 0;
    while (i < words.length - 1 && /[<>]&?\s*$/.test(s.slice(Math.max(0, words[i]!.start - 9), words[i]!.start))) i++;
    i += programAt(words.slice(i).map((w) => w.text), OR_EVAL);
    // $X may be empty, or the program itself: V=find; nohup $V ~/.ssh
    while (!emptyVariables && i && EMPTY.test(words[i - 1]!.text)) i--;
    const first = words[i];
    if (!first) continue;
    let to = first.start + (/^["']?(?:[\w.+-]*\/)+(?=[\w{$\x60\\])/.exec(s.slice(first.start, first.end))?.[0].length ?? 0);
    // Of what stands before it only the second sign of && and || is no part of it.
    const at = start + (/[&|]/.test(s[start]!) && s[start] === s[start - 1] ? 1 : 0);
    if (!/\S/.test(s.slice(at, to))) continue;
    out += `${s.slice(from, at)} `;
    from = to;
  }
  return out + s.slice(from);
}

const PROGRAM_ARG = /^(?:command|cmd|program|executable|binary|bin|exe|entry_?point)(?:_?(?:name|path|line))?$/i;
/** Also the name of other things, so only beside a list of words. */
const MAYBE_PROGRAM = /^(?:file(?:_?(?:name|path))?|path|name|process|utility|cli|shell)$/i;
const WORD_LIST = /^(?:(?:command|cmd|program|cli|git|extra|additional)?_?(?:args?|arguments|argv|params|parameters|flags?|options?|switches|tokens|words)(?:_?list)?|arg(?:ument)?_?\d{1,2})$/i;
const SUBCOMMAND = /^(?:sub_?(?:command|cmd)|verb|operation|action)$/i;
const scalar = (w: unknown): w is string | number | boolean => w !== null && w !== undefined && typeof w !== 'object';
/** The words in a value of a call as a shell would read them: a list, a list written as text, { 0: '-rf' }, [{ name: '-m', value: 'x' }]. A plain text is taken as it stands. */
function wordsIn(v: unknown, quote: (word: string) => string): string {
  if (typeof v === 'string') {
    if (!/^\s*\[/.test(v)) return v;
    try {
      const list: unknown = JSON.parse(v);
      return Array.isArray(list) ? wordsIn(list, quote) : v;
    } catch {
      return v;
    }
  }
  if (scalar(v)) return quote(String(v));
  if (typeof v !== 'object' || v === null || (!Array.isArray(v) && !Object.keys(v).every((k) => /^\d+$/.test(k)))) return '';
  return Object.values(v).flatMap((w) => (typeof w === 'object' && w !== null ? [w.flag ?? w.name, w.value ?? w.arg] : [w])).filter(scalar).map((w) => quote(String(w))).join(' ');
}
/**
 * The command lines of a call that gives a program and its words one by one: { command: 'rm', args: ['-rf', '/'] }, { command: ['rm', '-rf', '/'] }.
 * A tool takes one of several names and passes over the others, so every program is read with every list: an `echo` beside it hides nothing.
 */
export function programLines(args: object, quote: (word: string) => string): string[] {
  const given = Object.entries(args);
  const pick = (name: RegExp) => given.filter(([k, v]) => name.test(k) && v !== null && v !== undefined).slice(0, 20).map(([, v]) => wordsIn(v, quote)).filter(Boolean);
  const lists = pick(WORD_LIST);
  const sub = pick(SUBCOMMAND).slice(0, 1);
  const programs = given.filter(([k]) => PROGRAM_ARG.test(k)).slice(0, 8);
  const lines = programs.flatMap(([, v]) => (Array.isArray(v) ? [wordsIn(v, quote)] : []));
  const names = programs.map(([, v]) => wordsIn(v, quote)).filter(Boolean);
  if (lists.length && !names.length) names.push(...pick(MAYBE_PROGRAM).slice(0, 4));
  if (!names.length) return given.filter(([k, v]) => WORD_LIST.test(k) && Array.isArray(v) && v.length > 1).slice(0, 20).map(([, v]) => wordsIn(v, quote));
  for (const name of names) for (const words of new Set([lists, ...lists.map((l) => [l])])) if (words.length || sub.length) lines.push([name, ...sub, ...words].join(' '));
  return [...new Set(lines)];
}
