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
  /** What stands before it when it is no word for the program: < or > before a file, <<< before a text, or the number of a stream (2>). */
  redirect?: string;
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
  /** What stands between it and the command before it, and the one after it: && || | & ;; or ; (also for a line end). */
  after: string;
  ends: string;
  /** The folder that an earlier cd went to, as written (~/.ssh, .git/hooks); '' for the one the command line starts in. */
  dir: string;
  /** Every folder it may run in, that one first: a cd in an if, after || or in the background may not have happened. */
  dirs: string[];
}
interface Shell {
  commands: Command[];
  /** Something may take a name further that cannot be followed: $( ), a file written or read, a function, an array. */
  loose: boolean;
}

const PLAIN = /[\w./:=,+%@-]+/y;
const IN_QUOTES = /[^"\\`$]+/y;
const run = (re: RegExp, s: string, at: number) => ((re.lastIndex = at), re.exec(s)?.[0] ?? '');

/** Keeps the last answers of something that several checks ask about the same few texts. */
export function kept<T>(work: (s: string) => T): (s: string) => T {
  const last = new Map<string, T>();
  return (s) => {
    const had = last.has(s);
    const answer = had ? last.get(s)! : work(s);
    last.delete(s);
    last.set(s, answer);
    if (last.size > 4) last.delete(last.keys().next().value!);
    return answer;
  };
}
/** The simple commands of a command line, as sh reads it. */
export const shellCommands = kept((s): Shell => {
  const shell = read(s);
  follow(shell.commands, s);
  return shell;
});
/** The names under which a shell goes to another folder. */
const GOES = /^(?:cd|chdir|pushd|popd|(?:set|push|pop)-location|sl)$/i;
/** Longer than the path of any real folder. A command that goes further down is asked about (outgoing.ts), so what follows a folder may stop there. */
const DEEPEST = 1000;
/** On Windows //host/share/x lies on another computer, and .. does not leave the share. */
const onShare = (path: string): boolean => process.platform === 'win32' && /^[\\/]{2}[^\\/]/.test(path);
/** "." and ".." worked out, with the start (~, /, $HOME, //host/share) kept. */
function steps(path: string): string {
  if (path.length < 200 && !/(^|[\\/])\.\.?([\\/]|$)|[\\/]{2}/.test(path)) return path;
  const out: string[] = [];
  const share = onShare(path);
  const starts = share ? 4 : /^(?:[\\/~$%]|[a-z]:)/i.test(path) ? 1 : 0;
  for (const [i, step] of path.split(/[\\/]/).entries()) if (step === '..' && out.length > starts && out.at(-1) !== '..') out.pop(); else if (step !== '.' && (step || i < (share ? 2 : 1))) out.push(step);
  return out.join('/') || (starts ? '/' : '');
}
const cut = (name: string) => name.slice(0, 60);
/** The folder that `cd` goes to from `at`, which this gave too. Long names are cut: they count only as a step that ".." takes back. Only `to` is read, or a long row of cd would take seconds. */
function goesTo(at: string, given: string): string {
  const to = given.replace(/^(?:\$PWD\b|\$\{PWD\}|\$\(pwd\)|\x60pwd\x60|~\+(?=$|[\\/]))/, '.');
  if (!at || /^(?:[\\/~$%]|[a-z]:)/i.test(to)) return steps(to).replace(/(?<=[^\\/])[\\/]$/, '').replace(/[^\\/]{61,}/g, cut).slice(0, DEEPEST + 1);
  if (at.length > DEEPEST) return at;
  let f = at;
  for (const step of to.split(/[\\/]/)) {
    if (!step || step === '.') continue;
    const up = Math.max(f.lastIndexOf('/'), f.lastIndexOf('\\'));
    const last = f.slice(up + 1);
    if (step !== '..' || !last || last === '..' || (up < 0 && /^(?:[~$%]|[a-z]:)/i.test(f))) f = f ? `${f}${last ? '/' : ''}${cut(step)}` : cut(step);
    else if (!onShare(f) || /^..[^\\/]+[\\/][^\\/]+[\\/]/.test(f)) f = f.slice(0, up || 1).slice(0, up < 0 ? 0 : undefined);
    if (f.length > DEEPEST) break;
  }
  return f;
}
/** A path as it is from a folder; one that starts at ~, / or a variable stands by itself. */
export const pathFrom = (dir: string, path: string): string => steps(!dir || /^(?:[\\/~$%]|[a-z]:)/i.test(path) ? path : `${dir}/${path}`);
/** Where a shell may be: the folders, the ones before the last cd, and what pushd put aside, the last one first. `unless`: where it still is when the row of && stopped before its cd. */
interface Place {
  dirs: string[];
  before: string[];
  aside?: Aside;
  unless?: string[];
}
interface Aside {
  dirs: string[];
  rest?: Aside;
}
const MOST = 8;
/** Of more folders than that, the ones a rule may be about are kept. */
const MATTERS = /^(?:[~/]|\$\{?HOME\}?)$|(?:^|[\\/])(?:\.(?!\.)|hooks)|vantgate/i;
const some = (all: string[], most: number): string[] => (all.length <= most ? all : [...all.filter((d) => MATTERS.test(d)), ...all.filter((d) => !MATTERS.test(d))].slice(0, most));
const lastSteps = (dir: string) => {
  let i = dir.length;
  for (let k = 0; k < 6 && i > 0; k++) i = dir.lastIndexOf('/', i - 1);
  return dir.slice(i + 1);
};
/** The folders that the rules are about, for cd ~/.s*. */
const FOLDERS = ['.ssh', '.codex', '.claude', '.aws', '.gnupg', '.git', 'hooks', 'vantgate', '.gemini', '.kube', '.docker', '.config', 'dist', 'node_modules'];
export type Part = { fits: (name: string) => boolean; letters: number; wild: boolean; open: boolean };
/** One name of a path with wildcards. `windows`: PowerShell and cmd let a wildcard at the start stand for a leading dot (*env opens .env); a Unix shell does not. */
export function part(glob: string, windows: boolean): Part {
  // *, ?, [..] or one letter. By hand and not as a regular expression: *?*?*?*?x would take that for ever.
  const steps: string[] = [];
  const close = glob.lastIndexOf(']');
  const named = glob.lastIndexOf(':]');
  for (let i = 0; i < glob.length; ) {
    // The first ] after [ or [! is a letter of the set, and so is the one of [:alpha:].
    let end = glob[i] === '[' && i < close ? i + (/[!^]/.test(glob[i + 1]!) ? 2 : 1) + 1 : 0;
    while (end && end < glob.length && glob[end] !== ']' && end - i < 1000) end = glob[end] === ':' && glob[end - 1] === '[' && end < named ? glob.indexOf(':]', end + 1) + 2 : end + 1;
    const step = end && end < glob.length ? glob.slice(i, end + 1) : glob[i]!;
    if (step !== '*' || steps.at(-1) !== '*') steps.push(step);
    i += step.length;
  }
  const one = (step: string, c: string) => {
    if (step === '?') return true;
    if (step.length === 1) return step.toLowerCase() === c.toLowerCase();
    if (step.length > 200) return true; // nobody writes such a set: ask
    try {
      return new RegExp(`^[${step.slice(1, -1).replace(/^!/, '^').replace(/\[:\w+:\]/g, '\\w.-').replace(/(\\w\.-)|[\\[\]]/g, (x, set?: string) => set ?? `\\${x}`)}]$`, 'i').test(c);
    } catch {
      return false;
    }
  };
  const fits = (name: string) => {
    if (!windows && name.startsWith('.') && /^[*?]/.test(steps[0] ?? '')) return false;
    let i = 0;
    let star = -1;
    let from = 0;
    for (let at = 0; at < name.length; )
      if (steps[i] === '*') (star = i++), (from = at);
      else if (i < steps.length && one(steps[i]!, name[at]!)) i++, at++;
      else if (star < 0) return false;
      else (i = star + 1), (at = ++from);
    return steps.slice(i, i + 2).every((s) => s === '*');
  };
  return { fits, letters: steps.filter((s) => /^\w$/.test(s)).length, wild: /[*?[]/.test(glob), open: /^[*?[]/.test(glob) };
}
/** What hardly fails, so that the cd after its && happens. */
const WORKS = /^(?:cd|chdir|mkdir|echo|printf|export|set|unset|true|:|pwd|ls|sleep|clear|source|\.)$/;
const OPENS_BLOCK = /^(?:function|if|then|elif|else|fi|while|until|for|select|do|done|case|esac|time|!|[{}])$/;
const HERE = /(?<!<)<<-?[ \t]{0,5}((?:\\?[\w.-]|'[^'\n]{1,60}'|"[^"\n]{1,60}"){1,60})(?!<)/g;
/** The texts of <<EOF: no cd in one moves the shell that goes on after it. */
function texts(s: string): [number, number][] {
  const out: [number, number][] = [];
  if (!s.includes('<<')) return out;
  for (const m of s.matchAll(HERE)) {
    const from = s.indexOf('\n', m.index);
    if (from < 0 || out.length >= 200) continue; // shortcut: the first 200
    const end = new RegExp(String.raw`\n[ \t]*${m[1]!.replace(/["'\\]/g, '').replace(/[^\w ]/g, '\\$&')}[ \t]*(?=\n|$|\))`, 'g');
    end.lastIndex = from;
    out.push([from, end.exec(s)?.index ?? s.length]);
  }
  return out;
}
/** The words that a program gets: without files it reads or writes. */
export const given = (c: Command): string[] => c.words.filter((w) => !w.redirect).map((w) => w.text);
/** How many letters may still be filled in; past them $1 stays as it is written. shortcut: functions that call each other with "$1$1" would grow without end, so the worth of one long command. */
const ROOM = 200_000;
/** A text with $0, $1 and $@ filled in, where these words are given. `quoted`: a shell reads the text again. */
function withArgs(text: string, words: string[], room: { letters: number }, quoted = false): string {
  if (!words.length || !/\$\{?[\d@*]/.test(text)) return text;
  const fill = (as: string, w: string) => ((room.letters -= w.length) < 0 ? as : w);
  let all: string | undefined; // worked out once: "$@" may stand there thousands of times
  const every = (as: string) => fill(as, (all ??= words.slice(1).map((w) => (quoted && /[^\w./~:=@%+-]/.test(w) ? `'${w.replaceAll("'", `'\\''`)}'` : w)).join(' ')));
  return text.replace(/"?\$(?:[@*]|\{[@*]\})"?|\$\{?(\d)\}?/g, (as, k?: string) => (k ? fill(as, words[+k] ?? '') : every(as)));
}
/** Notes for each command the folders it may run in, and gives where the shell is at the end. shortcut: whether a folder exists is not known, so a cd counts as done unless the text says that it may not be. `known`: shared with an eval; `left`: how many commands may still be gone through again. */
function follow(all: Command[], s: string, start: Place = { dirs: [''], before: [''] }, known = { makes: new Map<string, (p: Place, words: string[]) => Place>(), left: 20_000, letters: ROOM }): Place {
  const { makes } = known;
  const heres = texts(s);
  const traps: [Command, number][] = [];
  const path = s.includes('CDPATH=') ? (/\bCDPATH=["']?([^\s"';&|]{1,200})/.exec(s)?.[1] ?? '') : '';
  let set: Set<string> | undefined;
  const has = () => (set ??= new Set([...s.matchAll(/(?<![\w-])(\w+)=(?=[^\s;])|\bfor\s+(\w+)\s+in\s/g)].map((m) => (m[1] ?? m[2])!)));
  let latest = '';
  const most = s.length > 20_000 ? 2 : MOST; // shortcut: of a very long text only two, for time
  const either = (...lists: (string[] | undefined)[]): string[] => some([...new Set(lists.flatMap((l) => l ?? []))], most);
  const maybe = (from: Place, to: Place): Place => ({ ...to, dirs: either(to.dirs, from.dirs) });
  /** Where one command takes the shell. */
  const go = (p: Place, words: string[]): Place => {
    const i = programAt(words, OR_EVAL);
    const name = words[i] ?? '';
    if (words.slice(0, i).some((w) => OUTSIDE.test(w))) return p;
    if (words.slice(0, i).includes('eval')) {
      const text = words.slice(i).join(' ');
      return MOVES.test(text) || makes.size ? follow(read(text).commands, text, { ...p, unless: undefined }, known) : p;
    }
    const own = makes.get(name);
    if (own) {
      makes.delete(name); // one that calls itself
      const to = own(p, words.slice(i));
      makes.set(name, own);
      return to;
    }
    const args = words.slice(i + 1);
    if (!GOES.test(name)) return name === 'dirs' && args[0] === '-c' ? { ...p, aside: undefined } : p;
    const named = args.filter((w, k) => !/^-.|^\/d$|^\+\d/i.test(w) || args[k - 1] === '--');
    const turn = /^[+-]\d+$/.exec(args.find((w) => /^[+-]\d+$/.test(w)) ?? '')?.[0];
    const stays = /^(?:push|pop)d$/i.test(name) && args.includes('-n');
    const next = (dirs: string[], aside: Aside | undefined): Place => ({ ...p, dirs, before: p.dirs, aside });
    if (/^pop/i.test(name)) return !p.aside ? p : stays ? { ...p, aside: p.aside.rest } : (turn && !/^\+0+$/.test(turn)) || p.dirs.length > 1 ? maybe(p, next(p.aside.dirs, p.aside.rest)) : next(p.aside.dirs, p.aside.rest);
    if (/^pushd$/i.test(name) && (turn || !named.length)) {
      // Turns the row of folders around: pushd changes places with the last one, pushd +2 starts at the third.
      const row = [p.dirs];
      for (let a = p.aside; a && row.length < 100; a = a.rest) row.push(a.dirs);
      if (row.length < 2) return p;
      const n = !turn ? 1 : turn[0] === '+' ? +turn.slice(1) % row.length : (row.length * 2 - 1 - (+turn.slice(1) % row.length)) % row.length;
      const turned = turn ? [...row.slice(n), ...row.slice(0, n)] : [row[1]!, row[0]!, ...row.slice(2)];
      return next(turned[0]!, turned.slice(1).reduceRight<Aside | undefined>((rest, dirs) => ({ dirs, rest }), undefined));
    }
    const to = (named[0] ?? '~') === '$_' ? latest : (named[0] ?? '~').replace(/[^\\/]+/g, (g) => (/[*?[]/.test(g) && /[\w[?]/.test(g) && FOLDERS.find(part(g, false).fits)) || g);
    const old = /^(?:-$|(?:~-|\$OLDPWD|\$\{OLDPWD\})(?=$|[\\/]))/.exec(to)?.[0];
    const dirs = either((old ? p.before : p.dirs).map((d) => (old === to ? d : goesTo(d, old ? `.${to.slice(old.length)}` : to))));
    if (stays) return { ...p, aside: { dirs, rest: p.aside } };
    const others = !path || /^(?:[\\/~$%]|\.\.?(?:[\\/]|$)|[a-z]:)/i.test(to) ? [] : path.split(':').map((d) => goesTo(d, to)); // CDPATH=~ cd .ssh
    // cd $d with every value of $d filled in (worked.ts)
    const more = named.slice(1, MOST).flatMap((w) => p.dirs.map((d) => goesTo(d, w)));
    const done = next(either(others, dirs, more), /^push/i.test(name) ? { dirs: p.dirs, rest: p.aside } : p.aside);
    // cd a b, cd -Z a: refused, or in zsh something else. cd "$X" goes nowhere when there is no X.
    const odd = (named.length > 1 && !has().size) || args.some((w) => /^-(?!-$|[LPe@]+$|(?:literal)?path$|passthru$|\d)./i.test(w)) || [...to.matchAll(/\$\{?(\w+)|[$\x60]/g)].some((m) => !/^(?:HOME|PWD|OLDPWD|_|env)$/.test(m[1] ?? '') && !has().has(m[1] ?? ''));
    return odd || (old && p.dirs.length > 1) ? maybe(p, done) : done;
  };
  /** What a trap runs, it runs where the shell is by then. */
  const runTraps = (at: Map<number, Place>, from: number) => {
    for (const [c, group] of traps.splice(from)) {
      const last = at.get(group) ?? at.get(0)!;
      c.dirs = either(c.dirs, last.dirs);
      go(last, ['eval', given(c)[1] ?? '']);
    }
  };
  /** `call`: not for the first time. The words that a function is called with; none for a loop that goes round again. */
  const walk = (commands: Command[], begin: Place, base: number, call?: string[]): Place => {
    if (call && (known.left -= 100 + commands.length) < 0) return begin;
    const at = new Map<number, Place>([[base, begin]]); // of each ( ), which keeps its own
    const blocks: { n: number; group: number; from: Place; kind: 'maybe' | 'always' | 'text'; ends?: number; traps?: number; name?: string; other?: string[] }[] = [];
    let text = 0; // the next one of heres
    let list = begin; // where the row of commands began that a & may put in the background
    let sure = true;
    let left: string[] = []; // where a function may return
    for (const [n, c] of commands.entries()) {
      const words = given(c).map((w) => withArgs(w, call ?? [], known));
      const inside = c.group.at(-1) ?? 0;
      const place = () => at.get(c.group.findLast((g) => at.has(g)) ?? base)!;
      while (blocks.length && (blocks.at(-1)!.kind === 'text' ? c.start >= blocks.at(-1)!.ends! : blocks.at(-1)!.group && !c.group.includes(blocks.at(-1)!.group))) {
        const b = blocks.pop()!;
        if (b.kind === 'text') runTraps(at, b.traps!), at.set(b.group, b.from);
      }
      while (text < heres.length && c.start >= heres[text]![1]) text++;
      if (text < heres.length && c.start > heres[text]![0]) blocks.push({ n, group: inside, from: place(), kind: 'text', ends: heres[text++]![1], traps: traps.length });
      let here = place();
      if (c.after !== '&&') {
        if (here.unless) at.set(inside, (here = { ...here, dirs: either(here.dirs, here.unless), unless: undefined }));
        if (c.after !== '||' && c.after !== '|') list = here;
        sure = true;
      }
      // if … fi, a loop and a function may do nothing.
      const [first = '', second = ''] = words;
      if (c.after.startsWith(';;') && first !== 'esac' && blocks.length) (blocks.at(-1)!.other = either(here.dirs, blocks.at(-1)!.other)), at.set(inside, (here = blocks.at(-1)!.from));
      for (let k = 0; OPENS_BLOCK.test(words[k] ?? ''); k++) {
        const word = words[k]!;
        const block = blocks.at(-1);
        const named = !n && call ? undefined : word === 'function' ? words[k + 1]?.replace(/\W+$/, '') : word === '{' && !k && /^\s*\(\s*\)\s*$/.test(s.slice(commands[n - 1]?.words.at(-1)?.end ?? 0, c.words[0]!.start)) ? commands[n - 1]?.words.at(-1)?.text : undefined;
        if (word === '{' || named !== undefined || /^(?:if|while|until|for|case|select)$/.test(word)) blocks.push({ n, group: inside, from: here, kind: word === '{' && named === undefined && (k || !/^(?:&&|\|\|?)$/.test(c.after)) ? 'always' : 'maybe', name: named });
        else if (/^(?:then|do)$/.test(word) && block) block.from = maybe(block.from, here); // the cd of if cd a; then … else …
        else if (/^(?:else|elif)$/.test(word) && block) (block.other = either(here.dirs, block.other)), at.set(inside, (here = block.from));
        else if (/^(?:fi|done|esac|\})$/.test(word) && block && block.kind !== 'text') {
          blocks.pop();
          if (block.name) makes.set(block.name, (p, ws) => walk(commands.slice(block.n, n), p, inside, ws));
          // What stands before the cd of a loop runs after it when the loop goes round again.
          else if (word === 'done' && here.dirs.some((d) => !block.from.dirs.includes(d))) here = maybe(here, walk(commands.slice(block.n, n), { ...here, unless: undefined }, inside, call ?? []));
          if (block.kind === 'maybe' || /^[&|]$/.test(c.ends)) at.set(inside, (here = { ...here, dirs: either(here.dirs, block.other, block.from.dirs, block.from.unless) }));
        }
        if (word === 'function') k = Math.max(k, words.indexOf('{'));
      }
      const i = programAt(words);
      // env -C ~/.ssh cat id_rsa
      const sudo = words.slice(0, i).findIndex((w) => /^(?:\S*\/)?sudo$/.test(w));
      const own = i > 1 ? words.slice(0, i).flatMap((w, k) => ((sudo >= 0 && k > sudo ? /^(?:-D|--chdir)$/ : /^(?:-C|--chdir)$/).test(w) ? [words[k + 1]!] : (/^--chdir=(.+)/.exec(w)?.[1] ?? [])))[0] : undefined;
      const now = own ? either(here.dirs.map((d) => goesTo(d, own))) : here.dirs;
      c.dirs = call ? either(c.dirs, now) : now;
      c.dir = c.dirs[0]!;
      if (words[i] === 'return') left = either(left, here.dirs);
      if (/^(?:trap|eval)$/.test(words[i] ?? '') && words.join(' ').includes('trap')) traps.push([c, inside]);
      // source /dev/stdin <<< "cd ~/.ssh" is an eval.
      const fed = /^(?:source|\.)$/.test(first) && second === '/dev/stdin' ? c.words.find((w) => w.redirect === '<<<') : undefined;
      if (fed) words.splice(0, 2, 'eval', fed.text);
      // cd a | b goes nowhere; nor does a | cd b, but for zsh.
      if (!commands[n + 1]?.piped && !/^\s*\(\s*\)/.test(s.slice(c.words.at(-1)!.end, c.words.at(-1)!.end + 20))) {
        const to = go(c.after === '||' && n && GOES.test(given(commands[n - 1]!)[0] ?? '') ? { ...here, dirs: either(here.before, here.dirs) } : here, words);
        if (to !== here) {
          const next = c.piped || c.after === '||' || c.words.some((w) => w.redirect) ? maybe(here, to) : c.after === '&&' && !sure ? { ...to, unless: either(here.unless, here.dirs) } : to;
          at.set(inside, next);
          here = next;
        }
      }
      if (c.ends === '&') at.set(inside, maybe(list, here)); // for cmd.exe a & is a ;
      sure &&= (first !== '!' && WORKS.test(words[i] ?? '') && !c.words.some((w) => w.redirect)) || /^\w+=[^$\x60]*$/.test(first);
      latest = words.at(-1) ?? '';
    }
    const end = at.get(base)!;
    if (!call) runTraps(at, 0);
    return left.length ? maybe({ ...end, dirs: left }, end) : end;
  };
  return walk(all, start, 0);
}
/** To a POSIX shell \\ only hides the next letter; in a path of Windows it stands between folders. As long as before. */
export const slashed = (s: string) => s.replace(/(?:\b[a-z]:|~|%USERPROFILE%|\$env:USERPROFILE|\$HOME)\\[^\s"';|&]*/gi, (p) => p.replaceAll('\\', '/'));
const MOVES = /(?:^|[^\w.-])(?:cd|chdir|pushd|popd|(?:set|push|pop)-location|sl|eval)(?![\w-])/i;
/** Each command once for every folder it may run in. */
export const inEach = (commands: Command[]): Command[] => commands.flatMap((c) => (c.dirs.length < 2 ? [c] : c.dirs.map((dir) => ({ ...c, dir }))));
/** Whether a command goes further down than any real folder: which one it is in by then is not worked out. */
export const tooDeep = (s: string): boolean => s.length > DEEPEST && shellCommands(s).commands.some((c) => c.dirs.some((d) => d.length > DEEPEST));
/** The same command for a shell that starts in this folder. */
export const goneTo = (dir: string, s: string): string => (dir ? `cd ${/^[\w./~$%{}:@+-]+$/.test(dir) ? dir : `'${dir.replaceAll("'", '')}'`}\n${s}` : s);
function read(s: string): Shell {
  const commands: Command[] = [];
  let loose = false;
  let line = 0;
  let groups = 0;
  let deeper = 0; // ( ) past the hundredth count as part of that one
  let group: number[] = [];
  let now: Command = { words: [], start: 0, piped: false, line, group, after: ';', ends: ';', dir: '', dirs: [''] };
  let redirect = '';
  let word: Word | undefined;
  const endWord = (at: number) => {
    if (word) now.words.push({ ...word, end: at }), (redirect = '');
    word = undefined;
  };
  const endCommand = (at: number, piped: boolean, by = ';') => {
    endWord(at);
    redirect = '';
    if (now.words.length) (now.ends = by), commands.push(now);
    if (!piped) line++;
    now = { words: [], start: at + 1, piped, line, group, after: now.words.length || by !== ';' ? by : now.after, ends: ';', dir: '', dirs: [''] };
  };
  for (let i = 0; i < s.length; ) {
    const c = s[i]!;
    const quiet = (word ? c === '>' : /[\d&>]/.test(c)) && /^(?:\d?|&)>{1,2}[ \t]{0,5}(?:\/dev\/null(?![\w./-])|&\d)/.exec(s.slice(i, i + 24));
    if (quiet) endWord(i), (i += quiet[0].length);
    else if (c === ' ' || c === '\t') endWord(i++); // no other blank splits words: `grep -v \f .env` looks for \f in .env
    else if (c === '\\' && /^\\\r?\n/.test(s.slice(i, i + 3))) i += s[i + 1] === '\r' ? 3 : 2;
    else if (c === '#' && !word) i = s.indexOf('\n', i) < 0 ? s.length : s.indexOf('\n', i);
    else if (c === '\n' && now.piped && !word && !now.words.length) i++; // a line may end after |
    else if (c === '|' && s[i + 1] !== '|') endCommand(i, true, '|'), (i += s[i + 1] === '&' ? 2 : 1);
    else if (c === '\n' || c === ';' || c === '&' || c === '|') {
      const by = /^(?:;;?&?|&&?|\|\|)/.exec(s.slice(i, i + 3))?.[0] ?? ';';
      endCommand(i, false, by), (i += by.length);
    }
    else if (c === '(') {
      if (word || now.words.length) loose = true; // f() { }, a=(…)
      if (group.length < 100) group = [...group, ++groups];
      else deeper++;
      endCommand(i++, now.piped, now.words.length ? ';' : now.after);
    } else if (c === ')') {
      endWord(i);
      // case a in b) … ;; c) … esac: closes no ( )
      const has = now.words.length ? now : commands.at(-1);
      const pattern = s[now.start - 1] !== '(' && ((now.words.length && /^;[;&]/.test(now.after)) || (has?.words.some((w) => w.text === 'in') && has.words.find((w) => !BEFORE.test(w.text))?.text === 'case') || (now.words.length && commands.at(-1)?.words.at(-1)?.text === 'in'));
      endCommand(i, false);
      if (deeper) deeper -= pattern ? 0 : 1;
      else if (!pattern) group = group.slice(0, -1);
      now = { ...now, group };
      i++;
    } else if (c === '<' || c === '>') {
      loose = true;
      if (word && /^\d$/.test(word.text)) word.redirect = c;
      endWord(i++);
      redirect = redirect.length < 3 ? redirect + c : redirect;
    }
    else {
      word ??= { text: '', start: i, end: i, glob: false, open: false, ...(redirect && { redirect }) };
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
  const out = new Map<Word, string>();
  const picked: { path: boolean; glob: string }[] = [];
  const inFolder = new Map<string, string>();
  let folder = false;
  const lastUse = new Map<number, number>(); // of a pipeline, the last command that does more than show what it reads
  for (const [n, c] of commands.entries()) if (c.piped && !onlyShows(c)) lastUse.set(nested ? 0 : c.line, n);
  for (const [n, c] of [...commands.entries()].flatMap(([n, c]) => (c.words.length > 1 ? inEach([c]) : [c]).map((x) => [n, x] as const))) {
    const { name, args } = program(c);
    const goesOn = further || (lastUse.get(nested ? 0 : c.line) ?? -1) > n;
    const key = FOLDER.exec(c.dir);
    const cwd = key && `~/.${key[2]}`;
    const inside = !key && lastSteps(c.dir); // any other folder: cd ~/.codex && cat auth.json; no key file is named by more than its last folders
    if (inside && !GOES.test(name))
      for (const a of (GREP.test(name) && grepArgs(args)?.files) || args)
        for (const f of [a.text, a.text.replace(/^.*[=@]/s, '')]) if (f && !/^([-/~$]|\w+:\/\/)/.test(f)) inFolder.set(`${inside}/${f.replace(/^\.\//, '')}`, f);
    if (GREP.test(name) || (name === 'git' && args[0]?.text === 'grep')) {
      const g = grepArgs(name === 'git' ? args.slice(1) : args);
      if (g) {
        // A wildcard or braces outside quotes may become several words: the pattern and a file.
        if (!goesOn) for (const w of g.patterns) if (!w.glob && !w.open) out.set(w, '""');
        for (const w of g.leftOut) if (safe(w)) out.set(w, '');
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
        else if (m[1] && !w.open) out.set(w, '""');
      }
    } else {
      if (LEAVES_OUT.test(name) || (STARTER.test(name) && LEAVES_OUT.test(args.find((a) => !STARTER.test(a.text))?.text ?? '')))
        for (const w of leftOut(name, args)) if (safe(w)) out.set(w, '');
      if (name === 'rg' && (args.some((a) => FOLDER.test(a.text)) || (cwd && args.filter((a) => !a.text.startsWith('-')).length < 2))) folder = true;
      // env A=1 cat x, timeout 5 cat x
      const at = programAt(c.words.map((w) => w.text));
      if (cwd && (READERS.test(name) || READERS.test(c.words[at]?.text.replace(/^.*\//, '') ?? ''))) for (const a of READERS.test(name) ? args : c.words.slice(at + 1)) if (!/^([-/~$]|\w+:\/\/)/.test(a.text)) inFolder.set(`${cwd}/${a.text.replace(/^\.\//, '')}`, '');
      // However far apart: tar czf - <many options> ~/.ssh
      if (args.some((w) => FOLDER.test(w.text) || (cwd && /^\.[\\/]?$/.test(w.text))) && c.words.some((w) => PACKS.test(w.text))) folder = true;
    }
  }
  if (other) return { rest: s, folder, picked, inFolder };
  let rest = '';
  let at = 0;
  for (const [word, as] of [...out].sort(([a], [b]) => a.start - b.start)) (rest += s.slice(at, word.start) + as), (at = word.end);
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
export function innerCommands(s: string, room = { letters: ROOM, held: new Set<string>() }): string[] {
  if (!/\b(sh|eval)\b|[azk]sh\b/.test(s) && !HANDS_ON.test(s) && !(MOVES.test(s) && /["'\x60]/.test(s))) return [];
  const { commands } = shellCommands(s);
  const ticks = [...s.matchAll(/\x60([^\x60]+)\x60/g)];
  // C='cd ~/.aws; cat credentials'; bash -c "$C": the text is what C was given, word for word, with its quotes and lines. shortcut: the last 5 texts of one name, and 200 in all, for each may hold several more.
  let texts: Map<string, string[]> | undefined;
  const holds = (text: string): string[] => {
    const name = /^\s*\$(?:(\w+)|\{(\w+)\})\s*$/.exec(text);
    if (!name) return [];
    if (!texts) {
      texts = new Map();
      for (const c of commands) for (const w of c.words) for (const [, k, v] of w.text.matchAll(/^(\w+)=([^]*\s[^]*)/g)) texts.set(k!, [...(texts.get(k!) ?? []), v!].slice(-5));
    }
    return texts.get((name[1] ?? name[2])!) ?? [];
  };
  const once = (x: string) => !room.held.has(x) && room.held.size < 200 && (room.letters -= x.length) >= 0 && room.held.add(x);
  let at = 0;
  const own = commands.flatMap((c, n) => {
    const all = given(c);
    const start = programAt(all, OR_EVAL);
    const from = (text: string | undefined, dirs = c.dirs) => (text ? [...dirs.map((dir) => goneTo(dir, text)), ...holds(text).flatMap((x) => dirs.map((dir) => goneTo(dir, x))).filter(once)] : []);
    if (all.slice(0, start).includes('eval')) return from(all.slice(start).join(' '));
    let words = all.slice(start);
    const name = words[0]?.replace(/^.*\//, '') ?? '';
    const more = [...all.flatMap((w) => OPTION_RUNS.exec(w)?.[1] ?? []), ...(name === 'git' ? aliases(words, s) : []), ...(RUNS_CODE.test(name) ? words.slice(1).flatMap(shellInCode) : [])].flatMap((x) => from(x));
    if (name === 'find') words = words.slice(words.findIndex((w) => /^-(?:exec|ok)(?:dir)?$/.test(w)) + 1);
    const gets = words.findIndex((w, i) => i > 0 && /^-\w*c\w*$/.test(w));
    // bash -oc pipefail '...': the name of the setting comes first.
    const text = gets + (/o/.test(words[gets] ?? '') ? 2 : 1);
    if (A_SHELL.test(words[0] ?? '') && gets > 0) return [...from(withArgs(words[text] ?? '', words.slice(text + 1), room, true)), ...more];
    // The other ways to give a shell its text. Without a cd they are seen where they stand, so they are only read again for the folder.
    const further = (text: string | undefined) => (text ? from(text, MOVES.test(text) ? c.dirs : c.dirs.filter(Boolean)) : []);
    const out = [...more, ...c.words.flatMap((w) => (w.text.includes('$(') ? further(w.text.slice(w.text.indexOf('$(') + 2).replace(/\)[^)]*$/, '')) : []))];
    for (; at < ticks.length && ticks[at]!.index < (commands[n + 1]?.start ?? Infinity); at++) out.push(...further(ticks[at]![1]));
    const shell = words.findIndex((w) => A_SHELL.test(w));
    // echo '...' | bash, printf '%s' '...' | xargs -0 bash -c
    const said = c.piped && n ? given(commands[n - 1]!) : [];
    const printed = /^(?:echo|printf)$/.test(said[0] ?? '') ? said.slice(1).filter((w, i) => !/^-\w+$/.test(w) && (i || !/^%[sb](?:\\[n0])?$/.test(w))).join(' ') : undefined;
    if (A_SHELL.test(words[0] ?? '')) out.push(...further(c.words.find((w) => w.redirect === '<<<')?.text), ...further(printed));
    else if (words[0] === 'trap') out.push(...further(words[1]));
    else if (shell > 0 && /^(?:\S*\/)?(?:xargs|parallel)$/.test(words[0] ?? '')) out.push(...further(words[words.findIndex((w, i) => i > shell && /^-\w*c$/.test(w)) + 1 || words.length] ?? printed));
    return out;
  });
  return [...new Set(own)].flatMap((x) => (x.length > s.length + DEEPEST ? [x] : [x, ...innerCommands(x, room)]));
}
const A_SHELL = /^(\S*\/)?(ba|z|k|da)?sh$/;

/** Programs that start the one named after them. The only list of them: a rule that looks for a program asks programAt(). */
export const WRAPPERS = 'sudo|doas|pkexec|run0|gosu|su-exec|chroot|unshare|watch|env|time|nohup|nice|ionice|setsid|stdbuf|exec|command|builtin|coproc|busybox|g?timeout|caffeinate|unbuffer|chronic|flock|torsocks|proxychains4?|strace|ltrace|rlwrap|cpulimit|chrt|taskset|prlimit|setarch|setpriv|arch|systemd-run|firejail|eatmydata|faketime|dbus-run-session|xvfb-run|winpty';
/** What may stand in front of a program, also with what else a rule looks past. */
export const inFront = (more = '!') => new RegExp(String.raw`^(?:(?:.*[\\/])?(?:${WRAPPERS}|call|start)(?:\.exe)?|if|elif|while|until|then|else|do|!|\{|${more})$`);
const STARTS_ANOTHER = inFront();
const OR_EVAL = inFront('eval');
/** These run a program of their own: a cd there does not move the shell. */
const OUTSIDE = new RegExp(String.raw`^(?:.*[\\/])?(?!(?:time|exec|command|builtin)$)(?:${WRAPPERS})$`);
/** The options of these that take the next word: sudo -u me, sudo -Eu me, sudo --user me. */
const takes = (letters: string, long = '-') => new RegExp(`^-(?:[^-${letters}]*[${letters}]|-(?:${long}))$`);
const TAKES: Record<string, RegExp> = {
  sudo: takes('ughpCDRrtTU', 'user|group|host|prompt|chdir'), doas: takes('uC'), pkexec: takes('', 'user'), run0: takes('ugD', 'user|group|unit|slice|property|chdir|setenv'),
  env: takes('uC', 'unset|chdir'), timeout: takes('sk', 'signal|kill-after'), gtimeout: takes('sk'), nice: takes('n'), ionice: takes('cnp', 'class'), stdbuf: takes('ioe', 'input|output|error'), exec: takes('a'), time: takes('fo', 'format|output'), watch: takes('nqs'),
  strace: takes('abeEIoOpPsSuUX', 'output|trace|user|argv0'), ltrace: takes('aADeFlnopsuwx'), 'systemd-run': takes('EHMpu', 'unit|slice|property|uid|gid|setenv|description|working-directory|on-\\w+'), flock: takes('Ew', 'timeout|wait|conflict-exit-code'), unshare: takes('SGRw', 'root|wd|setuid|setgid'), chroot: takes('', 'userspec|groups'),
  setpriv: takes('', '\\w*[ug]id|groups|\\w+-caps|bounding-set|securebits|pdeathsig'), proxychains: takes('f'), proxychains4: takes('f'), torsocks: takes('uapP'), rlwrap: takes('bCDfgHlOpPqStw'), 'xvfb-run': takes('efnpsw', 'error-file|auth-file|server-num|server-args|xauth-protocol'), 'dbus-run-session': takes('', 'config-file'), arch: /^-(?:[ed]|arch)$/,
  xargs: /^-(?:[0oprtx]*[IJRSEadnPLs]|-(?:max-(?:args|procs|chars)|arg-file|delimiter|process-slot-var))$/, parallel: takes('IjSadnNLPsE', 'jobs|joblog|timeout|retries|delay|arg-file|colsep'),
};
/** Their first word that is no option is a file, a user, a time or the like; setarch may go without. */
const TAKES_FIRST = /^(?:(?:flock|faketime|chroot|gosu|su-exec|taskset) |g?timeout [\d.$\x60]|setarch (?:[$\x60]|x86|i\d86|linux|aarch|arm|ppc|s390|mips|sparc))/;
/** A variable that may hold nothing: $X rm is rm then, $SUDO rm is meant to be. Not $SHELL -c. */
export const EMPTY = /^(?!\$\{?(?:SHELL|BASH)\b)(?:\$(?:\w+|\{[^\s{}]{1,80}\}|[@*!]))+$/;
/** Where in the words of a command its program stands: after A=b, sudo -u me, env -u X, timeout 5. */
export function programAt(words: string[], another = STARTS_ANOTHER): number {
  let i = 0;
  let first = false; // still to come
  for (let before = ''; i < words.length - 1; i++) {
    const w = words[i]!;
    if (another.test(w)) (before = w.replace(/^.*[\\/]|\.exe$/g, '')), (first = true);
    else if (w === 'function' && !i) i++; // function f { cat x
    else if (before === 'command' && /^-v$/i.test(w)) return words.length; // only looks whether there is such a program
    else if (TAKES[before]?.test(w)) i++;
    else if (first && !/^-\D/.test(w) && TAKES_FIRST.test(`${before} ${w}`)) first = false;
    // A command that begins with -R is the rest of setarch $(uname -m) -R cat x.
    else if (!/^\w+\+?=/.test(w) && !(before ? /^[-\d]/ : /^-R$/).test(w) && !(before === 'start' && /^\/\w+$/.test(w)) && !EMPTY.test(w)) break;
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
