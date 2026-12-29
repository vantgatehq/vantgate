// What a command runs out of files on this computer: an npm script, a make target, a shell script, a program. A line that Vantgate asks about
// when it is typed (see allGravest in outgoing.ts) was not seen inside such a file, and a project someone just cloned brings its own.
// The user is asked once for each such line, and again when it has changed.
// Followed is what a command starts, not every file it names: `cat setup.sh` runs nothing.
// shortcut: not followed are rake, docker build and other rarer task runners, git hooks, a file whose name is worked out while the script runs, a
// file that the same command writes first other than by copying or decoding it, and what a program does without a shell and without hiding it. The sandbox is what holds those.

import { createHash } from 'node:crypto';
import { readdirSync, realpathSync, statSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { nameOf, PROGRAM, runsWhat, SHELL, SHOWS, start } from './fetched.ts';
import { handedOn } from './handed.ts';
import { installCode } from './installcode.ts';
import { asLine, CWD_KEY, type InstallCode } from './invented.ts';
import { bothKeys, fileAt, fromDisk, notRead, npmParts, opening, partlyRead, upward } from './listed.ts';
import { hidesInScript, loaderIn, shuffled, unpacks, wantsLogins } from './localcode.ts';
import { mayRisk } from './mayrisk.ts';
import { innerCommands, programLines, shellCommands, unescaped } from './named.ts';
import { allGravest, COMMAND_ARG, fetched, leaves, rewrites, type Risk, risksOf, sendsToo, TYPED_ARG } from './outgoing.ts';
import { elsewhere, homeDir, isObj } from './paths.ts';
import { switchesOff } from './switchoff.ts';
import { LIMIT_MS, within } from './within.ts';

type Lines = NonNullable<InstallCode['lines']>;

const NPM = /^(?:npm|pnpm|yarn|yarnpkg|bun|pn)$/i;
const MAKE = /^(?:[bgn]|re|mingw32-)?make$/i;
/** Run a program as node does. */
const LIKE_NODE = /^(?:tsx|ts-node(?:-esm)?|nodemon|vite-node|electron|py)$/i;
/** Start what stands further on in their words, or in one of them. */
const HANDS_ON = /^(?:npx|bunx|pnpx|uvx?|poetry|pdm|pipenv|rye|hatch|cross-env(?:-shell)?|dotenvx?|env-cmd|xargs|find|concurrently|watch|parallel|su|runuser|script|strace|xvfb-run|start-server-and-test|wsl|trap|tmux|screen|flock|chrt|hyperfine|nix|nix-shell|direnv|op|entr|systemd-(?:run|inhibit)|firejail|bwrap|proot|fakeroot|faketime|gosu|tini|dumb-init|arch|taskset|chronic|rlwrap|choom|prlimit|setarch|linux(?:32|64)|setpriv|nsenter|unshare)$/i;
/** The same, after run or exec. */
const HANDS_ON_AT = /^(?:conda|(?:micro)?mamba|doppler|infisical|aws-vault|devbox|mise|asdf)$/i;
/** Other tools that run commands by a name, and the files these stand in: of each line the first that is there. */
const RUNNERS: [RegExp, string[]][] = [
  [/^just$/i, ['justfile', 'Justfile', '.justfile', 'JUSTFILE']],
  [/^(?:go-)?task$/i, ['Taskfile.yml', 'taskfile.yml', 'Taskfile.yaml', 'taskfile.yaml', 'Taskfile.dist.yml']],
  [/^mise$/i, ['mise.toml', '.mise.toml']],
  [/^mise$/i, ['.config/mise.toml', '.mise/config.toml', 'mise/config.toml', '.config/mise/config.toml']],
  [/^tox$/i, ['tox.ini']],
  [/^tox$/i, ['tox.toml']],
  [/^tox$/i, ['setup.cfg']],
  [/^(?:poe|hatch|pdm|poetry|uv|uvx|tox)$/i, ['pyproject.toml']],
  [/^hatch$/i, ['hatch.toml']],
  [/^pipenv$/i, ['Pipfile']],
  [/^deno$/i, ['deno.json', 'deno.jsonc']],
  [/^composer$/i, ['composer.json']],
];
/** Their options for another file, or the folder it stands in. */
const ITS_FILE = /^(?:-[ftdcC]|--(?:justfile|taskfile|dir|directory|cwd|config|conf|config-file|file|root|project|working-dir(?:ectory)?))(?:=|$)/;
const CODE = /\.(?:[cm]?[jt]sx?|pyw?)$/i;
const SCRIPT = /\.(?:sh|bash|zsh|ksh|command|ps1|cmd|bat|[cm]?[jt]sx?|pyw?)$/i;
// Of the scripts that npm runs by itself, those that no install runs (see installcode.ts for the others).
const BY_ITSELF: Record<string, string[]> = { publish: ['prepublishOnly', 'prepack', 'prepare', 'postpack', 'publish', 'postpublish'], pack: ['prepack', 'prepare', 'postpack'], version: ['preversion', 'version', 'postversion'], test: ['test'], t: ['test'], tst: ['test'], start: ['start'], stop: ['stop'], restart: ['stop', 'restart', 'start'] };
const NPM_VALUE = /^(?:-w|-C|-F|--(?:workspace|prefix|filter|dir|cwd|loglevel|script-shell|userconfig))$/;
// What the user has installed, not the project: `. ~/.nvm/nvm.sh && npm test` stands in front of many commands. Not ~/.claude and the like, which hold skills of others.
const TOOLS = /^\.(?:nvm|fnm|volta|bun|deno|cargo|rustup|pyenv|rbenv|asdf|sdkman|oh-my-zsh|bash(?:rc|_profile|_aliases)|z(?:shrc|profile|shenv)|profile)(?:$|[\\/])/;
const SYSTEM = /^\/(?:usr|opt|etc|nix|snap|s?bin|lib\w{0,2}|Applications|Library)\/|^[a-z]:[\\/](?:windows|program ?files)/i;
/** Make a file out of another one, whose name is not the last; those that also decode it. */
const COPIES = /^(?:cp|mv|ln|install|copy|move|copy-item|move-item|openssl|xxd|uudecode|gpg)$/i;
const DECODERS = /^(?:base64|openssl|xxd|uudecode|gunzip|zcat|xzcat|bzcat|gpg)$/i;
const MOST_FILES = 200;
// The files of an ordinary call are 1 MB together, and a program built into one file seldom has 20.
const MOST_TEXT = 32e6;
// Taken apart, a text for a shell needs some hundred times its size.
const MOST_SHELL = 2e6;
const DEEPEST = 40;
// shortcut: of what a program imports, the first of its own files only. A loader behind more of them is not seen.
const MOST_IMPORTS = 60;

/** Where a script says "next to me" or "in this project". */
const HERE = /\$\((?:[^()\n]|\([^()\n]{0,200}\)){0,300}\)(?=["']?[\\/])|\$\{(?!HOME\b)[^}\n]{1,80}\}(?=["']?[\\/])|\$(?!HOME\b|\()\w{1,60}(?=["']?[\\/])/g;
/** What a command starts, as text: with places written out, and variables that the text itself sets. */
function written(text: string): string {
  let s = text.replace(/%~dp0\\?/gi, './').replace(HERE, '.').replace(/(?:\$\(|`)\s{0,9}(?:which|command\s{1,9}-v)\s{1,9}([\w.-]{1,60})\s{0,9}[)`]/g, '$1');
  // shortcut: the first 30 of them, in a short text and without a $ in them: a value used many times in the next one would grow without end.
  if (s.length < 50_000) for (const [, name, v, quoted, single] of [...s.matchAll(/(?:^|[\n;&])[ \t]*(?:export |local |readonly )?([A-Za-z_]\w{0,60})=(?:([\w./~-]{1,200})|"([^"$`\\\n]{1,200})"|'([^'$\n]{1,200})')(?=[\s;&)]|$)/g)].slice(0, 30)) s = s.replace(new RegExp(String.raw`\$(?:${name}\b|\{${name}\})`, 'g'), () => (v ?? quoted ?? single)!);
  // make$X a, npm $X run a, bash "$@" x.sh: any other may hold nothing.
  return s.replace(MAY_BE_EMPTY, ' ');
}
const MAY_BE_EMPTY = new RegExp(String.raw`(?<=(?:^|[\s;|&(])(?:\w{0,9}sh|\w{0,9}make|npm|pnpm|yarn|bun|node|python[\d.]{0,5}))(?:\s{0,9}"?(?:\$(?:\w{1,60}|\{\w{1,60}(?::?[-+][^\s{}]{0,60})?\}|[@*]|\(\s{0,9}(?::|true)\s{0,9}\))|${'`'}\s{0,9}(?::|true)\s{0,9}${'`'})"?){1,9}(?=\s{1,9}\S|\s{0,9}(?:$|[\n;&|)])|(?<=")\w)`, 'g');
/** Without the commands for another computer, which name its files and not these. */
const notRemote = (s: string): string => {
  if (!/\bssh\b/.test(s)) return s;
  let out = '';
  let at = 0;
  for (const c of shellCommands(s).commands) if (c.words.some((w) => nameOf(w.text) === 'ssh') && !/^(?:echo|printf|ls|cat|grep|which|true|:)$/.test(nameOf(c.words[0]!.text))) (out += `${s.slice(at, c.start)} `), (at = c.words.at(-1)!.end);
  return out + s.slice(at);
};
/** `cat x.sh | bash`, `bash <(cat x.sh)`, `eval "$(cat x.sh)"` */
const CAT = /\b(?:cat|type|gc|get-content)\s{1,9}["']?([^\s"'|()&;<>]{1,300})["']?\s{0,9}\|\s{0,9}(?:sudo\s{1,9})?(?:(?:ba|z|da|k)?sh|pwsh|powershell|iex)\b|(?:\b(?:eval|source|(?:ba|z|da|k)?sh)|(?<=^|[\s;&|])\.)\s[^\n;|&]{0,40}[$<]\(\s{0,9}cat\s{1,9}["']?([^\s"'|()&;<>]{1,300})/gi;
/** A shell script without its comments, on the same lines. A line that goes on from the one before keeps its #. */
const uncommented = (text: string) => text.replace(/(?<!\\\n)^[ \t]*#[^\n]*/gm, '');

/** The commands that a program of another language gives to a shell: execSync("…"), subprocess.run(["bash", "x.sh"]). */
function shellIn(code: string): string[] {
  const texts = (s: string) => [...s.matchAll(/"""([^]*?)"""|'''([^]*?)'''|"((?:[^"\\\n]|\\[^])*)"|'((?:[^'\\\n]|\\[^])*)'|`((?:[^`\\]|\\[^])*)`/g)].map((w) => w.slice(1).find((x) => x !== undefined)!);
  const out: string[] = [];
  for (const { 0: all, index } of code.matchAll(/\b(?:exec|execSync|spawn|spawnSync|execa\w{0,12}|execFile|execFileSync|fork|system|popen|Popen|run|call|check_call|check_output|shell_exec|\$)\s{0,9}(?:\(\s{0,99}|(?=`))/g)) {
    // spawn("bash", ["x.sh"]), run(["bash", "x.sh"]), execSync("bash x.sh")
    // shortcut: a text of up to 20,000 letters.
    const args = /^(?:[a-zA-Z]{0,2}(?:"""[^]{1,20000}?"""|'''[^]{1,20000}?'''|"(?:[^"\\\n]|\\[^]){1,20000}"|'(?:[^'\\\n]|\\[^]){1,20000}'|`(?:[^`\\]|\\[^]){1,20000}`)\s{0,99},?\s{0,99})?(?:\[[^\]]{0,4000}\])?/.exec(code.slice(index + all.length, index + all.length + 25_000))![0];
    const words = texts(args);
    // As the program reads it, and as it stands: r"echo \n# ; rm x" has no second line.
    if (words.length) for (const read of [unescaped, (w: string) => w.replace(/\\(["'`\\])/g, '$1')]) out.push(words.length === 1 ? read(words[0]!) : asLine(words.map(read)));
  }
  return [...new Set(out)];
}

/** The commands of the targets that a call of make reaches, by target; under '' what make runs whenever it reads the file. None when the variables written out would fill the memory. */
function recipes(text: string, wanted: string[], earliest: boolean, given: Map<string, string>): Map<string, string> | undefined {
  if (text.length > 2e6) return undefined; // millions of short lines take a hundred times their size
  const vars = new Map<string, string>([['MAKE', 'make'], ...given]);
  const rules = new Map<string, { needs: string[]; does: string[][] }>();
  const always: string[] = [];
  let room = 5_000_000; // for all that is written out, not for each: 3000 rules can use one long variable
  const fill = (s: string) => {
    for (let n = 0; n < 5 && s.length < 20_000 && /\$[({]/.test(s); n++) s = s.replace(/\$[({](?:call\s+)?([\w.-]{1,80})(?:,[^(){}]{0,200})?[)}]/g, (all, name: string) => {
      const v = room > 0 ? vars.get(name) : undefined;
      room -= v?.length ?? 0;
      return v ?? all;
    });
    return s;
  };
  let now: string[] = [];
  let first = '';
  for (const l of text.replace(/^define\s+([\w.-]+)[^\n]*\n([^]*?)^endef/gm, (_, name: string, body: string) => (vars.set(name, body), '')).replace(/\\\r?\n[ \t]*/g, ' ').split('\n')) {
    if (l.startsWith('\t')) {
      now.push(l.trim().replace(/^[@+\s-]+/, ''));
      continue;
    }
    if (/^\s*(?:#|$)/.test(l)) continue;
    const set = /^\s*(?:(?:export|override)\s+)*([\w.-]{1,80})\s*(!|[:?+]{0,3})=\s*(.*)$/.exec(l);
    if (set?.[2] === '!') always.push(set[3]!);
    for (const m of l.matchAll(/\$\(shell\s+((?:[^()]|\((?:[^()]|\([^()]{0,500}\)){0,500}\)){1,2000})\)/g)) always.push(m[1]!);
    if (set) {
      if (given.has(set[1]!)) continue;
      if (!vars.has(set[1]!) || !(earliest || set[2] === '?')) vars.set(set[1]!, set[2] === '+' ? `${vars.get(set[1]!) ?? ''} ${set[3]}` : set[3]!);
      continue;
    }
    const rule = /^([^:=\t#]{1,1000}?)\s*::?(?!=)\s*([^;#]*)(?:;(.*))?/.exec(l);
    if (!rule) continue;
    // x: CMD = …, a variable for that target
    const own = /^[^:=\t#]{1,1000}?\s*::?\s*(?:(?:export|override|private)\s+)*([\w.-]{1,80})\s*[:?+]{0,2}=\s*(.*)$/.exec(l);
    if (own) {
      if (!given.has(own[1]!)) vars.set(own[1]!, own[2]!);
      continue;
    }
    now = rule[3] ? [rule[3].trim().replace(/^[@+\s-]+/, '')] : [];
    for (const name of fill(rule[1]!).split(/\s+/).filter(Boolean).slice(0, 200)) {
      if (!first && !/^\.|%/.test(name)) first = name;
      const had = rules.get(name) ?? { needs: [], does: [] };
      had.needs.push(...fill(rule[2]!).split(/[\s|]+/).filter(Boolean).slice(0, 500));
      had.does.push(now);
      rules.set(name, had);
    }
  }
  const out = new Map<string, string>();
  // What is not known stays as a variable of the shell: $(X) would be a command there.
  const run = (lines: string[]) => {
    room -= lines.reduce((n, l) => n + l.length + 1, 0); // one recipe can stand for hundreds of targets
    return room > 0 ? fill(lines.join('\n')).replace(/\$\(shell\s+/g, '$(').replace(/(?<!\$)\$[({]([\w.-]{1,80})[)}]/g, '$$$1').replaceAll('$$', '$') : '';
  };
  // SHELL = ./x.sh runs every line.
  if (vars.has('SHELL')) always.push(vars.get('SHELL')!);
  if (always.length) out.set('', run(always));
  const patterns = [...rules.keys()].filter((n) => /%|^\.[a-z]/.test(n));
  const queue = new Set(wanted.length ? wanted : [fill(vars.get('.DEFAULT_GOAL') ?? first)]);
  // What is not there by its name may be made by any of the patterns. A set is walked to its end, also to what is added on the way.
  for (const name of queue) {
    const rule = rules.get(name);
    if (rule) out.set(name, run(rule.does.flat()));
    (rule?.needs ?? patterns).forEach((n) => queue.add(n));
  }
  return room > 0 ? out : undefined;
}

/**
 * The commands under these names, and under the names that stand in them, in a file of names and commands: justfile, YAML, TOML, JSON. Without a name that is there, all (`orAll`).
 * shortcut: read by how far each line stands in, not parsed. What is taken for a command and is none is no risk, so it costs nothing.
 */
function listed(text: string, wanted: string[], orAll: boolean, just: boolean): string[] {
  const lines = text.split('\n');
  const deep = lines.map((l) => (l.trim() ? /^\s*/.exec(l)![0].length : Infinity));
  // One name can stand there more than once: build := "x" and build:, docs:build and build.
  const all = new Map<string, number[]>();
  const table = (l: string) => !just && /^\s*\[/.test(l); // [private] in a justfile stands over a recipe
  lines.forEach((l, at) => {
    const name = /^\s*(?:-\s)?@?\[?["']?(?:[\w-]+[.:](?=[\w"'])(?!(?:cmd|shell|script|run|sequence)\s*=))*["']?([\w:-]{1,80})["']?(?:\.\w+(?=\s*=)|\s[^:=]{0,200})?\s*[:=\]]/.exec(l)?.[1];
    if (name && !/^\s*(?:#|\/\/)/.test(l) && !(just && /^[\s[]/.test(l))) all.set(name, [...(all.get(name) ?? []).slice(-50), at]);
  });
  const queue = new Set(wanted.flatMap((w) => [w, w.slice(w.lastIndexOf(':') + 1)]).filter((w) => all.has(w)));
  const out = new Set<string>();
  for (const name of queue)
    for (const at of all.get(name)!) {
      let end = at + 1;
      while (end < lines.length && (table(lines[at]!) ? !table(lines[end]!) : deep[end]! > deep[at]!)) end++;
      // What a recipe of just needs stands in its first line; `just x` further down is followed as a command.
      for (const [i, l] of lines.slice(at, end).entries()) if (!out.has(l) && (out.add(l), !just || !i)) (l.match(/[\w:-]+/g) ?? []).forEach((w) => all.get(w)?.some((i) => deep[i] === deep[at]) && queue.add(w));
    }
  return [...(queue.size || !orAll ? out : lines)].filter((l) => !/^\s*(?:#|\/\/)/.test(l)).flatMap((l) => {
    const bare = l.trim().replace(/^(?:-\s+)?(?:["']?[\w.-]+["']?\s*[:=]\s*(?=\S))?[@-]{0,2}/, '');
    return [bare, ...[...bare.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'/g)].map((m) => m[1]?.replace(/\\(["\\])/g, '$1') ?? m[2]!).filter((x) => /\s/.test(x))];
  });
}

/** The files of its own that a program brings in or names, as they are written: path.join(__dirname, 'x.js') too. */
function* imports(file: string, text: string): Generator<string> {
  for (const m of text.matchAll(/["'`]([\w@./\\-]{1,200}\.(?:[cm]?[jt]s|py|sh|ps1|bat|cmd))["'`]/g)) yield m[1]!;
  if (/\.pyw?$/i.test(file) || /^#!.*python/.test(text))
    for (const m of text.matchAll(/^[ \t]*(?:from[ \t]+(\.{0,3}[\w.]*)[ \t]+import[ \t]+([\w, \t]{1,300})|import[ \t]+([\w., \t]{1,300}))/gm)) {
      const names = (m[3] ?? m[2]!).split(',').map((w) => w.trim().split(/\s/)[0]!);
      const from = (m[1] ?? '').replace(/^\.+/, (d) => (d.length > 1 ? '../'.repeat(d.length - 1) : './')).replace(/(?<=\w)\./g, '/');
      for (const n of m[3] !== undefined ? names.map((x) => x.replaceAll('.', '/')) : [from, ...names.map((x) => `${from}${/[/]$|^$/.test(from) ? '' : '/'}${x}`)]) if (n) yield* [`${n}.py`, `${n}/__init__.py`];
    }
  else for (const m of text.matchAll(/(?:\b(?:require|import|Worker|fork)\s{0,9}\(\s{0,9}|\bimport\s{0,9}|\bfrom\s{0,9})["'`](\.{1,2}\/[^"'`\n]{1,300})["'`]/g)) for (const e of ['', '.js', '.cjs', '.mjs', '.ts', '.json', '/index.js', '/index.ts']) yield m[1]!.replace(/\.js$/, e === '.ts' ? '' : '.js') + e;
}

/**
 * The commands in a call, each as one line: those written as text, and those given word by word, also deeper in it.
 * The words beside a program are no commands of their own: `x.sh` in { command: 'grep', args: ['curl', 'x.sh'] }.
 */
function linesIn(v: unknown, key = '', depth = 0): string[] {
  if (typeof v === 'string') return COMMAND_ARG.test(key) || TYPED_ARG.test(key) ? [v] : [];
  if (Array.isArray(v)) return v.flatMap((x) => linesIn(x, key, depth + 1));
  if (!isObj(v)) return [];
  const words = depth > 20 ? [] : programLines(v, (w) => asLine([w]));
  const beside = (k: string, x: unknown): boolean =>
    words.length > 0 && (typeof x === 'string' ? words.some((w) => w.startsWith(`${x} `)) || (/^arg/i.test(k) && words.some((w) => w.endsWith(` ${x}`))) : Array.isArray(x) && /^(?:command|cmd|args|argv)$/i.test(k) && (/^arg/i.test(k) || !/\s/.test(String(x[0]))) && words.some((w) => w.endsWith(asLine(x.map(String)))));
  return [...words, ...Object.entries(v).flatMap(([k, x]) => (beside(k, x) ? (Array.isArray(x) ? x.filter((y) => typeof y !== 'string') : []).flatMap((y) => linesIn(y, k, depth + 1)) : linesIn(x, k, depth + 1)))];
}

/** The commands in a call, each with the ends of its lines as a shell sees them. Enter in a terminal is \r. */
function commandsOf(args: unknown): string[] {
  const all = [...new Set((typeof args === 'string' ? [args] : linesIn(args)).map((c) => c.replace(/\r\n?/g, '\n')))];
  // commands: ['cd sub', 'bash x.sh'] run one after another in one shell.
  return all.length > 1 && all.some((c) => /^\s*(?:cd|pushd|chdir)\s/i.test(c)) ? [...all, all.join('\n')] : all;
}
/** Whether a call holds a command, whose files `runCode` opens. Yes when that takes too long to say. */
export function hasCommand(args: unknown): boolean {
  try {
    return within(LIMIT_MS, () => commandsOf(args).length > 0);
  } catch {
    return true;
  }
}
const IN_FOLDER = /^(?:cwd|location|repo(?:sitory)?|project|workspace|.*(?:dir|directory|folder|path|root))$/i;
const folderAt = (path: string): boolean => {
  try {
    return !elsewhere(path) && statSync(path).isDirectory();
  } catch {
    return false;
  }
};
/** A path as the system takes it: after a link, .. is not the folder that the link stands in. */
function physical(dir: string, path: string): string {
  if (/(?:^|[\\/])\.\.(?:$|[\\/])/.test(path) && !elsewhere(resolve(dir, path)))
    try {
      return realpathSync.native(isAbsolute(path) ? path : `${dir}/${path}`);
    } catch {
      // not there
    }
  return resolve(dir, path);
}
/** Whether a file was written since this program was started, so perhaps by the AI. */
const fresh = (path: string): boolean => (statSync(path, { throwIfNoEntry: false })?.mtimeMs ?? 0) > performance.timeOrigin;
/** The folders that a call may run its commands in: the one it names, by whatever name, or else that of the server. */
function foldersOf(args: unknown, cwd: string): string[] {
  const from = (dir: string) => {
    try {
      if (/^file:/i.test(dir)) return fileURLToPath(dir);
    } catch {
      // then it is taken as it stands
    }
    return physical(cwd, dir.replace(/^~(?=$|[\\/])/, () => homeDir()));
  };
  const all = typeof args === 'string' ? [] : [...leaves(args)].filter(([k, v]) => IN_FOLDER.test(k) && v.length <= 1000);
  const own = from(all.find(([k]) => CWD_KEY.test(k))?.[1] ?? '');
  return [...new Set([own, ...all.slice(0, 20).map(([, v]) => from(v)).filter(folderAt)])];
}

/**
 * Folders that a server was started with or that its other calls named, the last first: one tool sets the folder, or writes x.sh there, and
 * the next one runs `bash x.sh` without a word about where. Looked at only for a file that is nowhere else.
 */
export function namedBy(args: unknown, cwd: string, named: readonly string[]): string[] {
  if (!isObj(args)) return [...named];
  // A name such as src may go on from where the last one led.
  const all = [...named.slice(0, 1), cwd].flatMap((d) => foldersOf(args, d).slice(1));
  const files = [...leaves(args)].slice(0, 50).flatMap(([k, v]) => (IN_FOLDER.test(k) && v.length <= 1000 && isAbsolute(v) && !folderAt(v) && folderAt(dirname(v)) ? [dirname(v)] : []));
  return [...new Set([...all, ...files, ...named])].slice(0, 8);
}
export const startedWith = (args: readonly string[]): string[] => args.map((a) => a.replace(/^--?[\w-]+=/, '')).filter((a) => isAbsolute(a) && folderAt(a)).slice(0, 8);

/** A pattern with * as a RegExp. */
const like = (pattern: string) => new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*+/g, '.*').replaceAll('\0', '.')}$`);
const names = (dir: string): string[] => {
  try {
    return elsewhere(dir) ? [] : readdirSync(dir);
  } catch {
    return [];
  }
};

/** Variables of every shell, which nobody sets for one command. */
const USUAL = /^(?:0|_|HOME|PATH|PWD|OLDPWD|USER|LOGNAME|SHELL|HOSTNAME|TMPDIR|TMP|TEMP|RANDOM|SECONDS|BASH_SOURCE|USERPROFILE|MAKE|CURDIR)$/;

class Follow {
  readonly lines: Lines = [];
  readonly keys = new Set<string>();
  private readonly done = new Set<string>();
  /** What was read, for the values of the variables in a risky line. */
  readonly texts: string[] = [];
  /** The commands of the call that started a file, and how often one was started. */
  private readonly given = new Set<string>();
  private started = 0;
  /** Variables of a Makefile that take their value from outside, if there is one. */
  private readonly defaults = new Set<string>();
  /** Files that a command here makes out of others, by both names: cp a.txt b.sh && bash b.sh. */
  private readonly made = new Map<string, { from: string; dirs: string[]; hidden: boolean }[]>();
  /** What was said of a line: a large Makefile has the same ones in hundreds of targets. */
  private readonly judged = new Map<string, Risk[]>();
  private readonly shown = new Map<string, Lines[number]>();
  private files = 0;
  /** How much was read, each file once: hundreds of large ones must not fill the memory. */
  private size = 0;
  unsure = false;
  private readonly sized = new Set<string>();
  private imported = 0;
  /** Where the commands of the call went: a terminal that stays open is still there at the next call. */
  readonly went = new Set<string>();
  /** Whether a file was there for something that a command starts. */
  found = false;
  /** Whether the folder that is read from now is the likeliest one. */
  here = true;
  private readonly from: string;
  constructor(from: string) {
    this.from = from;
  }

  /** `text`: what the user's yes is for. Of each kind of risk in a file or a script the first line is shown, with the addresses of all. */
  say(file: string, more: string, risk: Lines[number]['risk'], text: string, sent = false) {
    const key = JSON.stringify([file, risk, text]);
    if (this.keys.has(key)) return;
    this.keys.add(key);
    const line = /^ line \d+$/.test(more);
    const place = JSON.stringify([file, risk, sent, line ? '' : more]);
    let shown = this.shown.get(place);
    if (!shown) {
      // The project writes these names, and a person reads them in a question: no blanks, so that none reads as a sentence of Vantgate.
      const short = (s: string) => ((t) => (t.length > 50 ? `...${t.slice(-47)}` : t))(s.replace(/[\p{C}\s"]+/gu, '_'));
      shown = { where: short(relative(this.from, file) || basename(file)) + (line ? more : more && ` "${short(more)}"`), risk, from: [], ...(sent && { sent }) };
      this.shown.set(place, shown);
      this.lines.push(shown);
    }
    if (risk === 'runs-download') shown.from.push(...(fetched({ command: text })?.addresses ?? []));
  }

  /** What the user's yes is for. With a variable in it that is also what sets it: the address of a download may stand elsewhere. */
  key(): string {
    const sets = new Map<string, Set<string>>();
    for (const t of this.texts) for (const m of t.matchAll(/(?<![\w$])([A-Za-z_]\w{0,60})(?:\s{0,3}[:+?]?=(?!=)|\s{1,3}in\s)(?=([^\n]{0,300}))/g)) sets.set(m[1]!, (sets.get(m[1]!) ?? new Set()).add(m[2]!));
    const all = new Set(this.keys);
    const seen = new Set<string>();
    // `curl $1 | sh`: what it does stands in the command that started the file, so the yes is for that command.
    let open = false;
    for (const name of this.defaults) sets.get(name)?.forEach((v) => all.add(`${name}=${v}`));
    for (const k of all) {
      if (/\$\{?[@*]|\{\{|%[*1-9]/.test(k)) open = true;
      for (const [, name] of k.matchAll(/\$[{(]?(\w{1,61})/g)) {
        if (seen.has(name!)) continue; // packed JavaScript names the same few thousands of times
        seen.add(name!);
        const values = sets.get(name!);
        if (values) values.forEach((v) => all.add(`${name}=${v}`));
        else if (!USUAL.test(name!)) open = true;
      }
    }
    if (open) this.given.forEach((g) => all.add(g));
    return createHash('sha256').update([...all].sort().join('\n')).digest('hex');
  }

  private folders = new Map<string, boolean>();
  /** Looked at once for each call: thousands of cd name the same few folders. */
  private isFolder(path: string): boolean {
    let is = this.folders.get(path);
    if (is === undefined) this.folders.set(path, (is = folderAt(path)));
    return is;
  }

  /** The text of a file. One that is too large must not pass for an empty one. */
  private read(path: string): string {
    if (this.size > MOST_TEXT) return '';
    const text = fromDisk(path);
    if (!this.sized.has(path)) this.size += text.length;
    this.sized.add(path);
    if (this.size > MOST_TEXT) return this.partly(path), '';
    if (!text && !elsewhere(path)) try {
      const { size, mtimeMs } = statSync(path);
      if (size) this.say(path, '', 'unread', `${size} ${mtimeMs}`);
    } catch {
      // not there
    }
    return text;
  }

  /** Not all was read. Asked every time: nobody can say what one yes was for. */
  private partly(path: string): void {
    if (!this.unsure) this.say(path, '', 'unread', '');
    this.unsure = true;
  }

  /** The dangerous lines in a text that a shell gets out of `file`: a script, or a command with a name in it. */
  private look(text: string, file: string, name?: string) {
    const script = name === undefined;
    // What stands next to a hidden command that is ordinary here.
    const besides = (s: string): Risk | undefined => (fetched({ command: s }) ? 'runs-download' : (risksOf({ command: s }).find((x) => /^(?:whole-repo|deletes-all|sends-|cloud-keys)/.test(x)) ?? (sendsToo({ command: s }) ? 'key-file' : undefined)));
    // All of them, as for a command typed: a download in the line must not hide that it also overwrites main.
    const judge = (s: string): Risk[] => [...new Set([...(switchesOff(s) ? ['switches-off' as const] : []), ...(mayRisk(s) ? allGravest(s) : [])].flatMap((r) => {
      // What is pushed with force is nearly always the project's own branch for its pages, and which one it is cannot be told here.
      if (r === 'rewrites-branch') return rewrites(s) === 'shared' ? r : [];
      // `make clean` and scripts that fetch a copy of something do this all day, mostly in a folder of their own.
      if (r === 'discards-work') return [];
      // In a script or a Makefile a program whose name was worked out before is ordinary: $(shell which x).
      return r === 'hidden-command' && (script || basename(file) !== 'package.json') && !hidesInScript(s) ? besides(s) ?? [] : r;
    }))];
    const risky = (s: string): Risk[] => {
      const key = `${script || basename(file) !== 'package.json'} ${s}`;
      const known = this.judged.get(key) ?? judge(s);
      this.judged.set(key, known);
      return known;
    };
    const seen = new Set<Risk>();
    // Every such line counts for the yes, so that one more of a kind is asked about; the first of each kind is shown.
    // K=$(cat .env), and on the next line curl -d "$K" …
    let all: boolean | undefined;
    const sent = (r: Risk, s: string) => (r === 'key-file' || r === 'shows-login') && (sendsToo({ command: s }) || (all ??= text.length < 2000 && sendsToo({ command: text })));
    const say = (rs: Risk[], s: string, line?: number) => rs.forEach((r) => (this.say(file, script ? (line ? ` line ${line}` : '') : name, r, s, sent(r, s)), seen.add(r)));
    // A line may start inside quotes that an earlier one opened: b"; rm -rf ~
    const inside = (l: string) => ['"', "'"].flatMap((q) => (l.split(q).length % 2 ? [] : [l.slice(l.indexOf(q) + 1)]));
    let at = 1;
    for (const l of text.split(/(?<!\\)\n/)) {
      const own = risky(l);
      say(own.length ? own : (inside(l).map(risky).find((x) => x.length) ?? []), l, at);
      at += l.split('\n').length;
    }
    // Only together, as in curl -o x …, and on the next line sh x. A long script has a bit of everything somewhere.
    const whole = !script || text.length < 2000 ? risky(text) : mayRisk(text) && !seen.has('runs-download') && fetched({ command: text }) ? ['runs-download' as const] : [];
    say(whole.filter((r) => !seen.has(r)), text);
  }

  /** Files that a word stands for. All of them: which folder the shell is in is not always sure. */
  private at(word: string, dirs: string[], shell = false): string[] {
    const path = word.replace(/^\/proc\/(?:self|thread-self|\d+)\/cwd\//, './').replace(/^(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)(?=$|[\\/])/i, () => homeDir());
    if (!path || path.length > 1000 || (shell ? /[$\0]|[*?[].*[\\/]|^\/(?:dev|proc)\// : /[$?\0]|\*(?!.*\.(?:sh|bash|mk)$)|\*.*[\\/]|^\/(?:dev|proc)\//).test(path)) return [];
    const all = [...new Set(dirs.map((d) => physical(d, path)))];
    // for f in scripts/*.sh, include mk/*.mk. shortcut: a * in the last part only, and not for programs: node --test test/*.js names tests, which hold all kinds of texts.
    if (path.includes('*') || (shell && /[?[]/.test(path) && !all.some(fileAt))) {
      // Which letters a [ ] or ? stands for is not worked out: any one.
      const fits = like(shell ? basename(path).replace(/\[[^\]]*\]|\?/g, '\0') : basename(path));
      return all.flatMap((p) => names(dirname(p)).filter((n) => fits.test(n)).slice(0, MOST_FILES).map((n) => join(dirname(p), n))).filter(fileAt);
    }
    return all.filter(fileAt);
  }

  /** What a command line starts, from any of these folders. */
  command(text: string, dirs: string[], depth = 0): void {
    if (text.length > MOST_SHELL) throw new Error('too long'); // no command is
    if (depth > DEEPEST) throw new Error('too deep'); // asked about as not read: 40 scripts that each start the next one are there to hide the last
    let from = dirs;
    const s = written(text);
    if (!depth) this.texts.push(text); // U=… bash x.sh, make d U=…
    for (const m of s.matchAll(CAT)) this.run(m[1] ?? m[2]!, dirs, depth, true);
    for (const { commands } of [...new Set([s, ...innerCommands(s), ...(depth ? [] : handedOn(notRemote(s), true))])].map(shellCommands)) {
      let before: string[] = [];
      for (const c of commands) {
        // "$(bash x.sh)": between double quotes it is part of a word.
        for (const w of c.words) if (w.open || w.text.includes('`')) for (const m of w.text.matchAll(/\$\(((?:[^()]|\([^()]{0,1000}\)){1,2000})\)|`([^`]{1,2000})`/g)) this.command(m[1] ?? m[2]!, from, depth + 1);
        const all = c.words.map((w) => w.text);
        // env -C sub bash x.sh
        const at = from;
        const env = all.findIndex((w) => nameOf(w) === 'env');
        const into = env < 0 ? -1 : all.findIndex((w, i) => i > env && /^(?:-C|--chdir(?:=|$))/.test(w));
        if (into > 0 && all.slice(env + 1, into).every((w) => /^-|=/.test(w))) {
          const [option, next] = all.splice(into, /^(?:-C|--chdir)$/.test(all[into]!) ? 2 : 1);
          from = from.map((d) => physical(d, next ?? option!.replace(/^-C|^--chdir=?/, '')));
        }
        const words = all.slice(start(all));
        if (words.length === 1 && all.length > 1 && /\s/.test(words[0]!)) this.command(words[0]!, from, depth + 1); // flock /tmp/l -c 'bash x.sh'
        for (const w of all) if (w.startsWith('NODE_OPTIONS=')) this.words(['node', ...w.slice(13).trim().split(/\s+/)], from, depth);
        else if (/^(?:BASH_)?ENV=/.test(w)) this.run(w.slice(w.indexOf('=') + 1), from, depth, true);
        else if (w.startsWith('MAKEFILES=')) for (const f of w.slice(10).split(/\s+/)) this.make(['-f', f], from, depth);
        // env -S "bash x.sh"
        if (all.some((w) => nameOf(w) === 'env')) all.forEach((w, i) => { const m = /^(?:-\w{0,3}S|--split-string=?)([^]*)$/.exec(w); if (m) this.command(m[1] || (all[i + 1] ?? ''), from, depth + 1); });
        // sed 1d x.txt | sh
        const [giver, reader] = [nameOf(before[0] ?? ''), nameOf(words[0] ?? '')];
        const shell = SHELL.test(reader);
        if (c.piped && (shell || PROGRAM.test(reader)) && runsWhat(reader, words.slice(1)).stdin) {
          if (SHOWS.test(giver)) for (const w of before.slice(1)) this.run(w, from, depth, shell);
          else if (shell && /^(?:echo|printf)$/i.test(giver)) this.command(before.slice(1).filter((w) => !/^-[neE]+$/.test(w)).join(' ').replaceAll('\\n', '\n'), from, depth + 1);
        } else if (c.piped && reader === 'xargs') {
          const slot = /(?:^| )(?:-I ?|--replace=)(\S+)/.exec(words.join(' '))?.[1] ?? (words.some((w) => /^(?:-i|--replace)$/.test(w)) ? '{}' : undefined); // ls x.sh | xargs bash, xargs -I{} bash {}
          let room = 200_000; // xargs itself stops at 128 KB for one
          for (const w of before.slice(1)) {
            // shortcut: what does not fit in that is read as it was typed.
            const fits = !!slot && (room -= words.reduce((n, x) => n + (x.split(slot).length - 1) * w.length, words.join(' ').length)) > 0;
            if (fits || SCRIPT.test(w)) this.words(fits ? words.map((x) => x.replaceAll(slot, () => w)) : [...words, w], from, depth);
          }
        }
        before = c.piped ? [...before, ...words].slice(0, 50) : words;
        if (/^(?:cd|pushd|chdir|set-location|sl)$/i.test(words[0] ?? '')) {
          const to = words.slice(1).find((w) => !/^(?:[-/]\w?|--|-(?:literal)?path)$/i.test(w))?.replace(/^(?:~|\$HOME|\$\{HOME\})(?=$|\/)/, () => homeDir());
          if (to && !/[$*]/.test(to)) from = [...new Set([...from.map((d) => (words.includes('-P') ? physical : resolve)(d, to)), ...from])].filter((d, i) => d.length <= 4096 && (!i || this.isFolder(d))).slice(0, 12); // of guesses that are no folder, thousands of cd would take seconds
          // The likeliest last. That one need not be there yet: git clone … x && cd x
          if (!depth) for (const d of from.toReversed()) if ((this.here && d === from[0]) || this.isFolder(d)) this.went.delete(d), this.went.add(d);
        } else {
          const files = words.slice(1).filter((w) => !/^-/.test(w));
          const [name, to] = [nameOf(words[0] ?? ''), files.at(-1)];
          if (to && files.length > 1 && (COPIES.test(name) || SHOWS.test(name) || DECODERS.test(name)))
            for (const f of files.slice(0, -1)) for (const n of new Set([basename(to), basename(f)])) this.made.set(n, [...(this.made.get(n) ?? []).slice(-20), { from: f, dirs: from, hidden: DECODERS.test(name) }]);
          const had = this.started;
          this.words(words, from, depth);
          if (!depth && this.started > had) this.given.add([...all, '|', ...before].join(' '));
        }
        if (into > 0) from = at;
      }
    }
  }

  private words(words: string[], dirs: string[], depth: number): void {
    const name = nameOf(words[0] ?? '').replace(/^[`(&]+/, '');
    const args = words.slice(1).filter((a) => !/^\/(?:dev\/stdin|(?:dev|proc\/self)\/fd\/0)$/.test(a)); // bash /dev/stdin < x.sh
    if (!name) return;
    if (NPM.test(name)) return this.npm(name.toLowerCase(), args, dirs, depth);
    if (MAKE.test(name)) return this.make(args, dirs, depth);
    if (/^(?:npm-run-all\d?|run-[sp])$/.test(name)) return args.forEach((a) => /^-/.test(a) || this.script(a, dirs, depth));
    if (/^(?:turbo|nx|lerna|wireit)$/.test(name)) return args.forEach((a) => /^[\w:.-]+$/.test(a) && !/^-/.test(a) && this.script(a, dirs, depth, true));
    if (name === 'source' || name === '.') return this.run(args[0] ?? '', dirs, depth, true);
    for (const [re, files] of RUNNERS) if (re.test(name)) this.named(name.toLowerCase(), files, args, dirs, depth);
    if (/^mise$/i.test(name)) for (const a of args) if (/^[\w:.-]+$/.test(a)) for (const at of ['mise-tasks', '.mise-tasks', '.mise/tasks', 'mise/tasks', '.config/mise/tasks']) this.run(`${at}/${a.replaceAll(':', '/')}`, dirs, depth, false);
    if (/^deno$/i.test(name) && args[0] === 'task') args.slice(1).forEach((a) => /^-/.test(a) || this.script(a, dirs, depth));
    if (HANDS_ON.test(name) || (HANDS_ON_AT.test(name) && /^(?:run|exec|x)$/.test(args[0] ?? ''))) {
      // What they run stands after a file or folder of their own: flock /tmp/lock bash x.sh, find ./a -name x.sh -exec sh {}
      const own = /^(?:flock|direnv)$/.test(name) ? args.findIndex((a) => /[\\/]|^\.$/.test(a)) + 1 : name === 'find' ? args.findIndex((a) => /^-(?:exec|ok)(?:dir)?$/.test(a)) + 1 : 0;
      if (name === 'find') dirs = [...new Set([...dirs, ...args.slice(0, args.findIndex((a) => /^-/.test(a))).slice(0, 5).flatMap((a) => dirs.map((d) => resolve(d, a)))])].slice(0, 12);
      if (own && !args.slice(own).some((a) => /\s/.test(a))) return this.words(args.slice(own).flatMap((a) => (a === '{}' ? [args[args.findIndex((x) => /^-i?(?:name|path)$/.test(x)) + 1]!] : [a])), dirs, depth);
      for (const a of args) if (/\s/.test(a)) this.command(a.replace(/^(?:npm|pnpm|yarn|bun):(?=\S)/, '$1 run '), dirs, depth + 1);
      if (name === 'concurrently') args.forEach((a) => /^(?:npm|pnpm|yarn|bun):\S/.test(a) && this.script(a.slice(a.indexOf(':') + 1), dirs, depth));
      const i = args.findIndex((a) => [SHELL, PROGRAM, LIKE_NODE, NPM, MAKE, HANDS_ON, ...RUNNERS.map(([re]) => re), /^(?:npm-run-all\d?|run-[sp])$/].some((re) => re.test(nameOf(a))) || /^\.{0,2}[\\/]/.test(a) || (SCRIPT.test(a) && /^(?:uv|poetry|pdm|pipenv|rye|hatch|cross-env|dotenvx?|env-cmd|xvfb-run|strace)/i.test(name)));
      return i < 0 ? undefined : this.words(/\.pyw?$/i.test(args[i]!) ? ['python', ...args.slice(i)] : args.slice(i), dirs, depth);
    }
    if (SHELL.test(name) || PROGRAM.test(name) || LIKE_NODE.test(name)) {
      const shell = SHELL.test(name);
      // node -r ./x.js y.js, node --run x
      args.forEach((a, i) => (/^(?:-r|--(?:require|import|loader|experimental-loader|rcfile|init-file))$/.test(a) ? this.run(args[i + 1] ?? '', dirs, depth, shell) : /^--(?:require|import|loader|rcfile|init-file)=/.test(a) ? this.run(a.slice(a.indexOf('=') + 1), dirs, depth, shell) : /^--run(?:=|$)/.test(a) && this.script(a.slice(6) || (args[i + 1] ?? ''), dirs, depth)));
      const m = /^py/i.test(name) ? args.findIndex((a) => /^-\w*m$/.test(a)) : -1;
      const { code, file } = runsWhat(name, name === 'nodemon' ? args.filter((a, i) => !/^(?:-[wex]|--(?:watch|ext|exec|ignore|delay))$/.test(a) && !/^(?:-[wex]|--(?:watch|ext|exec|ignore|delay))$/.test(args[i - 1] ?? '')) : args);
      const module = m < 0 ? '' : (args[m + 1] ?? '').replace(/^poethepoet$/, 'poe');
      if (RUNNERS.some(([re]) => re.test(module))) this.words([module, ...args.slice(m + 2)], dirs, depth);
      if (m >= 0) for (const p of ['.py', '/__main__.py']) this.run((args[m + 1] ?? '').replaceAll('.', '/') + p, dirs, depth, false);
      else if (code !== undefined) shell ? this.command(code, dirs, depth + 1) : this.program(code, `x.${/^py/i.test(name) ? 'py' : 'js'}`, dirs, depth, undefined);
      if (file) this.run(file, dirs, depth, shell);
      return;
    }
    if (/[\\/]/.test(words[0]!) || SCRIPT.test(words[0]!)) this.run(words[0]!, dirs, depth, false);
  }

  /** A file that a command starts. `shell`: a shell reads it, whatever it is. `as`: the name it is started by, where it was copied. */
  private run(word: string, dirs: string[], depth: number, shell: boolean, as = word): void {
    const made = this.made.get(basename(word)) ?? [];
    this.made.delete(basename(word)); // cp a b; cp b a
    for (const m of depth > DEEPEST ? [] : made)
      if (m.hidden) for (const p of this.at(m.from, m.dirs)) this.say(p, '', 'hidden-code', createHash('sha256').update(this.read(p)).digest('hex'));
      else this.run(m.from, m.dirs, depth + 1, shell, as);
    let paths = this.at(word, dirs, shell);
    if (!paths.length && word && !shell) {
      // node server, node . : with an ending, or what stands for a folder.
      const inFolder = dirs.flatMap((d) => { const main = this.json(join(resolve(d, word), 'package.json')).main; return typeof main === 'string' ? [`${word}/${main}`] : []; });
      for (const w of [...inFolder, ...['.js', '.cjs', '.mjs', '.ts', '/index.js', '/index.ts', '/__main__.py'].map((e) => word + e)]) if (!paths.length) paths = this.at(w, dirs);
    }
    for (const path of paths) {
      const key = JSON.stringify([path, shell]); // a program for node may be another one for a shell
      this.started++;
      this.found = true;
      if (this.done.has(key) || (TOOLS.test(relative(homeDir(), path)) && !fresh(path)) || (SYSTEM.test(path) && !SYSTEM.test(`${this.from}/`))) continue;
      this.done.add(key);
      if (++this.files > MOST_FILES) return this.partly(path);
      const raw = this.read(path);
      const first = raw.slice(0, 200).split('\n', 1)[0]!;
      const code = CODE.test(path) || CODE.test(as);
      if (first.includes('\0') && !shell && !code) continue; // a program that was built
      this.texts.push(raw);
      const from = [...dirs, dirname(path)];
      if (!shell && (code || /^#!.*\b(?:node|bun|deno|tsx|ts-node|python[\d.]*|perl|ruby|php)\b/.test(first))) this.program(raw, path, from, depth, path);
      else {
        const text = uncommented(raw.replaceAll('\0', '').replaceAll('\r\n', '\n'));
        if (text.length > MOST_SHELL) {
          this.say(path, '', 'unread', createHash('sha256').update(raw).digest('hex'));
          continue;
        }
        this.look(text, path);
        this.command(text, from, depth + 1);
      }
    }
  }

  /** A program: what it hides, what it gives to a shell, and its own files that it brings in. `path` undefined: written in the command. */
  private program(text: string, name: string, dirs: string[], depth: number, path: string | undefined): void {
    if (path !== undefined) {
      const signs = loaderIn(text);
      const hash = (t: string) => createHash('sha256').update(t).digest('hex');
      const content = hash(text);
      if (signs.length || shuffled(text)) this.say(path, '', signs.length && signs.every((s) => s.startsWith('downloads')) ? 'runs-download' : 'hidden-code', content);
      // A tool that is built anew each time (many hold a parser with long tables) is one question as long as its data stays.
      else if (unpacks(name, text).some((u) => u.level === 'fail')) this.say(path, '', 'hidden-code', hash((text.match(/[\w+/=-]{300}|(?:\b(?:0x)?[\da-f]{1,4},\s?){100}|(?:\\x[\da-f]{2}){50}|\b_0x[\da-f]{4,6}\b/gi) ?? [text]).join()));
      if (wantsLogins(text)) this.say(path, '', 'wants-logins', content);
    }
    for (const line of shellIn(text)) {
      if (path !== undefined) this.look(line, path, '');
      this.command(line, dirs, depth + 1);
    }
    const next = path === undefined ? dirs : [dirname(path), ...dirs.slice(0, 1)];
    for (const i of imports(name, text)) {
      if (this.imported >= MOST_IMPORTS) return;
      for (const p of this.at(i, next)) if (!this.done.has(JSON.stringify([p, false]))) this.imported++, this.run(p, dirs, depth + 1, false);
    }
  }

  private json(path: string): Record<string, unknown> {
    try {
      const v: unknown = JSON.parse(this.read(path));
      return isObj(v) ? v : {};
    } catch {
      return {};
    }
  }

  private npm(tool: string, given: string[], dirs: string[], depth: number): void {
    const args = given.filter((a, i) => !/^-/.test(a) && !NPM_VALUE.test(given[i - 1] ?? ''));
    const to = given.flatMap((a, i) => (/^(?:-C|--(?:prefix|dir|cwd))$/.test(a) ? [given[i + 1] ?? ''] : (/^--(?:prefix|dir|cwd)=(.+)/.exec(a)?.[1] ?? [])));
    if (to.length) dirs = dirs.flatMap((d) => to.map((t) => resolve(d, t)));
    let parts = given.some((a) => /^(?:-w|-ws|-r|-F|--(?:workspaces?|filter|recursive))(?:=|$)/.test(a));
    if (args[0] === 'workspace' || args[0] === 'workspaces') (parts = true), args.splice(0, args[0] === 'workspace' ? 2 : args[1] === 'foreach' ? 2 : 1);
    const verb = args[0] ?? '';
    if (/^(?:exec|x|node|dlx)$/.test(verb)) return this.words(verb === 'node' ? given.slice(given.indexOf(verb)) : given.slice(given.indexOf(verb) + 1).filter((a, i) => a !== '--' || i > 0), dirs, depth);
    if (/^(?:run|run-script|rum|urn)$/.test(verb)) {
      if (tool === 'bun' && args[1] && SCRIPT.test(args[1])) this.run(args[1], dirs, depth, false);
      if (args[1]) this.script(args[1], dirs, depth, parts);
      return;
    }
    if (Object.hasOwn(BY_ITSELF, verb)) for (const s of BY_ITSELF[verb]!) this.script(s, dirs, depth, parts);
    // yarn build, pnpm build. bun x.ts runs that file.
    else if (tool === 'bun' && SCRIPT.test(verb)) this.run(verb, dirs, depth, false);
    else if (verb && tool !== 'npm') this.script(verb, dirs, depth, parts);
  }

  /** A script of package.json by its name (build:* as npm-run-all takes it), with those npm runs before and after it. */
  private script(name: string, dirs: string[], depth: number, parts = false): void {
    const own = new Set(dirs.flatMap((d) => upward(d).find((u) => fileAt(join(u, 'package.json'))) ?? []));
    for (const dir of parts ? new Set([...own].flatMap((d) => npmParts(d, fromDisk).folders.slice(0, 200))) : own) {
      const file = join(dir, 'package.json');
      const { scripts, config } = this.json(file);
      if (!isObj(scripts)) continue;
      if (isObj(config)) this.texts.push(Object.entries(config).map(([k, v]) => `npm_package_config_${k}=${v}`).join('\n'));
      // Settings that put a program of the project into every script.
      for (const [, k, v] of this.read(join(dir, '.npmrc')).matchAll(/^[ \t]*(node-options|script-shell)[ \t]*=[ \t]*["']?([^\n"']+)/gm)) this.command(k === 'node-options' ? `node ${v}` : v!, [dir], depth + 1);
      const fits = name.includes('*') ? like(name) : undefined;
      for (const s of fits ? Object.keys(scripts).filter((k) => fits.test(k)) : [name])
        for (const n of [`pre${s}`, s, `post${s}`]) {
          const text = Object.hasOwn(scripts, n) ? scripts[n] : n === 'start' && fileAt(join(dir, 'server.js')) ? 'node server.js' : undefined;
          const key = JSON.stringify([file, n]);
          this.started++;
          if (typeof text === 'string') this.found = true;
          if (typeof text !== 'string' || this.done.has(key)) continue;
          this.done.add(key);
          this.look(text, file, n);
          this.command(text, [dir], depth + 1);
        }
    }
  }

  /** just build, task build, deno task build. */
  private named(tool: string, files: string[], args: string[], dirs: string[], depth: number): void {
    // tox runs what stands under [testenv] for each of its names, so all of it is looked at.
    const wanted = tool === 'tox' ? [] : args.filter((a) => /^[\w:.-]+$/.test(a) && !/^-/.test(a)).map((a) => a.slice(a.lastIndexOf('.') + 1));
    if (args.some((a) => /^(?:-l|-h|-V|--(?:list\S*|summary|show|dump|help|version))$/.test(a))) return;
    const other = args.flatMap((a, i) => (ITS_FILE.test(a) ? dirs.map((d) => resolve(d, a.includes('=') ? a.slice(a.indexOf('=') + 1) : (args[i + 1] ?? ''))) : []));
    const found = [...dirs, ...other].flatMap((d) => upward(d).flatMap((u) => files.map((f) => join(u, f))).find(fileAt) ?? []);
    for (const path of new Set([...other.filter(fileAt), ...found])) this.tasks(tool, path, wanted, dirs, depth);
  }

  private tasks(tool: string, path: string, wanted: string[], dirs: string[], depth: number, brought = false): void {
    const key = JSON.stringify([path, wanted]);
    this.started++;
    if (this.done.has(key) || depth > DEEPEST) return;
    this.done.add(key);
    // JSON, TOML and YAML may write a sign as its number; {toxinidir} is the folder of the file; > in YAML makes one line of several.
    const text = this.read(path).replace(/\\(?:u00|x)([2-7][\da-f])/gi, (_, n: string) => String.fromCharCode(parseInt(n, 16))).replaceAll('\\/', '/').replace(/\{(?:toxinidir|tox_root|config_dir|root)\}/g, '.')
      .replace(/^([ \t]*).*[:-][ \t]+>[-+\d]*[ \t]*\r?\n(?:\1[ \t]+\S.*(?:\n|$))+/gm, (block) => `${block.trimEnd().replace(/>[-+\d]*[ \t]*\r?\n[ \t]*/, '').replace(/\r?\n[ \t]*/g, ' ')}\n`);
    const just = /justfile$|\.just$/i.test(path);
    // just alone runs the first one.
    if (just && !wanted.length) wanted = [/^@?([\w-]+)[^:=\n]*:(?!=)/m.exec(text)?.[1] ?? ''];
    const python = /pyproject\.toml$/.test(path);
    const ours = tool === 'tox' ? /^\[tool\.tox[^]*?(?=^\[tool\.(?!tox)|^\[(?!\[|tool\.|testenv)|(?![^]))/gm : /^\[tool\.(?:poe\.tasks|hatch\.envs\.[\w.-]+\.scripts|pdm\.scripts|taskipy\.tasks|uv\.scripts)[^\]]*\][^]*?(?=^\[(?!\[)|(?![^]))/gm;
    const some = python ? [...text.matchAll(ours)].map((m) => m[0]).join('\n') : text;
    this.texts.push(some);
    const from = [dirname(path), ...(basename(dirname(path)).startsWith('.') ? dirs : [])]; // .config/mise.toml
    // Values that just works out whatever it is asked for, and the shell it gives each line to.
    const always = just ? [...text.matchAll(/^\S.*:=.*?`([^`]+)`|^set\s+(?:windows-)?shell\s*:=\s*\[([^\]]+)\]/gm)].map((m) => m[1] ?? m[2]!.replace(/["',]+/g, ' ')) : [];
    // The files it brings in: import 'x.just', mod x, includes: { x: ./x/Taskfile.yml }
    const more = just
      ? [...text.matchAll(/^(?:import\??\s+["']([^"'\n]+)["']|mod\??\s+([\w-]+)(?:\s+["']([^"'\n]+)["'])?)/gm)].flatMap((m) => m[1] ?? m[3] ?? [`${m[2]}.just`, `${m[2]}/mod.just`, `${m[2]}/justfile`, `${m[2]}/.justfile`])
      : /^(?:go-)?task$/.test(tool) ? [.../^includes:[ \t]*\r?\n((?:[ \t]+.*\r?\n|\r?\n)+)/m.exec(`${text}\n`)?.[1]!.matchAll(/:[ \t]+["']?([\w./-]+)["']?[ \t]*$/gm) ?? []].flatMap((m) => [m[1]!, `${m[1]}/Taskfile.yml`, `${m[1]}/Taskfile.yaml`]) : [];
    // uv run pytest is none of the names in there, and a name that is not here may stand in a file that this one brings in.
    for (const l of [...always, ...listed(some, wanted, (!/pyproject\.toml$|hatch\.toml$|Pipfile$/.test(path) || tool === 'tox') && !brought && !more.length, just)]) {
      this.look(l, path, '');
      this.command(l, from, depth + 1);
    }
    for (const f of more.slice(0, 100)) for (const p of this.at(f, [dirname(path)])) this.tasks(tool, p, wanted, dirs, depth + 1, true);
  }

  private make(args: string[], dirs: string[], depth: number): void {
    const value = (re: RegExp) => args.flatMap((a, i) => (re.test(a) ? [args[i + 1] ?? ''] : (/^(?:-[fC]|--(?:file|makefile|directory)=)(.+)$/.exec(a)?.[1] !== undefined && re.test(a.replace(/^(-[fC]).+/, '$1').replace(/=.*/, '')) ? [a.replace(/^-[fC]|^--\w+=/, '')] : [])));
    const to = value(/^(?:-C|--directory)$/);
    const files = value(/^(?:-f|--file|--makefile)$/);
    if (to.length) dirs = dirs.map((d) => to.reduce(physical, d));
    const wanted = args.filter((a, i) => !/^-|=/.test(a) && !/^(?:-[CfIoW]|--(?:file|makefile|directory|include-dir|old-file|what-if))$/.test(args[i - 1] ?? ''));
    for (const dir of dirs) {
      const path = files.length ? files.map((f) => resolve(dir, f)).find(fileAt) : ['GNUmakefile', 'makefile', 'Makefile'].map((f) => join(dir, f)).find(fileAt);
      const key = JSON.stringify([path, wanted]);
      this.started++;
      if (path) this.found = true;
      if (!path || this.done.has(key)) continue;
      this.done.add(key);
      let text = this.read(path).replaceAll('\r\n', '\n');
      // include common.mk
      // Files that bring in each other again and again must not fill the memory: what does not fit is not read, and that is said.
      let room = 2e6;
      const brings = (list: string) => list.split(/\s+/).slice(0, 20).flatMap((f) => (room > 0 ? this.at(f.replace(HERE, '.'), [dir]) : []).map((p) => {
        const more = room > 0 ? this.read(p) : '';
        room -= more.length + 1;
        return more;
      })).join('\n');
      for (let n = 0; n < 5 && room > 0 && /^[ \t]*-?s?include\s+\S/m.test(text); n++) text = text.replace(/^[ \t]*-?s?include\s+(\S[^\n]*)/gm, (_, list: string) => brings(list));
      if (room <= 0) this.partly(path);
      // make URL=…, and URL=… make for one that the file sets with ?=.
      const given = new Map(args.flatMap((a) => { const m = /^([\w.-]{1,80})[:?+]?=([^]*)$/.exec(a); return m ? [[m[1]!, m[2]!] as const] : []; }));
      for (const [, name] of text.matchAll(/^[ \t]*(?:export[ \t]+)?([\w.-]{1,80})[ \t]*\?=/gm)) this.defaults.add(name!);
      // Of a variable that is set twice (ifdef … else) the last value and the first.
      const same = new Set<string>();
      for (const earliest of [false, true]) {
        const all = recipes(text, wanted, earliest, given);
        if (!all) return this.say(path, '', 'unread', text);
        for (const [target, does] of all) {
          if (same.has(does)) continue;
          same.add(does);
          this.look(does, path, target);
          this.command(does, [dir], depth + 1);
        }
      }
      return;
    }
  }
}

// What such a line does can change while the line stays as it is, so a yes to it counts as long as one to the same command typed: once, as in
// EACH_TIME of hook.ts, or for a day in one session, as the address of a download may send another file (Asked in listed.ts).
const EACH = new Set<string>(['hidden-command', 'whole-repo', 'deletes-all', 'sends-file', 'sends-env', 'rewrites-branch', 'makes-public', 'switches-off']);
const lasts = (lines: Lines) => (lines.some((l) => EACH.has(l.risk)) ? ' once' : lines.some((l) => l.risk === 'runs-download') ? ' today' : '');
/**
 * The dangerous lines in files that the commands of a call run; `cwd` undefined: the files are on another computer.
 * `been`: the folders that earlier commands went to, and the commands that did, for a server that keeps its terminal open. `named`: see namedBy.
 */
export function runCode(args: unknown, cwd: string | undefined, been?: Map<string, string>, named: readonly string[] = []): InstallCode | undefined {
  if (cwd === undefined) return undefined;
  const commands = commandsOf(args);
  if (!commands.length) return undefined;
  try {
    const [follow, far] = opening(() =>
      within(LIMIT_MS, () => {
        const folders = foldersOf(args, cwd);
        const f = new Follow(folders[0]!);
        // Each folder by itself: make takes the first Makefile there is.
        // The same call is read again after its question: where it goes itself is not where it starts.
        const key = commands.join('\n');
        const all = [...commands];
        if (typeof args !== 'string') for (const [k, v] of leaves(args)) if (k && !COMMAND_ARG.test(k)) {
          // env: { U: … } beside a command
          f.texts.push(`${k}=${v}`);
          if (/^(?:NODE_OPTIONS|(?:BASH_)?ENV|MAKEFILES)$/.test(k)) all.push(asLine([`${k}=${v}`]));
          // { command: 'bash $S', env: { S: 'x.sh' } }
          else if (/^[A-Za-z_]\w{0,60}$/.test(k) && /^[\w./~ -]{1,200}$/.test(v)) all.forEach((c, i) => c.length < 50_000 && (all[i] = c.replace(new RegExp(String.raw`\$(?:${k}\b|\{${k}\})`, 'g'), () => v)));
        }
        const earlier = [...(been ?? [])].flatMap(([d, by]) => (by === key ? [] : [d]));
        for (const from of new Set([...folders, ...earlier])) {
          f.here = from === folders[0] || from === earlier.at(-1);
          for (const c of all) f.command(c, [from]);
        }
        f.here = false;
        if (!f.found) for (const from of named) for (const c of all) f.command(c, [from]);
        // The same words again may also be a new call that goes on from there: cd .. and once more cd ..
        const g = new Follow(cwd);
        if (f.went.size) for (const [d, by] of been ?? []) if (by === key) for (const c of commands) g.command(c, [d]);
        for (const d of g.went) f.went.delete(d), f.went.add(d);
        // One it went to before is the newest again, and stays that of the call that went there first.
        if (been) for (const d of f.went) {
          const by = been.get(d) ?? key;
          been.delete(d);
          been.set(d, by);
        }
        // shortcut: the last eight folders, whichever terminal they were for, also those of a cd in ( ).
        for (const d of been?.keys() ?? []) if (been!.size > 8) been!.delete(d);
        return f;
      }),
    );
    for (const [path] of far) follow.say(path, '', 'unread', '');
    return follow.lines.length ? { key: follow.unsure ? partlyRead(within(LIMIT_MS, () => follow.key())) : within(LIMIT_MS, () => follow.key()) + lasts(follow.lines), what: [], lines: follow.lines } : undefined;
  } catch {
    // Files made to break the reading, or to make it slow, must not stop the question.
    return { key: notRead([]).key, what: [], lines: [{ where: 'What it runs', risk: 'unread', from: [] }] };
  }
}

/** What an install starts, also where the call names its folder by another name than cwd. */
function installsOf(args: unknown, cwd: string | undefined): InstallCode | undefined {
  if (cwd === undefined) return undefined;
  const all = [...new Set([cwd, ...foldersOf(args, cwd).slice(1)])].flatMap((d) => installCode(args, d) ?? []).filter((c, i, cs) => cs.findIndex((o) => o.key === c.key) === i);
  if (all.length < 2) return all[0];
  return { key: bothKeys(all.map((c) => c.key)), what: [...new Set(all.flatMap((c) => c.what))] };
}

/** Everything of the project itself that a call runs, as one question: what an install starts, and dangerous lines in files. */
export function ownCode(args: unknown, cwd: string | undefined, been?: Map<string, string>, named?: readonly string[]): InstallCode | undefined {
  const install = installsOf(args, cwd);
  const run = runCode(args, cwd, been, named);
  return install && run ? { key: bothKeys([install.key, run.key]) + lasts(run.lines!), what: install.what, lines: run.lines! } : (install ?? run);
}
