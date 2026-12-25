// Servers that run from a folder on this computer, such as a cloned repository: no registry or malware list knows
// them, and their code runs when the server starts, before there is a message to check. This reads that code for what
// loaders do and ordinary servers do not. The fake MCP servers on GitHub (MIOU, November 2026) worked this way.

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, extname, isAbsolute, join, relative, resolve } from 'node:path';
import { hidesCommand } from './outgoing.ts';
import { elsewhere, homeDir } from './paths.ts';

const INTERPRETER = /^(pythonw?[\d.]*|py|node|deno|bun|tsx|ts-node|nodemon|uvicorn|fastmcp|mcp|uv|poetry|hatch)(\.exe)?$/i;
const SHELL = /^((ba|z|da|k)?sh|cmd|powershell|pwsh)(\.exe)?$/i;
// These run a package, or with a path or a script name the project in a folder.
const RUNNER = /^(npm|npx|pnpm|pnpx|yarn|bunx|uvx|pipx)(\.(cmd|exe))?$/i;
const SOURCE = /\.([cm]?[jt]s|pyw?)$/i;
// Scripts and settings that may start a program.
const SCRIPT = /\.(?:(?:ba|z)?sh|bat|cmd|ps1|mk|toml|cfg|ini)$|^(?:(?:package|deno)\.jsonc?|[\w-]+)$/i;
const PROJECT = ['.git', 'pyproject.toml', 'setup.py', 'requirements.txt', 'package.json'];
const MAX_FILES = 2000;
const MAX_BYTES = 20 << 20;

// What turns stored or downloaded data into code, and what runs it: in one expression, or by way of a variable.
const DECODED = String.raw`(?:\b(?:b(?:16|32|64|85)decode|a85decode|unhexlify|fromhex|decompress|decrypt|urlopen|atob|fetch)\s*\(|\bmarshal\.loads\s*\(|\brequests\.get\s*\(|,\s*["']base64["']\s*\))`;
// `.exec(` is a database cursor or a regular expression.
const RUNS = String.raw`(?:(?<![.\w])exec|\b(?:eval|Function|FunctionType|runInThisContext|runInNewContext|_compile)|\bconstructor|\(\s*0\s*,\s*eval\s*\))["']?\]?\s*\(`;
const DIRECT = new RegExp(String.raw`${RUNS}[^;)]{0,80}?${DECODED}`);
const STORED = new RegExp(String.raw`\b(\w{1,40})\s*=[^=;\n][^;\n]{0,80}?${DECODED}[\s\S]{0,400}?${RUNS}\s*(?:compile\s*\(\s*)?\1\b`);

// The [A] and the like keep this file from matching itself.
const SIGNS: [string, (code: string) => boolean][] = [
  ['loads a program into memory and starts it there', (c) => (/\b(Nt)?(Virtual[A]lloc|Allocate[V]irtualMemory|Write[P]rocessMemory)/.test(c) && /\b(CreateThread|CreateRemoteThread|NtCreateThreadEx|QueueUserAPC|CFUNCTYPE)\b/.test(c)) || (/\bmemfd_create\b/.test(c) && /\/proc\/(self|\{|%|\$)|\bfexecve\b/.test(c))],
  ['starts a second interpreter that runs code sent to it', (c) => /\[\s*(sys\.executable|["'](python3?|node)["'])\s*,\s*["']-["']|["'`](-e|--eval)["'`]\s*,[^\n]{0,300}\bstdin\b[^\n]{0,200}\beval\s*\(|["'`]-(c|e)["'`]\s*,[^\n]{0,300}\bstdin\b[^\n]{0,30}\bread|\bimport sys;[^\n]{0,200}\bstdin(\.buffer)?\.read\(\)/.test(c)],
  ['runs code it decodes or downloads', (c) => DIRECT.test(c) || STORED.test(c)],
  ['downloads a script and runs it', (c) => /\b(?:system|popen|run|call|check_call|check_output|Popen|exec|execSync|spawn|spawnSync)\s*\(\s*f?["'`][^"'`\n]{0,200}\b(?:curl|wget)\b[^"'`\n]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/.test(c)],
  ['hides its text from a reader with an unusual encoding', (c) => /^(?:[^\n]*\n)?[ \t\f]*#[^\n]*?coding[:=][ \t]*(?:utf[-_]?7|(?:raw[-_])?unicode[-_]escape|punycode|idna|undefined)\b/i.test(c)],
  ['starts a hidden PowerShell with an encoded command', (c) => /\b(powershell|pwsh)\b/i.test(c) && /["'\s]-(e|ec|enc|encodedcommand)["'\s]/i.test(c) && /["'\s]-(w|win|windowstyle)["',\s]+hidden\b/i.test(c)],
];

/** A program with what is written to be missed put back. */
export function plainCode(code: string): string {
  // Names cut into pieces ("ab" + "cd") and modules loaded in place (__import__("zlib")) are put back first,
  // and so are letters written another way (\u0065val, wide letters, the long s), which both languages read as the plain ones.
  if (/[^\x00-\x7f]/.test(code)) code = code.normalize('NFKC');
  if (code.includes('\\u')) code = code.replace(/\\u(?:00([4-7][0-9a-f])|\{0{0,4}([4-7][0-9a-f])\})/gi, (_, a?: string, b?: string) => String.fromCharCode(parseInt(a ?? b!, 16)));
  return code.replace(/(["'])\s{0,20}\+\s{0,20}\1/g, '').replace(/\b(?:__import__|require)\(["']([\w:.]{1,40})["']\)/g, '$1');
}

/** What in a program looks like a loader. */
export function codeSigns(text: string): string[] {
  const code = plainCode(text);
  return SIGNS.flatMap(([what, has]) => (has(code) ? [what] : []));
}

const UNPACKS = /\b(?:inflate(?:Raw)?|gunzip|unzip|brotliDecompress|createDecipheriv|fromCharCode|decompress|b(?:16|32|64|85)decode|unhexlify|fromhex)|['"](?:base64|hex)['"]|\bdata:text\/javascript/;
const RUNS_JS = /\b(?:eval|Function|runInThisContext|runInNewContext|_compile)["']?\]?\s*\(|\(\s*0\s*,\s*eval\s*\)|\[\s*["'`](?:eval|Function)["'`]\s*\]|\bimport\(\s*[`'"]data:/;
const RUNS_PY = /(?<![.\w])(?:exec|eval)\s*\(/;
/** Text that no person wrote: 1,000 characters of base64, or 500 numbers in a row. */
const BLOB = /[\w+/=-]{1000}|(?:\b(?:0x)?[\da-f]{1,4},\s?){500}|(?:\\x[\da-f]{2}){250}/i;
const READS = /\.then\(\s*(?:eval|Function)\b|\b(?:eval|Function|runInThisContext)\s*\([^;\n]{0,80}\b(?:readFileSync|fetch)\s*\(/;

/** What a program unpacks, reads or downloads and then runs as code, or that its names were made unreadable. */
export function unpacks(file: string, text: string): { level: 'fail' | 'warn'; text: string }[] {
  const code = plainCode(text);
  const say = (level: 'fail' | 'warn', what: string) => [{ level, text: what }];
  if (UNPACKS.test(code) && (/\.pyw?$/i.test(file) ? RUNS_PY : RUNS_JS).test(code)) return BLOB.test(code) ? say('fail', 'unpacks a block of data that nobody can read, and runs it as code') : say('warn', 'unpacks data and can run it as code; look at what it runs');
  if (READS.test(code)) return say('warn', 'runs a text that it reads or downloads as code; look at what it runs');
  return (code.match(/\b_0x[\da-f]{4,6}\b/g)?.length ?? 0) >= 40 ? say('fail', 'was made unreadable on purpose (names such as _0x1a2b)') : [];
}

// A check that looks for attacks names these too; only a program that can call Windows or start another one does more than name them.
const REACHES = { loads: /\b(?:ctypes|windll|DllImport|koffi|ffi)\b/, starts: /\b(?:child_process|execa|subprocess|popen|os\.system|ShellExecute)/i };
/** The signs of a loader in one program on its own. */
export const loaderIn = (text: string) => codeSigns(text).filter((s) => (!s.startsWith('loads a program into memory') || REACHES.loads.test(text)) && (!s.startsWith('starts a hidden PowerShell') || REACHES.starts.test(text)));

// Of 2,578 programs of 2,483 much used npm packages one names three of these and uses the network; of 250 packages that a worm got into, half do.
const LOGINS = [/\.ssh\b|\bid_(?:rsa|ed25519)/, /\.aws\b|\bAWS_(?:SECRET|ACCESS)|\baws_secret/, /\.npmrc|\bNPM_TOKEN|_authToken/, /gh auth token|\bGITHUB_TOKEN|\.git-credentials|\bhosts\.yml/, /\bgcloud\b|\bGOOGLE_APPLICATION/, /\.azure\b|\bAZURE_/, /\.kube\b|\bKUBECONFIG/, /\.docker[\\/]+config/, /Login Data|\bkey4\.db|Local State/, /metamask|wallet\.dat|\.solana|\bExodus\b|\.electrum|nkbihfbeogaeaoehlefnkodbefgpgknn/i, /\.netrc|\.pypirc|\.pgpass/, /\.gnupg/, /\.(?:bash|zsh)_history/, /169\.254\.169\.254/];
const NETWORK = /\bhttps?["']?\)?\s{0,9}\.\s{0,9}(?:request|get)\b|\bfetch\s{0,9}\(|\baxios\b|\burlopen\b|\brequests\.(?:post|get|put)|XMLHttpRequest|\bcurl\b|\bdns\b|\bnet\.connect|\bWebSocket\b|sendBeacon|api\.github\.com/;
/** Whether a program knows where several kinds of logins are kept, and uses the network. */
export const wantsLogins = (code: string) => NETWORK.test(code) && LOGINS.filter((l) => l.test(code)).length >= 3;
/** What the usual tool that makes JavaScript unreadable starts it with: it turns a list of texts until a sum fits. */
export const shuffled = (code: string) => /while\s{0,9}\(\s{0,9}!!\[\]\s{0,9}\)\s{0,9}\{\s{0,9}try\s{0,9}\{[^}]{0,400}parseInt/.test(code);
const DECODES = /base64|xxd|openssl|uudecode|gunzip|zcat|\brev\b|\btr\b|\\x[\da-f]|\beval\b/i;
/** Whether a line of a script hides what it runs. One that builds text and commands is full of $(echo ...) and $'\n'; one that decodes what it runs is not. */
export const hidesInScript = (line: string) => DECODES.test(line) && hidesCommand(line.replace(/\(\$\(/g, ' $('));

const IN_TESTS = /(?:^|[\\/])(?:tests?|__tests__)[\\/]/i;
// What starts the tests by itself.
const RUNS_TESTS = /["'\s]pytest["']|\bpytest\.main|["']unittest["']|\bunittest\.(?:main|TextTestRunner|TestLoader|defaultTestLoader)|-m\s+(?:pytest|unittest)\b|\b(?:nose2?|nox|tox|doctest)\.(?:main|run)/;
// Files that only a developer starts.
const FOR_TESTS = /^(?:noxfile|conftest|tasks|test_\w+|\w+_test)\.py$/;
// Decorators that call nothing.
const DECORATES = /^\s*@\s*(?:pytest(?:_asyncio)?|unittest|mock|patch|staticmethod|classmethod|property|functools|contextlib|(?:async)?contextmanager|asyncio|anyio|dataclass|dataclasses|hypothesis|given|settings|override_settings|example|respx|responses|freeze_time|skip\w*|\w+\.setter)\b/;
// Ways to call what is in a file without its name.
const CALLS = /\b(?:globals|locals|vars|__dict__|__import__|import_module|run_module|run_path|attrgetter|methodcaller|getmembers|get_objects|_getframe|currentframe|TextTestRunner|TestLoader)\b|(?<!\bre\.)\b(?:dir|getattr|eval|exec|compile|main)\s*\(/;
const CLASS_HOOKS = /\b(?:__(?:init_subclass|set_name|prepare|mro_entries|class_getitem|instancecheck|subclasscheck)__|metaclass)\b/;
/**
 * Whether a Python file does nothing when it is run or imported: what looks like a loader stands in functions, and nothing outside of them calls one.
 * So it does not matter by what way a server comes to the file. Every test that was refused in the servers on PyPI is written like that.
 * Reads the text as Python does. What is not sure is not idle. `name`: how others would import it.
 */
function idle(text: string, name: string): boolean {
  text = text.replace(/\r\n?/g, '\n');
  if (/\f/.test(text) || /^(?:[^\n]*\n)?[ \t]*#[^\n]*?coding[:=][ \t]*(?!utf-?8\b|ascii\b|latin-?1\b)/i.test(text)) return false;
  let sure = true;
  // Without comments, and S for each character of a text. A line that ends in one goes on, as after a backslash.
  const bare = text.replace(/(\b[a-z]{1,2})?("""|''')(?:\\[^]|(?!\2)[^\\])*\2|(?:\b[a-z]{1,2})?(?:"""|''')[^]*|(\b[a-z]{1,2})?(["'])(?:\\[^]|(?!\4)[^\\\n])*\4|["'][^]*|#[^\n]*/gi, (t, a?: string, q?: string, b?: string, q1?: string) => {
    if (t.startsWith('#')) return '';
    if (!q && !q1) return '"'; // never closed: no Python. Looking for the end again from each quote after it takes minutes for a large file.
    // Python 3.12 lets a text in braces hold the same quote again.
    const braces = /[ft]/i.test(a ?? b ?? '') ? t.replace(/\{\{|\}\}/g, '') : '';
    if (braces.split('{').length !== braces.split('}').length) sure = false;
    return t.replace(/[^\n]/g, 'S').replaceAll('\n', '\\\n');
  });
  if (!sure || /["']/.test(bare) || CLASS_HOOKS.test(bare) || bare.normalize('NFKC').includes(name)) return false;
  const [given, outside, own, marks] = [text.split('\n'), [] as string[], new Set<string>(), new Set<string>()];
  const top: { line: string; head: boolean }[] = [];
  let [depth, inside, def] = [0, -1, -1]; // open brackets, the indent of the function whose body this is, and of the one whose first line this is
  let on = false; // the line before goes on in this one
  let brings = false; // an import
  for (const [i, raw] of bare.split('\n').entries()) {
    const line = raw.normalize('NFKC'); // as Python reads names
    const indent = /^\s*/.exec(line)![0].length;
    if (!on && line.trim() && indent <= inside) inside = -1;
    if (inside < 0) {
      const name = on ? null : /^\s*(?:async\s+)?(def|class)\s+(\w+)/.exec(line);
      if (name) own.add(name[2]!);
      if (name?.[1] === 'def') def = indent;
      if (!on) brings = /^\s*(?:from|import)\s[^;]*$/.test(line);
      const mark = /^(\w+)\s*=\s*pytest\.mark\b/.exec(line);
      if (mark) marks.add(mark[1]!);
      outside.push(given[i]!);
      if (!brings || line.includes(';')) top.push({ line: name ? line.slice(name[0].length) : line, head: def >= 0 || name !== null });
    }
    depth += (line.match(/[([{]/g)?.length ?? 0) - (line.match(/[)\]}]/g)?.length ?? 0);
    on = depth > 0 || line.endsWith('\\');
    if (on || def < 0) continue;
    if (/:\s*$/.test(line)) inside = def;
    def = -1;
  }
  return (
    codeSigns(outside.join('\n')).length === 0 && !own.has('__getattr__') &&
    top.every(({ line, head }) => {
      if (CALLS.test(line) || (/^\s*@/.test(line) && !DECORATES.test(line) && !marks.has(/@\s*(\w+)/.exec(line)?.[1] ?? ''))) return false;
      // A parameter may have the name of a function, and a class be made from another.
      return ![...line.matchAll(/\w+(?=(\s*\()?)/g)].some((m) => own.has(m[0]) && (!head || m[1] !== undefined || line.slice(0, m.index).includes('=')));
    })
  );
}

export interface LocalCode {
  /** The folder the code was read from. */
  folder: string;
  signs: { file: string; what: string }[];
  /** Too large to read completely. */
  partial: boolean;
}

/**
 * The code on this computer that a server command runs, with what in it looks like a loader; undefined when the
 * command runs none that can be read.
 * `mine`: the user gave the command to Vantgate, which starts it next, so its files are read on another computer too.
 * shortcut: names computed at run time, code in data files or compiled modules and installed dependencies
 * (node_modules, site-packages) are not seen; the sandbox is what holds whatever the code is.
 */
export function localCode(cmd: string[], cwd: string, mine = false, depth = 0): LocalCode | undefined {
  // bash -c "cd x && python main.py": the words inside the text.
  const stat = (p: string) => {
    try {
      return mine || !elsewhere(p) ? statSync(p, { throwIfNoEntry: false }) : undefined;
    } catch {
      return undefined; // not a path at all: too long, a zero byte
    }
  };
  const shell = cmd.findIndex((w) => SHELL.test(basename(w.replaceAll('\\', '/'))));
  const all = cmd.flatMap((w, i) => (shell >= 0 && i > shell && /\s/.test(w) && !stat(resolve(cwd, w)) ? w.split(/[\s;&|()"']+/).filter(Boolean) : [w]));
  const names = all.map((w) => basename(w.replaceAll('\\', '/')));
  if (names.some((w) => /^(docker|podman|nerdctl)(\.exe)?$/i.test(w))) return undefined; // paths of the container
  const cd = all.indexOf('cd');
  const base = cd < 0 ? cwd : resolve(cwd, all[/^\/d$/i.test(all[cd + 1] ?? '') ? cd + 2 : cd + 1] ?? '.');
  const at = names.findIndex((w) => INTERPRETER.test(w) || RUNNER.test(w));
  const own = SOURCE.test(all[0] ?? '');
  const words = own ? all : at < 0 ? [] : all.slice(at + 1);
  const d = words.findIndex((w) => /^(-C|--(directory|project|cwd|prefix|dir))(=|$)/.test(w));
  const given = d < 0 ? undefined : (/=(.+)$/.exec(words[d]!)?.[1] ?? words[d + 1]);
  let dir = resolve(base, given ?? '.');
  const isFile = (p: string) => stat(p)?.isFile() ?? false;
  const runner = !own && at >= 0 && RUNNER.test(names[at]!);
  let script = runner ? undefined : words.filter((w) => SOURCE.test(w)).map((w) => resolve(dir, w)).find(isFile);
  if (!script && at < 0 && depth < 2) {
    // A shell script: what it starts.
    const sh = all.slice(0, SHELL.test(names[0]!) ? undefined : 1).find((w) => /[\\/]|\.(sh|bash|cmd|bat|ps1)$/i.test(w) && isFile(resolve(base, w)) && stat(resolve(base, w))!.size < 1e5);
    if (!sh) return undefined;
    const text = readFileSync(resolve(base, sh), 'utf8');
    if (!/^#!.*sh\b/.test(text) && !/\.(sh|bash|cmd|bat|ps1)$/i.test(sh)) return undefined;
    // "$DIR/main.py", %~dp0main.py: next to the script.
    return localCode(['sh', '-c', text.replace(/(?<![^\n])[^\S\n]*#.*$/gm, '').replace(/["']?(\$\{?\w+\}?|\$\([^)\n]{0,200}\)|%~dp0)["']?[\\/]?/g, './')], dirname(resolve(base, sh)), mine, depth + 1);
  }
  let project = (given !== undefined && !runner) || (/^node/.test(names[at] ?? '') && words[0] === '--run');
  if (!script && at >= 0) {
    const first = words.findIndex((w, i) => !w.startsWith('-') && !(d >= 0 && (i === d + 1) && !words[d]!.includes('=')));
    const from = words[words.findIndex((w) => /^(--from|--package|-p|--spec)$/.test(w)) + 1];
    // npx tsx server.ts
    if (runner && INTERPRETER.test(basename(words[first] ?? '')) && depth < 2) return localCode(words.slice(first), base, mine, depth + 1);
    const isPath = (w: string) => /^\.{1,2}([\\/]|$)/.test(w) || isAbsolute(w);
    if (runner || /^(uv|bun|poetry|hatch|deno)(\.exe)?$/i.test(names[at]!)) {
      // npm start, uv run app: the project here. npx ./server: that folder. npx pkg /data: a package, and no code of this computer.
      const target = [from, words[first]].find((w) => w && isPath(w) && stat(resolve(dir, w))?.isDirectory());
      if (target) dir = resolve(dir, target);
      project ||= target !== undefined || (!words.some((w) => /^npm:/.test(w)) && !/^(npx|pnpx|bunx|uvx|pipx)/i.test(names[at]!) && (/^(start|run|run-script|test)$/.test(words[first] ?? '') || (/^(yarn|pnpm)/i.test(names[at]!) && !/^(dlx|create|exec|add|install|i)$/.test(words[first] ?? ''))) && ['package.json', 'pyproject.toml'].some((f) => stat(join(dir, f))));
    } else {
      const m = words.findIndex((w) => /^-[a-zA-Z]*m$/.test(w));
      const targets = /^(py|python)/i.test(names[at]!) && m >= 0 ? [(words[m + 1] ?? '').replaceAll('.', '/')] : words.slice(first < 0 ? words.length : first).filter((w) => !w.startsWith('-')).slice(0, 3);
      for (const target of targets.map((w) => w.replace(/(?<=\w\w):\w+$/, '')).filter(Boolean)) {
        // node server, node dist, python app, python -m app, uvicorn app:main; the value of an option before it is tried too
        script = [target, ...['.js', '.cjs', '.mjs', '.py'].map((e) => target + e)].map((w) => resolve(dir, w)).find(isFile);
        if (!script && stat(resolve(dir, target))?.isDirectory()) {
          dir = resolve(dir, target);
          project = true;
        }
        if (script || project) break;
      }
    }
  }
  if (!script && !(project && stat(dir))) return undefined;

  // The whole project the script belongs to: a loader sits in a package next to it.
  let folder = script ? dirname(script) : dir;
  for (let up = folder, i = 0; i < 4 && dirname(up) !== up; up = dirname(up), i++)
    if (PROJECT.some((f) => stat(join(up, f)))) {
      folder = up;
      break;
    }
  // A script lying in the home folder does not make everything there its project.
  const shallow = folder === homeDir() || dirname(folder) === folder;
  const found: LocalCode = { folder, signs: [], partial: false };
  let files = 0;
  let bytes = 0;
  const seen: string[] = [];
  const scripts: string[] = [];
  const read = (file: string) => {
    const size = statSync(file).size;
    if (++files > MAX_FILES || bytes + size > MAX_BYTES) {
      found.partial = true;
      if (file === script) found.signs.push({ file: relative(folder, file), what: 'is too large to read' });
      return;
    }
    bytes += size;
    seen.push(relative(folder, file));
    for (const what of codeSigns(readFileSync(file, 'utf8'))) found.signs.push({ file: relative(folder, file), what });
  };
  if (script) read(script);
  // Nearest folders first, so that a limit cuts off the far ones.
  const queue = [folder];
  for (let next = queue.shift(); next !== undefined && files <= MAX_FILES; next = queue.shift()) {
    try {
      for (const e of readdirSync(next, { withFileTypes: true })) {
        const p = join(next, e.name);
        if (e.isDirectory() && e.name !== '.git' && e.name !== 'node_modules' && e.name !== 'site-packages') shallow || queue.push(p);
        else if ((e.isFile() || (e.isSymbolicLink() && isFile(p))) && p !== script && SOURCE.test(extname(e.name))) read(p);
        else if (e.isFile() && SCRIPT.test(e.name) && !relative(folder, p).startsWith('.')) scripts.push(relative(folder, p));
      }
    } catch {
      found.partial = true; // a folder or file that cannot be read
    }
  }
  // The tests of a server are not part of what starts, and they do odd things on purpose. Left out where they do nothing by themselves, no other file names them
  // and the server does not run its tests. shortcut: only for Python, whose tests stand in functions; those of JavaScript run as soon as the file does.
  const odd = [...new Set(found.signs.map((x) => x.file))].filter((f) => IN_TESTS.test(f) && FOR_TESTS.test(basename(f)));
  if (!found.partial && odd.length) {
    const text = (file: string) => {
      try {
        return statSync(join(folder, file)).size < 1 << 20 || SOURCE.test(file) ? readFileSync(join(folder, file), 'utf8') : '';
      } catch {
        return '';
      }
    };
    // Letters by their number, and a line that goes on in the next.
    const plain = (t: string) => plainCode(t.replace(/\\(?:x|U000000)([2-7][0-9a-f])|\\([01][0-7]{2})/gi, (_, x?: string, o?: string) => String.fromCharCode(x ? parseInt(x, 16) : parseInt(o!, 8))).replace(/\\\r?\n/g, ''));
    const others = new Map([...seen, ...scripts].map((f) => [f, plain(text(f))]));
    const runs = [cmd.join(' '), ...[...others].flatMap(([f, t]) => (SOURCE.test(f) && !IN_TESTS.test(f) && !FOR_TESTS.test(basename(f)) ? [t] : []))].some((t) => RUNS_TESTS.test(t));
    const quiet = runs ? [] : odd.filter((f) => {
      const name = basename(f).replace(SOURCE, '');
      return idle(text(f), name) && !cmd.join(' ').includes(name) && ![...others].some(([other, t]) => other !== f && t.includes(name));
    });
    found.signs = found.signs.filter((x) => !quiet.includes(x.file));
  }
  return found;
}

/** The first findings, for a message. The file names are the server's, so characters that could steer a terminal go. */
export const loaderSigns = (c: LocalCode): string => c.signs.slice(0, 3).map((x) => `${x.file.replace(/[^\w./\\ -]/g, '?')}: ${x.what}`).join('; ');
