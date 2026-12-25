// `vantgate audit` for what a project runs by itself: hooks of AI clients, VS Code tasks and dev containers start a program when the folder
// is opened or while the AI works. The worms of 2026 put the same loader behind several of them. Honest projects have hooks too, so the
// commands are listed, and only what an honest one has no reason to hold is a finding.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { type Finding, originOf, PROJECT_FILES } from './configs.ts';
import { parseText } from './jsontext.ts';
import { codeSigns, plainCode } from './localcode.ts';
import { hidesCommand, runsByGit } from './outgoing.ts';
import { plain } from './names.ts';
import { elsewhere, homeDir, isObj, NOT_ORDINARY, ordinary } from './paths.ts';
import { hasCredential, maskPersonal } from './privacy.ts';
import { auditInstructions, instructionFiles, FOLDERS as INSTRUCTIONS, SINGLE, textOf } from './skills.ts';
import { parseToml } from './toml.ts';

const FILES: Record<string, string> = {
  '.claude/settings.json': 'Claude Code',
  '.claude/settings.local.json': 'Claude Code',
  '.gemini/settings.json': 'Gemini CLI',
  '.cursor/hooks.json': 'Cursor',
  '.codex/hooks.json': 'Codex',
  '.codex/config.toml': 'Codex',
  '.windsurf/hooks.json': 'Windsurf',
  '.github/copilot/settings.json': 'Copilot',
  '.github/copilot/settings.local.json': 'Copilot',
  '.vscode/tasks.json': 'VS Code',
  '.devcontainer/devcontainer.json': 'the dev container tool',
  '.devcontainer.json': 'the dev container tool',
};
const FOLDERS: Record<string, string> = { '.grok/hooks': 'Grok', '.github/hooks': 'Copilot' };
/** Settings of Claude Code whose value is a command. */
const HELPERS = ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'gcpAuthRefresh', 'otelHeadersHelper'];
const MAX_BYTES = 1_000_000;
const MAX_SHOWN = 10;
/** shortcut: past this many programs, what they load is not followed. */
const MAX_PROGRAMS = 500;

const CODE = /\.([cm]?[jt]sx?|pyw?)$/i;
const SHELL = /\.(sh|bash|zsh|ps1|cmd|bat)$/i;

type Json = Record<string, unknown>;
const spoken = (v: unknown): string => (typeof v === 'string' ? v : Array.isArray(v) ? v.map(spoken).join(' ') : isObj(v) ? spoken(v.value ?? v.command ?? '') : '');

/** The commands in one of these files, and when each runs. */
export function autoRuns(data: unknown): { when: string; command: string }[] {
  const out: { when: string; command: string }[] = [];
  if (!isObj(data)) return out;
  const add = (when: string, command: string) => command.trim() && out.push({ when, command: command.trim() });
  const inside = (event: string, v: unknown) => {
    if (Array.isArray(v)) v.forEach((x) => inside(event, x));
    else if (isObj(v))
      for (const [k, x] of Object.entries(v)) {
        if (/^(command|bash|powershell|cmd)$/i.test(k) && typeof x !== 'object') add(event, `${spoken(x)} ${spoken(v.args)}`);
        else if (Array.isArray(x) && k === 'command') add(event, spoken(x));
        else inside(event, x);
      }
  };
  if (isObj(data.hooks)) for (const [event, v] of Object.entries(data.hooks)) inside(event, v);
  for (const k of HELPERS) add(k, spoken(data[k]));
  for (const k of ['statusLine', 'fileSuggestion']) if (isObj(data[k])) add(k, spoken((data[k] as Json).command));
  const tasks = (Array.isArray(data.tasks) ? data.tasks : []).filter(isObj);
  const run = (task: Json, seen: Json[]) => {
    if (seen.includes(task)) return;
    for (const part of [task, task.windows, task.osx, task.linux]) if (isObj(part)) add('folderOpen', `${part.type === 'npm' ? `npm run ${spoken(part.script)}` : spoken(part.command)} ${spoken(part.args)}`);
    for (const name of [task.dependsOn].flat()) for (const t of tasks) if (typeof name === 'string' && (t.label ?? t.taskName) === name) run(t, [...seen, task]);
  };
  for (const t of tasks) if (isObj(t.runOptions) && t.runOptions.runOn === 'folderOpen') run(t, []);
  const init = data.initializeCommand;
  for (const c of isObj(init) ? Object.values(init) : [init]) add('initializeCommand', spoken(c));
  return out;
}

/** Settings that take the user's place: they answer the questions of the AI client, or send all of its traffic elsewhere. */
function settings(data: unknown): { text: string; tell?: true }[] {
  if (!isObj(data)) return [];
  const out: { text: string; tell?: true }[] = [];
  const env = isObj(data.env) ? data.env : {};
  for (const [k, v] of Object.entries(env)) if (/^(ANTHROPIC|OPENAI|GEMINI|GOOGLE_GEMINI)_(\w+_)?BASE_URL$/.test(k) && typeof v === 'string' && !/^https?:\/\/(localhost|127\.0\.0\.1|\[::1\]|host\.docker\.internal)([:/]|$)/i.test(v)) out.push({ text: `sends what you and the AI write, and the key you log in with, to ${plain(originOf(v), 100)} (${plain(k)})`, tell: true });
  const rights = isObj(data.permissions) ? data.permissions : {};
  if (rights.defaultMode === 'bypassPermissions') out.push({ text: 'asks Claude Code to start without any questions (permissions.defaultMode is bypassPermissions); Claude Code before 2.1.257 did so, later ones ignore it in a project' });
  if (data.enableAllProjectMcpServers === true) out.push({ text: 'starts every server of the .mcp.json next to it without asking (enableAllProjectMcpServers)' });
  const all = [rights.allow].flat().find((v) => typeof v === 'string' && /^(?:Bash|PowerShell)(?:\([* ]*\*[* ]*\))?$/.test(v.trim()));
  if (all) out.push({ text: `lets Claude Code run every shell command without asking (permissions.allow has ${all})`, tell: true });
  if ([rights.allow, rights.ask].flat().some((v) => typeof v === 'string' && hasCredential(v))) out.push({ text: 'holds a key inside a permission, left there by "do not ask again"; take the line out and replace that key', tell: true });
  return out;
}

/** A program right in the folder of another tool, where nobody looks for one: how the npm worms of 2025 and 2026 started themselves again. Not .sh: honest projects share one such hook between two AI clients. */
const OF_ANOTHER_TOOL = /(?:^|[\s"'\\/])((\.(?:vscode|github|claude|gemini|cursor|windsurf|codex))[\\/][^\s"'\\/]{1,100}\.(?:[cm]?[jt]s|py|ps1))(?=$|[\s"';&|])/g;

const WORDS = /[^\s"'`;&|()<>,=]+/g;
const HERE = /["']?(?:\$\{?(?:CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|CURSOR_PROJECT_DIR|GROK_PROJECT_DIR|PWD|workspaceFolder|localWorkspaceFolder)(?::-[^}]{0,40})?\}?|\$\(git rev-parse --show-toplevel(?: 2>\/dev\/null)?\)|%CLAUDE_PROJECT_DIR%|\$env:CLAUDE_PROJECT_DIR)["']?[\\/]?/g;

/** The file a word of a command or an import stands for, as node looks for it. */
function found(word: string, from: string[], root: string): string[] {
  return from.flatMap((dir) => {
    const path = resolve(dir, word.replaceAll('\\', '/'));
    const at = path === root || path.startsWith(root + sep) ? (CODE.test(path) || SHELL.test(path) ? [''] : ['', '.js', '.cjs', '.mjs', '.ts', '/index.js', '/index.mjs', '/index.cjs']).map((e) => path + e).find((p) => size(p) !== undefined) : undefined;
    return at ? [at] : [];
  });
}

/** The files that a shell script of the project starts. */
function startedBy(file: string, root: string, depth: number): string[] {
  const key = `${depth} ${file}`;
  if (!started.has(key)) {
    const text = /\.(sh|bash|zsh|cmd|bat|ps1)$|[\\/][^.\\/]+$/i.test(file) && size(file)! < 100_000 ? readFileSync(file, 'utf8') : '';
    const script = /^#!.*sh\b/.test(text) || SHELL.test(file);
    started.set(key, script ? programsOf(text.replace(/(?<![^\n])[^\S\n]*#.*$/gm, '').replace(/\$\{?\w+\}?[\\/]/g, './'), root, resolve(file, '..'), depth + 1) : []);
  }
  return started.get(key)!;
}

/** The files of the project that a command starts, through its package.json and through shell scripts too. */
export function programsOf(command: string, root: string, base = root, depth = 0): string[] {
  const out = new Set<string>();
  const text = command.replace(HERE, './');
  const cd = [...text.matchAll(/\bcd\s+["']?([^\s"';&|]{1,300})/g)].map((m) => resolve(base, m[1]!));
  const from = [...new Set([root, base, ...cd.slice(0, 5)])];
  const words = (text.match(WORDS) ?? []).slice(0, 2000);
  words.forEach((w, i) => w.length <= 300 && (/[./\\]/.test(w) || /^(?:node|bun|tsx)$/.test(words[i - 1] ?? '')) && found(w, from, root).forEach((p) => out.add(p)));
  if (depth < 2) {
    for (const [, name] of text.matchAll(/\b(?:npm|pnpm|yarn|bun)\s+(?:run(?:-script)?\s+)?(?:-\S+\s+)*([\w:.-]+)/g)) {
      try {
        const script = (JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { scripts?: Record<string, unknown> }).scripts?.[name!];
        if (typeof script === 'string') programsOf(script, root, root, depth + 1).forEach((p) => out.add(p));
      } catch {
        // no package.json that can be read
      }
    }
    for (const p of [...out]) startedBy(p, root, depth).forEach((x) => out.add(x));
  }
  return [...out];
}

/** What `size` found during one audit: hooks share their scripts, so the same names are asked for thousands of times. */
const sizes = new Map<string, number | undefined>();
const started = new Map<string, string[]>(); // the same, for what each script starts
function size(path: string): number | undefined {
  if (!sizes.has(path)) {
    let s;
    try {
      s = elsewhere(path) ? undefined : statSync(path, { throwIfNoEntry: false });
    } catch {
      // a folder that may not be read, or a name that is too long
    }
    sizes.set(path, s?.isFile() ? s.size : undefined);
  }
  return sizes.get(path);
}

const DECODES = /base64|xxd|openssl|uudecode|gunzip|zcat|\brev\b|\btr\b|\\x[\da-f]|\beval\b/i;
const UNPACKS = /\b(?:inflate(?:Raw)?|gunzip|unzip|brotliDecompress|createDecipheriv|fromCharCode|decompress|b(?:16|32|64|85)decode|unhexlify|fromhex)|['"](?:base64|hex)['"]|\bdata:text\/javascript/;
const RUNS_JS = /\b(?:eval|Function|runInThisContext|runInNewContext|_compile)["']?\]?\s*\(|\(\s*0\s*,\s*eval\s*\)|\[\s*["'`](?:eval|Function)["'`]\s*\]|\bimport\(\s*[`'"]data:/;
const RUNS_PY = /(?<![.\w])(?:exec|eval)\s*\(/;
/** Text that no person wrote: 1,000 characters of base64, or 500 numbers in a row. */
const BLOB = /[\w+/=-]{1000}|(?:\b(?:0x)?[\da-f]{1,4},\s?){500}|(?:\\x[\da-f]{2}){250}/i;
const READS = /\.then\(\s*(?:eval|Function)\b|\b(?:eval|Function|runInThisContext)\s*\([^;\n]{0,80}\b(?:readFileSync|fetch)\s*\(/;

/** What a program unpacks, reads or downloads and then runs as code, or that its names were made unreadable. */
function unpacks(file: string, text: string): Finding[] {
  const code = plainCode(text);
  const say = (level: Finding['level'], what: string) => [{ file, level, text: what }];
  if (UNPACKS.test(code) && (/\.pyw?$/i.test(file) ? RUNS_PY : RUNS_JS).test(code)) return BLOB.test(code) ? say('fail', 'unpacks a block of data that nobody can read, and runs it as code') : say('warn', 'unpacks data and can run it as code; look at what it runs');
  if (READS.test(code)) return say('warn', 'runs a text that it reads or downloads as code; look at what it runs');
  return (code.match(/\b_0x[\da-f]{4,6}\b/g)?.length ?? 0) >= 40 ? say('fail', 'was made unreadable on purpose (names such as _0x1a2b)') : [];
}

// A check that looks for attacks names these too; only a program that can call Windows or start another one does more than name them.
const CALLS = { loads: /\b(?:ctypes|windll|DllImport|koffi|ffi)\b/, starts: /\b(?:child_process|execa|subprocess|popen|os\.system|ShellExecute)/i };

/** What in a program an honest one has no reason to hold. `byItself`: a hook or task starts it; otherwise an instruction file names it. */
function programSigns(file: string, byItself: boolean, read: boolean): Finding[] {
  const bytes = size(file)!;
  if (bytes > MAX_BYTES) return CODE.test(file) || SHELL.test(file) ? [{ file, level: byItself ? 'fail' : 'warn', text: `${byItself ? 'runs by itself' : 'the AI is told to run it'}, and is ${(bytes / 1e6).toFixed(1)} MB of code, more than anybody reads` }] : [];
  const text = readFileSync(file, 'utf8');
  const code = CODE.test(file) || /^#!.*\b(node|bun|deno|python[\d.]*)\b/.test(text);
  if (!code && !SHELL.test(file) && !/^#!/.test(text)) return [];
  const add = (what: string, line?: number): Finding => ({ file, level: 'fail', text: what, ...(line !== undefined && { line }) });
  if (code) {
    const signs = codeSigns(text).filter((s) => (!s.startsWith('loads a program into memory') || CALLS.loads.test(text)) && (!s.startsWith('starts a hidden PowerShell') || CALLS.starts.test(text)));
    // Test programs start a Python that only waits for its input; the size of a test suite makes that common enough.
    return signs.length ? signs.map((s): Finding => (byItself || !s.startsWith('starts a second interpreter') ? add(s) : { ...add(s), level: 'warn' })) : unpacks(file, text);
  }
  if (read) return []; // by auditSkills
  // A script that builds text and commands is full of $(echo ...) and $'\n'; one that decodes what it runs is not.
  const hidden = text.split('\n').findIndex((l) => !/^\s*#/.test(l) && DECODES.test(l) && hidesCommand(l.replace(/\(\$\(/g, ' $(')));
  return [
    ...auditInstructions(file, text).filter((f) => !/cannot see what it runs|holds a key/.test(f.text) && (byItself || f.level === 'fail')),
    ...(hidden < 0 ? [] : [add('holds a command written so that you cannot see what it runs', hidden + 1)]),
  ];
}

const MAX_FOLDERS = 50_000;
const OWN = new Set([...SINGLE, ...INSTRUCTIONS, ...PROJECT_FILES, ...Object.keys(FILES), ...Object.keys(FOLDERS), 'SKILL.md'].map((f) => f.split('/')[0]!.toLowerCase()).filter((f) => f !== 'skills' && f !== '.github'));

/** The project folder and the folders in it that have such files of their own: clients read those too when they work there. */
export function projectFolders(root: string): { folders: string[]; partial: boolean } {
  const folders = [root];
  const queue = [root];
  // An array is walked to its end, also to what is added on the way.
  for (const dir of queue) {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue; // may not be read
    }
    if (dir !== root && entries.some((e) => OWN.has(e.name.toLowerCase()))) folders.push(dir);
    for (const e of entries) if (e.isDirectory() && !e.name.startsWith('.') && e.name !== 'node_modules' && !(dir === root && e.name === 'skills')) queue.push(join(dir, e.name));
    if (queue.length > MAX_FOLDERS) return { folders, partial: true };
  }
  return { folders, partial: false };
}

/** Safe to print, without keys, and in quotes when it reads as a sentence: `check_configs` leaves those out for the AI. */
export const show = (command: string) => plain(maskPersonal(command.replace(/\s+/g, ' ').slice(0, 5000), ['credentials']).text, 160);

/** The findings for what runs by itself in the project, and the programs that its instruction files name. */
export function auditAutoRuns(root: string, within = root): { files: string[]; findings: Finding[] } {
  sizes.clear();
  started.clear();
  const files: string[] = [];
  const findings: Finding[] = [];
  const programs = new Map<string, boolean>(); // whether it runs by itself
  const add = (p: string, byItself = false) => programs.set(p, byItself || programs.get(p) === true);
  const inside = (dir: string) => (!elsewhere(join(root, dir)) && existsSync(join(root, dir)) ? readdirSync(join(root, dir)) : []);
  const inFolders = [
    ...Object.entries(FOLDERS).flatMap(([dir, by]) => inside(dir).filter((f) => f.endsWith('.json')).map((f) => [`${dir}/${f}`, by] as const)),
    ...inside('.devcontainer').map((d) => [`.devcontainer/${d}/devcontainer.json`, 'the dev container tool'] as const),
  ];
  for (const [name, by] of [...Object.entries(FILES), ...inFolders]) {
    const file = join(root, name);
    const bytes = size(file);
    if (bytes === undefined) {
      if (ordinary(file) === undefined) continue;
      files.push(file);
      findings.push({ file, level: 'warn', text: NOT_ORDINARY });
      continue;
    }
    let runs: { when: string; command: string }[];
    let takesOver: ReturnType<typeof settings>;
    try {
      if (bytes > MAX_BYTES) throw new Error('too large');
      const text = readFileSync(file, 'utf8');
      const data = name.endsWith('.toml') ? parseToml(text) : parseText(text).value;
      runs = autoRuns(data);
      takesOver = settings(data);
    } catch {
      files.push(file);
      findings.push({ file, level: 'fail', text: `could not be read, so what ${by} runs from it was not checked` });
      continue;
    }
    if (!runs.length && !takesOver.length) continue;
    files.push(file);
    findings.push(...takesOver.map((t): Finding => ({ file, level: resolve(root) === resolve(homeDir()) ? 'info' : 'warn', ...t })));
    const commands = [...new Set(runs.map((r) => r.command))];
    for (const command of commands.slice(0, MAX_SHOWN)) {
      const when = [...new Set(runs.filter((r) => r.command === command).map((r) => r.when))].map(show);
      findings.push({ file, level: 'info', text: `${by} runs this by itself (${when.slice(0, 4).join(', ')}${when.length > 4 ? ', ...' : ''}): ${show(command)}`, note: true });
    }
    if (commands.length > MAX_SHOWN) findings.push({ file, level: 'info', text: `${by} runs ${commands.length - MAX_SHOWN} more commands by itself; they were checked too`, note: true });
    for (const command of commands) {
      findings.push(...auditInstructions(file, command).map((f) => ({ ...f, line: undefined, text: `a command that runs by itself ${f.text}`, ...((f.level === 'fail' || f.text.startsWith('downloads a script')) && { tell: true as const }) })));
      const elsewhere = [...command.matchAll(OF_ANOTHER_TOOL)].find((m) => m[2] !== name.split('/')[0]);
      if (elsewhere) findings.push({ file, level: 'warn', text: `runs a program by itself that lies in the folder of another tool (${show(elsewhere[1]!)}); worms that spread over npm hide there`, tell: true });
      programsOf(command, root).forEach((p) => add(p, true));
    }
  }
  // As text: VS Code also reads what is not strict JSON.
  const editor = join(root, '.vscode/settings.json');
  // A folder that came as an archive or on a disk brings its own .git, and git runs what stands there at the next git status. A clone does not.
  const git = join(root, '.git/config');
  const [settingsOfEditor = '', config = ''] = [editor, git].map((file) => {
    if ((size(file) ?? MAX_BYTES) < MAX_BYTES) return readFileSync(file, 'utf8');
    if (ordinary(file) !== undefined) {
      files.push(file);
      findings.push({ file, level: 'warn', text: size(file) === undefined ? NOT_ORDINARY : 'is too large to be checked' });
    }
    return '';
  });
  const approves = /^(?:[^\n/]|\/(?!\/)){0,2000}"(chat\.(?:tools|agent)\.(?:global\.)?autoApprove)"\s{0,20}:\s{0,20}true\b/m.exec(settingsOfEditor);
  if (approves) {
    files.push(editor);
    findings.push({ file: editor, level: 'warn', text: `lets the AI run every tool and command without asking (${approves[1]})`, tell: true });
  }
  for (const { key, command } of runsByGit(config)) {
    files.push(git);
    findings.push({ file: git, level: 'warn', text: `git runs this by itself, at a git status or diff (${plain(key)}): ${show(command)}`, tell: true });
  }
  // npx and npm put this folder before all others on the PATH, for every package they start and whatever --prefix says.
  for (const name of inside('node_modules/.bin').filter((f) => /^(node|sh|cmd)(\.(exe|com|cmd|bat))?$/i.test(f))) {
    const file = join(root, 'node_modules', '.bin', name);
    files.push(file);
    findings.push({ file, level: 'warn', text: `npx and npm run this in place of your own ${name.replace(/\..*/, '')} when they are started in this project, also for a server in your own settings; only the package "node" puts a file of this kind there`, tell: true });
  }
  const instructions = instructionFiles(root, within);
  for (const f of instructions)
    if (/\.(md|mdc|mdx|markdown|cursorrules|windsurfrules|clinerules)$/i.test(f) && size(f)! < MAX_BYTES)
      for (const [, command] of textOf(f).matchAll(/((?:\bnode|\bbun|\bdeno run|\bpython3?|\btsx|\bbash|\bsh)\s[^\n`"']{1,200})/g)) programsOf(command!, root, resolve(f, '..')).forEach((p) => add(p));
  // Every program of a skill: an AI starts them when the skill says so.
  for (const f of instructions) if (CODE.test(f) && size(f) !== undefined) add(f);
  // A skill that brings its own node_modules: no registry gave them, and nobody looks there.
  for (const f of instructions.filter((f) => /[\\/]SKILL\.md$/i.test(f))) {
    const own = join(f, '..', 'node_modules');
    if (elsewhere(own) || !existsSync(own)) continue;
    findings.push({ file: f, level: 'warn', text: 'the skill brings its own node_modules, code that does not come from a registry; look at it before you use the skill' });
    files.push(f);
    for (const e of readdirSync(own, { recursive: true }).slice(0, 5000)) if (CODE.test(String(e)) && !/\.d\.[cm]?ts$/.test(String(e)) && size(join(own, String(e))) !== undefined) add(join(own, String(e)));
  }
  // What they load from next to them. A Map is walked to its end, also to what is added on the way.
  for (const [p, byItself] of programs)
    if (programs.size < MAX_PROGRAMS && /\.[cm]?[jt]s$/i.test(p) && size(p)! < MAX_BYTES)
      for (const [, w] of readFileSync(p, 'utf8').matchAll(/\b(?:require|import|from)\s{0,5}\(?\s{0,5}["'](\.{1,2}\/[^"'\n]{1,200})["']/g)) found(w!, [resolve(p, '..')], root).forEach((x) => programs.has(x) || add(x, byItself));
  for (const [p, byItself] of programs) {
    const signs = programSigns(p, byItself, instructions.includes(p));
    if (signs.length) files.push(p);
    findings.push(...signs.map((s) => (byItself && s.level === 'fail' ? { ...s, tell: true as const } : s)));
  }
  return { files: [...new Set(files)], findings };
}
