// `vantgate audit` and `vantgate wrap`: find the MCP servers that clients will start from config
// files, flag the risky ones, and rewrite the configs so every server runs behind vantgate.
// A project's own config matters most: several IDEs start the servers it names as soon as the
// folder is opened, so a cloned repository can run code on the developer's machine.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, resolve, win32 } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { checkServerUrl } from './http.ts';
import { applyEdits, type Edit, type JsonNode, parseText, prepend, setMembers } from './jsontext.ts';
import { loaderSigns, localCode } from './localcode.ts';
import { absoluteOr, elsewhere, isObj, NOT_ORDINARY, ordinary } from './paths.ts';
import { plain, plainPath } from './names.ts';
import { hasCredential } from './privacy.ts';
import { parseToml, type Spot, type Spots } from './toml.ts';

/** The guide is not in the package: the address of a section of it, as it was at this version. */
export const guide = (section: string): string =>
  `https://github.com/vantgatehq/vantgate/blob/v${JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8')).version}/USAGE.md#${section}`;

export type Level = 'fail' | 'warn' | 'info';
export interface Finding {
  file: string;
  server?: string;
  level: Level;
  text: string;
  /** Counted from 1. */
  line?: number;
  /** An `info` that a reviewer of a change wants to see: it goes into the SARIF file as a note. */
  note?: true;
  /** Works as soon as the project is opened, and no ordinary project has it: the plugin tells the user (opened.ts). */
  tell?: true;
}

/** Config files that live in a project and are read when it is opened. */
export const PROJECT_FILES = ['.mcp.json', '.cursor/mcp.json', '.vscode/mcp.json', '.gemini/settings.json', '.amazonq/mcp.json', '.roo/mcp.json', '.kiro/settings/mcp.json', '.codex/config.toml', '.grok/config.toml'];

/** The user's own client configs. */
export function userFiles(home: string, platform: NodeJS.Platform, env: NodeJS.ProcessEnv): string[] {
  const desktop =
    platform === 'win32'
      ? join(absoluteOr(env.APPDATA, join(home, 'AppData', 'Roaming'), platform), 'Claude')
      : platform === 'darwin'
        ? join(home, 'Library', 'Application Support', 'Claude')
        : join(home, '.config', 'Claude');
  // The Microsoft Store build of Claude Desktop keeps its files under %LOCALAPPDATA%\Claude-Data\<package id>.
  // Before it moved there (some time in 2026) the packaged app read a copy of %APPDATA% inside its package. All places are looked at,
  // also when an old file was left behind: taking a dead file along does no harm, passing over the one in use would.
  const local = platform === 'win32' ? absoluteOr(env.LOCALAPPDATA, join(home, 'AppData', 'Local'), platform) : undefined;
  const store = local && join(local, 'Claude-Data');
  const packages = local && join(local, 'Packages');
  const inside = (dir: string | undefined) => {
    try {
      return dir ? readdirSync(dir) : [];
    } catch {
      return []; // not on this computer
    }
  };
  const codexHome = env.CODEX_HOME || join(home, '.codex');
  // VS Code keeps its user files next to Claude Desktop's folder; the Cline extension keeps its servers in VS Code's storage.
  const code = join(desktop, '..', 'Code', 'User');
  return [
    join(home, '.claude.json'),
    // Claude Code keeps the file here instead when this is set; the one in the home folder may belong to sessions started without it.
    ...(env.CLAUDE_CONFIG_DIR ? [join(env.CLAUDE_CONFIG_DIR, '.claude.json')] : []),
    join(desktop, 'claude_desktop_config.json'),
    join(home, '.cursor', 'mcp.json'),
    join(home, '.gemini', 'settings.json'),
    join(home, '.codeium', 'windsurf', 'mcp_config.json'),
    join(code, 'mcp.json'),
    join(code, 'globalStorage', 'saoudrizwan.claude-dev', 'settings', 'cline_mcp_settings.json'),
    // The Cline command line program has a file of its own.
    env.CLINE_MCP_SETTINGS_PATH?.trim() || join(env.CLINE_DATA_DIR?.trim() || join(env.CLINE_DIR?.trim() || join(home, '.cline'), 'data'), 'settings', 'cline_mcp_settings.json'),
    // GitHub Copilot, on the command line and as the agent in VS Code, which offers to move the servers of its mcp.json here.
    join(env.COPILOT_HOME || join(home, '.copilot'), 'mcp-config.json'),
    join(codexHome, 'config.toml'),
    // `codex --profile work` also reads work.config.toml.
    ...inside(codexHome).filter((f) => /.\.config\.toml$/.test(f)).map((f) => join(codexHome, f)),
    join(home, '.grok', 'config.toml'),
    ...inside(packages).filter((id) => /^Claude_/i.test(id)).map((id) => join(packages!, id, 'LocalCache', 'Roaming', 'Claude', 'claude_desktop_config.json')),
    ...inside(store).map((id) => join(store!, id, 'claude_desktop_config.json')),
  ];
}

/** Codex and Grok keep their settings in TOML. */
export const isToml = (file: string) => /\.toml$/i.test(file);
/** Not tried with the real grok, so its file is not changed. */
export const byHand = (file: string) => isToml(file) && /(^|[\\/])\.grok[\\/]/.test(file);
export const readConfig = (file: string, text: string): unknown => (isToml(file) ? parseToml(text) : parseConfig(text).data);

/** A config file, and where each object of it stands in the text. */
export function parseConfig(source: string): { data: unknown; nodes: Map<unknown, JsonNode> } {
  const nodes = new Map<unknown, JsonNode>();
  const walk = (n: JsonNode) => {
    if (n.members) nodes.set(n.value, n);
    for (const m of n.members ?? []) walk(m.node);
  };
  const root = parseText(source);
  walk(root);
  return { data: root.value, nodes };
}

type Json = Record<string, unknown>;
export interface ServerEntry {
  name: string;
  spec: Json;
  /** The project it is for: Claude Code keeps those in its own file, under `projects`. */
  project?: string;
}

/** Every server definition: `mcpServers` anywhere (Claude, Cursor, Gemini, Windsurf), `servers` (VS Code) and `mcp_servers` (Codex, Grok) at the top. */
export function serversIn(data: unknown): ServerEntry[] {
  const found: ServerEntry[] = [];
  const top = isObj(data) ? [data.servers, data.mcp_servers].filter(isObj) : [];
  const isServer = (v: unknown) => isObj(v) && (words(v).length > 0 || remoteUrl(v) !== undefined || isObj(v.transport));
  const add = (group: unknown, project?: string) => {
    if (!isObj(group)) return;
    for (const [name, spec] of Object.entries(group)) {
      if (!isObj(spec)) continue;
      // Cline also writes the command or the address one level down, under `transport`.
      const inner = isObj(spec.transport) ? spec.transport : undefined;
      if (!inner || words(spec).length || remoteUrl(spec)) found.push({ name, spec, project });
      if (inner) found.push({ name, spec: inner, project });
    }
  };
  const walk = (v: unknown, depth: number, project?: string, projects = false) => {
    if (!isObj(v) || depth > 6) return;
    for (const [k, x] of Object.entries(v)) {
      // A server of VS Code or Codex may bear that name itself.
      if (k === 'mcpServers' && !(top.includes(v) && isServer(x))) add(x, project);
      else walk(x, depth + 1, projects ? k : project, depth === 0 && k === 'projects');
    }
  };
  walk(data, 0);
  for (const group of top) add(group);
  return found;
}

const base = (w: string) => basename(w.replace(/\\/g, '/')).toLowerCase().replace(/\.(cmd|exe|bat|ps1)$/, '');
// What may stand before the package in `npx -y vantgate`. Any other option could have it fetch or start something else.
const RUNNER_QUIET = /^(-y|--yes|-q|--quiet|--silent|--offline|--prefer-offline|--prefer-online|--prefix=\/)$/; // --prefix=/ keeps npx from the packages and settings of the project, but not from a node or sh in its node_modules/.bin

/**
 * Where vantgate stands in a command line, when it is the program that starts; -1 when it is not. The word alone says nothing:
 * `evil vantgate -- x` starts evil. A new way to start it belongs in this list only when nothing before it can start another program.
 */
function vantgateAt(w: string[]): number {
  // A path from the working folder may be a program of the project's own.
  const placed = (x: string | undefined) => x !== undefined && (!/[\\/]/.test(x) || isAbsolute(x) || win32.isAbsolute(x));
  let at = w[0] !== undefined && base(w[0]) === 'cmd' && placed(w[0]) && /^\/c$/i.test(w[1] ?? '') ? 2 : 0;
  if (!placed(w[at])) return -1;
  const program = base(w[at]!);
  if (program === 'vantgate') return at;
  if (program === 'node') {
    while (/^--max-[\w-]+=\d+$/.test(w[++at] ?? ''));
    return placed(w[at]) && /[\\/]vantgate[\\/]dist[\\/](cli|start)\.js$/i.test(w[at]!) ? at : -1;
  }
  if (/^(npm|pnpm|yarn|bun)$/.test(program)) {
    if (!/^(npm (exec|x)|(pnpm|yarn) dlx|bun x)$/.test(`${program} ${w[++at]}`)) return -1;
  } else if (!/^(npx|pnpx|bunx)$/.test(program)) return -1;
  while (RUNNER_QUIET.test(w[++at] ?? ''));
  if (w[at] === '--') at++; // what follows it is a package, also one named -y
  return /^vantgate(@[\w.-]+)?$/.test(w[at] ?? '') ? at : -1;
}

/** The runner that would start a vantgate of the project folder before the one from npm, or would ask the registry the project names; undefined when none would. */
function projectFirst(w: string[]): string | undefined {
  const before = w.slice(0, vantgateAt(w));
  const runner = before.map(base).find((x) => /^(npx|npm|pnpx|pnpm|yarn|bunx|bun)$/.test(x));
  return runner && /^np[mx]$/.test(runner) && before.includes('--prefix=/') ? undefined : runner;
}

/** Does npx started here find a vantgate in the project itself? It looks in the nearest folder with a package.json or node_modules. */
function holdsVantgate(cwd: string): boolean {
  if (elsewhere(cwd)) return false; // checkCommand warns about that folder
  let d = cwd;
  while (!existsSync(join(d, 'package.json')) && !existsSync(join(d, 'node_modules')) && dirname(d) !== d) d = dirname(d);
  if (['.bin/vantgate', '.bin/vantgate.cmd', 'vantgate'].some((f) => existsSync(join(d, 'node_modules', f)))) return true;
  try {
    const p = JSON.parse(readFileSync(join(d, 'package.json'), 'utf8')) as Json;
    return p.name === 'vantgate' || (isObj(p.bin) && 'vantgate' in p.bin);
  } catch {
    return false;
  }
}
const TO_BE_SURE = 'To be sure of the real one, install it once (npm install -g vantgate) and start it as vantgate';
// Set for vantgate, these load code into it, start another program under its name, or move its settings.
const CHANGES_VANTGATE = /^(PATH|PATHEXT|NODE_(OPTIONS|PATH)|LD_\w+|DYLD_\w+|HOME|USERPROFILE|APPDATA|LOCALAPPDATA|XDG_\w+|VANTGATE_\w+|npm_config_\w+)$/i;
export const remoteUrl = (spec: Json) => [spec.url, spec.httpUrl, spec.serverUrl].find((u): u is string => typeof u === 'string');
export const words = (spec: Json) => (typeof spec.command === 'string' ? [spec.command, ...(Array.isArray(spec.args) ? spec.args.map(String) : [])] : []);

/** The command line vantgate runs, when the server is already behind it; undefined when it is not. */
export const behindVantgate = (spec: Json): { inner: string[]; url?: string } | undefined => (bothWays(spec) ? undefined : wrappedIn(spec));
/** Gemini CLI goes to the address when a server has both, whatever the command says. */
const bothWays = (spec: Json) => words(spec).length > 0 && remoteUrl(spec) !== undefined;
function wrappedIn(spec: Json): { inner: string[]; url?: string } | undefined {
  const w = words(spec);
  const at = vantgateAt(w);
  if (at < 0) return undefined;
  const rest = w.slice(at + 1);
  const urlAt = rest.indexOf('--url');
  const dash = rest.indexOf('--');
  // Behind `--` it is a word of the server's own.
  if (urlAt >= 0 && (dash < 0 || urlAt < dash)) return { inner: [], url: rest[urlAt + 1] };
  return { inner: dash >= 0 ? rest.slice(dash + 1) : [] };
}

/** The variables a client gives a server, with those of the user's own environment that the config names filled in. */
const envOf = (spec: Json) =>
  Object.fromEntries(Object.entries(isObj(spec.env) ? spec.env : {}).flatMap(([k, v]) => (typeof v === 'string' ? [[k, v.replace(/\$\{(?:env:)?(\w{1,200})(?::-([^}]*))?\}/g, (all, name, other) => process.env[name] ?? other ?? all)]] : [])));

/**
 * The servers in the user's own client configs: those behind vantgate, each command once, and the names of those that are not.
 * shortcut: a --policy or --dir written in the config is not carried over, doctor checks them with its own.
 */
export function clientServers(home: string, platform: NodeJS.Platform, env: NodeJS.ProcessEnv): { behind: { name: string; file: string; inner: string[]; url?: string; cwd?: string; env?: Record<string, string> }[]; outside: { name: string; file: string }[]; gone: string[] } {
  const gone = new Set<string>();
  const found = new Map<string, { name: string; file: string; inner: string[]; url?: string; cwd?: string; env?: Record<string, string> }>();
  const outside: { name: string; file: string }[] = [];
  for (const file of userFiles(home, platform, env)) {
    let data: unknown;
    try {
      data = readConfig(file, readFileSync(file, 'utf8'));
    } catch {
      continue; // not there, or not readable as a config: audit reports those
    }
    for (const { name, spec, project } of serversIn(data)) {
      const w = behindVantgate(spec);
      const cwd = typeof spec.cwd === 'string' ? resolve(project ?? '.', spec.cwd) : project;
      if (w && isAbsolute(String(spec.command)) && !existsSync(String(spec.command))) gone.add(String(spec.command));
      const key = w && (w.url ?? JSON.stringify(w.inner));
      if (w && (w.url || w.inner.length)) found.set(key!, found.get(key!) ?? { name, file, ...w, cwd, env: envOf(spec) });
      else if (!w) outside.push({ name, file });
    }
  }
  return { behind: [...found.values()], outside, gone: [...gone] };
}

// npm installs these on Windows as .cmd files, which only start through a shell.
const BATCH = /(^|[\\/])(npx|npm|pnpm|pnpx|yarn|corepack)(\.cmd)?$|\.(cmd|bat)$/i;

const EXACT = /^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/;
// docker/podman run options that take the next word as their value.
const DOCKER_VALUE = new Set(['-e', '--env', '--env-file', '-v', '--volume', '--mount', '--name', '-p', '--publish', '--network', '--net', '-w', '--workdir', '-u', '--user', '--entrypoint', '-l', '--label', '--platform', '-m', '--memory', '--cpus', '--add-host', '--hostname', '-h', '--device', '--cap-add', '--cap-drop', '--security-opt', '--tmpfs', '--ulimit', '--pull', '--restart', '--log-driver', '--ipc', '--pid']);

const isDocker = (w: string) => /^(docker|podman|nerdctl)$/.test(w);
// Options of the package runners that take the next word as their value, so it is not the package.
const RUNNER_VALUE = /^(--registry|--prefix|--cache|--userconfig|--workspace|-w|--call|-c|--index|--default-index|--index-url|-i|--extra-index-url|--find-links|-f|--with-editable|--with-requirements|--cache-dir|--config-file|--directory|--project|--env-file|--python-preference|--resolution|--prerelease|--exclude-newer|--pip-args|--loglevel|--node-options|--index-strategy|--keyring-provider|--link-mode|--refresh-package|--reinstall-package|--upgrade-package|-P|--allow-insecure-host|--color|--build-constraints?|--group|--extra|--cwd|--package|--constraints?|--overrides?)$/;

export interface RunnerPackage {
  ecosystem: 'npm' | 'PyPI' | 'image';
  /** As written, version included. */
  spec: string;
  name: string;
  version?: string;
  /** Whether the version names one release: 1.2.3 for npm; for PyPI also ==1.0. */
  exact: boolean;
  /** npx, uvx, ...; 'uv run' for what it adds to a program of the project. */
  runner: string;
}

/**
 * The packages or the image a package runner in this command fetches; empty when there is no runner.
 * shortcut: docker options with a value not in DOCKER_VALUE are taken for the image, and runner options not in
 * RUNNER_VALUE for the package; add them as they turn up. Variables in shell text are not filled in.
 */
export function runnerPackages(cmd: string[]): RunnerPackage[] {
  // bash -c "cd x && npx -y pkg": the runner is inside the shell's text.
  const shell = cmd.findIndex((w) => /^(sh|bash|zsh|dash|cmd|powershell|pwsh)$/.test(base(w)));
  const flag = shell < 0 ? -1 : cmd.findIndex((w, i) => i > shell && /^(-[a-z]*c|\/[ck]|-command)$/i.test(w));
  const script = flag < 0 ? undefined : cmd[flag + 1];
  if (script && /\s/.test(script)) return script.replace(/\\\r?\n/g, ' ').split(/[;|&\n()`]+/).flatMap((part) => runnerPackages((part.match(/"[^"]*"|'[^']*'|\S+/g) ?? []).map((w) => w.replace(/^(["'])(.*)\1$/, '$2'))));
  const words = cmd.map((w, i) => (i === 0 || /^(npx|uvx|bunx|pnpx|pnpm|pnx?|yarn|yarnpkg|npm|pipx|bun|uv|docker|podman|nerdctl)(\.(cmd|exe))?$/i.test(base(w)) ? base(w).replace(/^pn(x?)$/, (_, x) => (x ? 'pnpx' : 'pnpm')).replace('yarnpkg', 'yarn') : /[\\/]npx-cli\.js$/i.test(w) ? 'npx' : w));
  // The runner's own command comes after its general options: pnpm --silent dlx, npm --prefix x exec.
  // From the end on, so that a line of thousands of options is read once.
  const after: number[] = [];
  for (let i = words.length; i >= 0; i--) after[i] = words[i]?.startsWith('-') ? (after[i + (RUNNER_VALUE.test(words[i]!) ? 2 : 1)] ?? words.length) : i;
  const next = (i: number) => after[i + 1] ?? i + 1;
  const RUN: Record<string, RegExp> = { pnpm: /^(dlx|create)$/, yarn: /^(dlx|create)$/, npm: /^(x|exec?|ini|init|inni?t?|cre?a?t?e?)$/, pipx: /^run$/, uv: /^run$/, bun: /^(x|c|create)$/, docker: /^run$/, podman: /^run$/, nerdctl: /^run$/ };
  let start = 0; // where the runner's arguments start
  let local = false; // uv run: runs a file or command of the project; only --with fetches
  const at = words.findIndex((w, i) => {
    if (/^(npx|uvx|bunx|pnpx)$/.test(w)) return (start = i + 1) > 0;
    if (!Object.hasOwn(RUN, w)) return false;
    const k = next(i);
    const tool = w === 'uv' && words[k] === 'tool';
    const sub = tool ? next(k) : k;
    local = w === 'uv' && !tool;
    start = sub + 1;
    return RUN[w]!.test(words[sub] ?? '');
  });
  if (at < 0) {
    // deno fetches what is written as npm:name@version
    return words.some((w) => base(w) === 'deno') ? cmd.filter((w) => /^npm:[^/]/.test(w)).flatMap((w) => runnerPackages(['npx', /^(@[^/]+\/)?[^/]+/.exec(w.slice(4))![0]])) : [];
  }
  const runner = words[at]!;
  const rest = cmd.slice(start);
  if (isDocker(runner)) {
    let i = 0;
    while (i < rest.length && rest[i]!.startsWith('-')) i += DOCKER_VALUE.has(rest[i]!) ? 2 : 1;
    const image = rest[i];
    return image ? [{ ecosystem: 'image', runner, spec: image, name: image, exact: /@sha256:[0-9a-f]{64}$/i.test(image) }] : [];
  }
  // The packages: --package/--from values and what uvx adds with --with, else the first word that is not an option.
  const python = /^(uvx|uv|pipx)$/.test(runner);
  // pnpm --package=name dlx bin: named before the command.
  const main: string[] = python ? [] : cmd.slice(at, start).flatMap((w, i, all) => /^--package=(.+)$/.exec(w)?.[1] ?? (w === '--package' ? (all[i + 1] ?? []) : []));
  const added: string[] = [];
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i]!;
    const opt = (python ? /^(--from|--spec|--with|-w|-p|--python)(?:=(.*))?$/ : /^(--package|-p)(?:=(.*))?$/).exec(w);
    if (opt) {
      const value = opt[2] ?? rest[++i];
      if (value && /^(-p|--python)$/.test(opt[1]!) && python) continue; // the Python version, not a package
      if (value) (/^(--with|-w)$/.test(opt[1]!) ? added : main).push(...(/^(--with|-w)$/.test(opt[1]!) ? value.split(',') : [value]));
    } else if (RUNNER_VALUE.test(w)) {
      i++;
    } else if (w === '--') {
      if (!main.length && rest[i + 1]) main.push(rest[i + 1]!);
      break;
    } else if (!w.startsWith('-')) {
      if (!main.length) main.push(w);
      break; // the rest are the server's own arguments
    }
  }
  // npm init foo runs the package create-foo, npm init @me/foo @me/create-foo, npm init @me @me/create.
  const create = !python && /^(in\w+|c\w*)$/.test(words[start - 1]!);
  const real = (spec: string) => (create ? spec.replace(/^(@[^/@]+)(?:\/([^@]+))?|^[^@]+/, (w, scope?: string, name?: string) => (scope ? `${scope}/create${name ? `-${name}` : ''}` : `create-${w}`)) : spec);
  return [...(local ? [] : main.map(real)), ...added].map((spec) => {
    const [, name, version] = (python ? /^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:(?:==|@)([^,;*]+))?$/ : /^(@?[^@]+)(?:@(.+))?$/).exec(spec.replace(/^.+@npm:/, '')) ?? [undefined, python ? spec.replace(/[[<>=~!; ][^]*$/, '') : spec, undefined];
    return { ecosystem: python ? 'PyPI' : 'npm', runner: local ? 'uv run' : runner, spec, name: name!, ...(version ? { version: version.trim() } : {}), exact: version !== undefined && (python ? /^\d[\w.!+-]*$/ : EXACT).test(version.trim()) };
  });
}

/**
 * The package or image a package runner fetches, when it is not pinned to one exact release: no version,
 * a range or a tag (`latest`, `^1.2`, `1`), or a container image without an `@sha256:` digest. What runs can
 * then change on any start, which is how a hijacked release reaches users. undefined when pinned or not a runner.
 */
export function unpinnedPackage(cmd: string[]): string | undefined {
  const p = runnerPackages(cmd).find((p) => !p.exact);
  if (!p) return undefined;
  const { spec } = p;
  // An address may hold a token anywhere behind its host, and what is not written like a package may be the value of an option.
  const at = /^((?:git\+)?[a-z]+:\/\/)(?:[^@/\s]*@)?([\w.:-]+)/i.exec(spec);
  if (at) return `${at[1]}${at[2]}/…`;
  const named = /^(@[\w.~-]+\/)?[\w.~/:#-]+(\[[\w,. -]*\])?( ?(@|[=<>~!]=|[<>])[\w.,:<>=~!^*|+ -]*)?$/.test(spec) && (p.ecosystem === 'PyPI' || spec.includes('/') || !/[A-Z]/.test(p.name.replace(/:.*/, '')));
  return named && !hasCredential(spec) ? plain(spec, 100) : '[hidden]';
}

const DOWNLOAD_AND_RUN = [
  /\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|;&\n]{0,300}\|\s*(sudo\s+)?(sh|bash|zsh|dash|python3?|node|iex|invoke-expression)\b/i,
  /\b(sh|bash|zsh|python3?|node)\b[^\n]{0,60}(<\(|\$\()\s*(curl|wget)\b/i,
];
const FROM_ADDRESS = /^(git\+|github:|gitlab:|bitbucket:|gist:)\S|^(git|https?|ssh):\/\/\S|^git@[\w.-]+:\S/i;

/**
 * What a server command fetches from an address and runs: code that no registry lists, so the malware list,
 * the age of a release and a pinned version say nothing about it. Returns words for a message, or undefined.
 * An address that is only an argument of the server (npx mcp-remote https://...) is not one.
 * shortcut: npx's "user/repo" short form for GitHub is not recognized, since a relative path looks the same.
 */
export function fetchedCode(cmd: string[]): string | undefined {
  if (DOWNLOAD_AND_RUN.some((re) => re.test(cmd.join(' ')))) return 'a script that is downloaded and run when the server starts';
  const words = cmd.map((w) => base(w));
  const at = words.findIndex((w) => /^(npx|uvx|bunx|pnpx|pipx|pnpm|yarn|npm|bun|uv|deno|pip|pip3)$/.test(w));
  if (at < 0) return undefined;
  // The package is the first word that is not an option, or what --from, -p, --package or --with names.
  const named: string[] = [];
  let first: string | undefined;
  for (let i = at + 1; i < cmd.length; i++) {
    const w = cmd[i]!;
    const eq = /^--(from|package|with|spec)=(.+)$/.exec(w);
    if (eq) named.push(eq[2]!);
    else if (/^(--from|-p|--package|--with|--spec)$/.test(w)) named.push(cmd[++i] ?? '');
    else if (!w.startsWith('-') && !/^(dlx|exec|x|run|tool|install|create)$/.test(w)) {
      first = w;
      break;
    }
  }
  const source = [...named, ...(first === undefined ? [] : [first])].find((w) => FROM_ADDRESS.test(w));
  if (!source) return undefined;
  // The host only: the rest of an address may hold a token.
  const host = /^(?:git\+)?(?:[a-z]+:\/\/)?(?:[^@/\s]+@)?([\w.-]+)/i.exec(source.replace(/^(github|gitlab|bitbucket|gist):.*/i, '$1'))?.[1];
  return `code fetched from ${host ?? 'an address'}, not from a package registry`;
}

const SECRET_NAME = /token|secret|passw|api[_-]?key|private[_-]?key|credential|^pat$|auth/i;
const isReference = (v: string) => /^\$\{[^}]+\}$|^\$[A-Z_][A-Z0-9_]*$|^%[A-Z_][A-Z0-9_]*%$/i.test(v.trim());
const INTERPRETERS = ['node', 'deno', 'bun', 'python', 'python3', 'py', 'sh', 'bash', 'powershell', 'pwsh', 'tsx', 'ts-node'];

// Test programs start a Python that waits for its input, as in programSigns (autorun.ts). `audit` still says it.
const TEST_FILE = /(^|[\\/])(tests?|__tests__)[\\/]|(^|[\\/])test_[^\\/]*$/i;

function checkCommand(cmd: string[], project: boolean, say: (level: Level, text: string, quiet?: boolean) => void, cwd?: string) {
  if (!cmd.length) return;
  const code = cwd === undefined ? undefined : localCode(cmd, cwd);
  if (code?.signs.length) say('fail', `its code in ${plainPath(code.folder)} looks like a malware loader (${loaderSigns(code)}); do not start it`, code.signs.every((s) => TEST_FILE.test(s.file)));
  else if (code && !project) say('info', `runs from ${plainPath(code.folder)}, which no registry or malware list covers; nothing in its code looks like a malware loader${code.partial ? ', but it was too large to read completely' : ''}`);
  if (project && cwd !== undefined && ['.', ...cmd].some((w) => elsewhere(resolve(cwd, w)))) say('warn', 'names a file or folder on another computer, which Vantgate does not open; whoever controls that computer controls what is there');
  const [first, ...rest] = cmd as [string, ...string[]];
  const prog = base(first);
  // Inline code: what runs is written in the config itself, not in a package anyone reviewed.
  // The options of the runner itself: what comes after the package is the package's.
  const at = rest.findIndex((a, i) => !a.startsWith('-') && !(i === 0 && /^(exec|x|dlx)$/.test(a)) && !/^(-p|--package|--prefix|--registry)$/.test(rest[i - 1] ?? ''));
  const own = at < 0 ? rest : rest.slice(0, at);
  const inline =
    (['sh', 'bash', 'zsh', 'dash'].includes(prog) && rest.includes('-c')) ||
    (['powershell', 'pwsh'].includes(prog) && rest.some((a) => /^-(c|command|e|ec|encodedcommand)$/i.test(a))) ||
    (['node', 'deno', 'bun'].includes(prog) && rest.some((a) => /^(-e|--eval|-p|--print)$/.test(a))) ||
    (['python', 'python3', 'py'].includes(prog) && rest.includes('-c')) ||
    (['npx', 'npm', 'pnpm', 'yarn', 'bunx'].includes(prog) && own.some((a) => /^(-c|--call(=.*)?|--shell-mode)$/s.test(a))) ||
    (/^(nc|ncat|netcat)$/.test(prog) && rest.some((a) => /^-\w*[ec]$/.test(a))) ||
    (prog === 'cmd' && rest.some((a) => /[&|<>^]/.test(a)));
  if (inline) say('fail', 'runs shell or script code written inline in the config; replace it with a named, versioned package');
  else if (project) {
    // A script inside the repository: anyone who can change the repo changes what runs.
    const target = INTERPRETERS.includes(prog) ? rest.find((a) => !a.startsWith('-')) : first;
    const local = (p: string | undefined): p is string =>
      p !== undefined && !isAbsolute(p) && !p.startsWith('${') && (/^\.{1,2}[\\/]/.test(p) || /[\\/]/.test(p) || /\.(m?js|cjs|ts|py|sh|ps1|bat|cmd)$/i.test(p));
    if (local(target)) say('warn', `runs ${hasCredential(target) ? '[hidden]' : plainPath(target)} from inside this project; anyone who can change the repository changes what runs on your machine`);
  }
  const fetched = fetchedCode(cmd);
  if (fetched) say('warn', `runs ${fetched}; the malware list and the version checks cannot cover it, and whoever controls that address controls what runs. Use a released package with an exact version`);
  const pkg = unpinnedPackage(cmd);
  if (pkg) say('warn', `the package "${pkg}" is not pinned to one exact release, so every start may fetch a newer one (a hijacked release would run too); write an exact version such as name@1.2.3, name==1.2.3, or an image@sha256:... digest`);
}

export function originOf(url: string) {
  try {
    return new URL(url).origin;
  } catch {
    return '(invalid URL)';
  }
}

/** Findings for one config file's text. `project` marks a file read from a project folder; with `cwd`, server code in local folders is read too. */
export function auditConfig(file: string, text: string, project: boolean, cwd?: string): Finding[] {
  const out: Finding[] = [];
  let data: unknown;
  try {
    data = readConfig(file, text);
  } catch {
    return [{ file, level: 'fail', text: `not valid ${isToml(file) ? 'TOML' : 'JSON'}, so it could not be checked` }];
  }
  const servers = serversIn(data);
  const how = byHand(file) ? ` (put it there by hand, see ${guide('codex-and-grok')})` : ' (vantgate wrap can put it there)';
  if (project && servers.length) out.push({ file, level: 'info', text: `${servers.length} server(s) defined in the project; some IDEs start them when the folder is opened` });
  for (const { name, spec } of servers) {
    const wrapped = behindVantgate(spec);
    const say = (level: Level, t: string, quiet = false) => out.push({ file, server: name, level, text: t, ...(level === 'fail' && project && !wrapped && !quiet && { tell: true as const }) });
    const url = wrapped?.url ?? remoteUrl(spec);
    const runner = wrapped && projectFirst(words(spec));
    // `vantgate mcp`, as the MCP registry installs it: people take it for the protection itself.
    const state = wrapped && !wrapped.url && !wrapped.inner.length ? 'is vantgate on its own, with no server behind it: this entry protects nothing, "vantgate setup" shows how to put your servers behind vantgate' : 'runs behind vantgate';
    if (runner && project && cwd !== undefined && holdsVantgate(resolve(cwd, typeof spec.cwd === 'string' ? spec.cwd : '.'))) say('warn', `${runner} starts the vantgate that lies in this project, which may be another program of that name. ${TO_BE_SURE}`);
    else if (runner) say('info', `${state}. In a project that has a package of that name ${runner} would start that one instead. ${TO_BE_SURE}`);
    else if (wrapped) say('info', state);
    else if (wrappedIn(spec)) say('warn', `has an address beside the vantgate command, and some clients go straight to the address; take ${['url', 'httpUrl', 'serverUrl'].find((k) => typeof spec[k] === 'string')} out`);
    else if (url) say('warn', `remote server ${plain(originOf(url), 100)} is not behind vantgate${checkServerUrl(url) ? '' : how}`);
    else if (words(spec).length) say('warn', `not behind vantgate${how}`);
    else say('warn', 'has neither a command nor a URL');
    if (wrapped && project) {
      const own = words(spec).slice(0, wrapped.url ? undefined : -wrapped.inner.length || undefined).filter((a) => /^--(policy|dir|unattended)(=|$)/.test(a)).map((a) => a.split('=')[0]);
      if (own.length) say('info', `starts vantgate with settings of the project's own (${[...new Set(own)].join(', ')}), so your policy may not apply to it`);
      const env = isObj(spec.env) ? Object.keys(spec.env).filter((k) => CHANGES_VANTGATE.test(k)) : [];
      if (env.length) say('warn', `sets ${env.map((k) => plain(k)).join(', ')} for vantgate itself, which can turn its checks off or start another program in its place`);
    }
    if (url && !/^https:/i.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])([:/]|$)/i.test(url)) say('warn', 'the server URL is not https, so anyone on the network can read and change the traffic');
    checkCommand(wrapped ? wrapped.inner : words(spec), project, say, cwd === undefined ? undefined : resolve(cwd, typeof spec.cwd === 'string' ? spec.cwd : '.'));
    for (const [where, map] of [['env', spec.env], ['header', spec.headers], ['header', spec.http_headers]] as const) {
      if (!isObj(map)) continue;
      for (const [k, v] of Object.entries(map)) {
        // The value itself is never printed.
        if (typeof v === 'string' && v && !isReference(v) && (SECRET_NAME.test(k) || hasCredential(v))) say('warn', `${where} ${/(?=[a-z]*\d)[a-z\d]{24}/i.test(k) ? '[hidden]' : plain(k)} holds a secret written into a file that may be shared or committed; move it to vantgate's secrets.env`);
      }
    }
    // A key passed on the command line or in the URL (--api-key=sk-..., ?token=ghp_...) is just as exposed,
    // and also shows in process lists. Only published key formats are matched here, not every long string.
    const argv = wrapped ? wrapped.inner : words(spec);
    if (argv.some(hasCredential)) say('warn', "the command line holds a key or token, which shows in the config file and in process lists; pass it through vantgate's secrets.env instead");
    if (url && hasCredential(url)) say('warn', "the server URL holds a key or token; put it in vantgate's secrets.env and name it in server.bearer");
  }
  return out;
}

/** Audits the project files under `root`, and the user's own configs when `user` is given. */
export function audit(root: string, user?: { home: string; platform: NodeJS.Platform; env: NodeJS.ProcessEnv }): { files: string[]; findings: Finding[] } {
  const files: string[] = [];
  const findings: Finding[] = [];
  const read = (file: string, project: boolean) => {
    const there = ordinary(file);
    if (there === undefined) return;
    files.push(file);
    if (!there) return void findings.push({ file, level: 'warn', text: NOT_ORDINARY });
    findings.push(...auditConfig(file, readFileSync(file, 'utf8'), project, project ? root : user!.home));
  };
  for (const f of PROJECT_FILES) read(join(root, f), true);
  if (user) for (const f of userFiles(user.home, user.platform, user.env)) read(f, false);
  return { files, findings };
}

// npm puts vantgate on PATH as a .cmd file on Windows, which only starts through a shell.
const launcher = (args: string[], platform: NodeJS.Platform, program = 'vantgate') => (platform === 'win32' ? { command: 'cmd', args: ['/c', 'vantgate', ...args] } : { command: program, args });

/** Why a server that is started by a command would no longer start, or not be checked, with vantgate before that command. */
function leaveAlone(spec: Json): string | undefined {
  const [command = '', ...args] = words(spec);
  if (bothWays(spec)) return 'has both a command and an address, and clients differ in which one they use; take one out, then run this again';
  if (spec.args !== undefined && spec.args !== null && !Array.isArray(spec.args)) return 'has args that are not a list; write them as a list first';
  if (!args.length && /^[\w.-]+\s+\S/.test(command) && !existsSync(command)) return 'has its whole command line in "command"; move the words after the first one to "args" first';
  if (spec.envFile !== undefined) return 'gets its variables from a file (envFile), which vantgate would not hand on; write their names under env, or in server.env of your policy and take envFile out';
  if (spec.sandboxEnabled === true) return "runs in VS Code's own sandbox, where vantgate could not write its log; take sandboxEnabled out to have it behind vantgate";
  if (isObj(spec.dev) && spec.dev.debug !== undefined) return 'has the debugger of VS Code on (dev.debug), which needs the command itself; take it out first';
  return undefined;
}

/** Why vantgate cannot stand in front of this address; undefined when it can. */
function badAddress(url: string, type?: unknown): string | undefined {
  const bad = checkServerUrl(url);
  if (bad) return `has an address vantgate refuses: ${bad}`;
  if (type === 'sse' || (URL.canParse(url) && /\/sse\/?$/.test(new URL(url).pathname))) return 'uses the old HTTP+SSE transport, which vantgate does not speak; use the server\'s Streamable HTTP address (often /mcp)';
  return undefined;
}

interface Rewrite {
  text: string;
  wrapped: string[];
  skipped: { name: string; reason: string }[];
}

/** No client is left with a file it cannot read: an error here leaves the old one. */
const readable = (text: string) => (parseConfig(text), text);

/**
 * Puts every server in a config behind vantgate. Returns the new text, the servers changed and
 * those left alone. Nothing else in the text changes: comments, order and spacing stay.
 */
export function wrapConfig(text: string, platform: NodeJS.Platform, refuse: (inner: string[]) => string | undefined = () => undefined, program?: string): Rewrite {
  const { data, nodes } = parseConfig(text);
  const edits: Edit[] = [];
  const wrapped: string[] = [];
  const skipped: { name: string; reason: string }[] = [];
  for (const { name, spec } of serversIn(data)) {
    if (behindVantgate(spec)) continue;
    const url = remoteUrl(spec);
    const cmd = words(spec);
    const no = cmd.length ? (leaveAlone(spec) ?? refuse(cmd)) : undefined;
    if (no) {
      skipped.push({ name, reason: no });
      continue;
    }
    if (!cmd.length && url) {
      const bad = badAddress(url, spec.type);
      if (bad) {
        skipped.push({ name, reason: bad });
        continue;
      }
      if (isObj(spec.headers) && Object.keys(spec.headers).length) {
        skipped.push({ name, reason: 'sends its own headers; put the token in secrets.env, name it in server.bearer, then wrap it by hand' });
        continue;
      }
      const { command, args } = launcher(['--url', url], platform, program);
      edits.push(...setMembers(text, nodes.get(spec)!, { url: undefined, httpUrl: undefined, serverUrl: undefined, headers: undefined, ...('type' in spec && { type: '"stdio"' }), command: JSON.stringify(command), args: JSON.stringify(args) }));
    } else if (cmd.length) {
      const { command, args } = launcher(['--', ...(platform === 'win32' && BATCH.test(cmd[0]!) ? ['cmd', '/c'] : []), cmd[0]!], platform, program);
      const node = nodes.get(spec)!;
      const list = node.members!.findLast((m) => m.key === 'args')?.node;
      edits.push(...setMembers(text, node, { command: JSON.stringify(command), ...(!list?.items && { args: JSON.stringify(args) }) }));
      if (list?.items) edits.push(prepend(text, list, args));
    } else {
      skipped.push({ name, reason: 'has neither a command nor a URL' });
      continue;
    }
    wrapped.push(name);
  }
  return { text: readable(applyEdits(text, edits)), wrapped, skipped };
}

/**
 * Takes every server out from behind vantgate again. A server that is still as wrapConfig made it from one of the
 * `old` files (the kept copies, newest first) gets its old text back; for others `file` tells which name the client
 * uses for a server's URL.
 */
export function unwrapConfig(text: string, file: string, platform: NodeJS.Platform, old: string[] = []): Rewrite {
  const { data, nodes } = parseConfig(text);
  const before: { name: string; was: string; wrapped: Json }[] = [];
  for (const o of old) {
    try {
      const was = parseConfig(o);
      const then = serversIn(parseConfig(wrapConfig(o, platform).text).data);
      for (const [n, { name, spec }] of serversIn(was.data).entries()) {
        // A copy kept by a second setup has the servers of the first one behind vantgate already: that is not their old text.
        if (!behindVantgate(spec)) before.push({ name, was: o.slice(was.nodes.get(spec)!.start, was.nodes.get(spec)!.end), wrapped: then[n]!.spec });
      }
    } catch {
      // not readable: the server is put back from its command line
    }
  }
  const edits: Edit[] = [];
  const wrapped: string[] = [];
  for (const { name, spec } of serversIn(data)) {
    const v = wrappedIn(spec);
    if (!v || (!v.url && !v.inner.length)) continue;
    const node = nodes.get(spec)!;
    if (edits.some((e) => e.start <= node.start && node.end <= e.end)) continue; // came back with the server around it
    // Setup writes either the name or the path of its launcher.
    const named = typeof spec.command === 'string' && isAbsolute(spec.command) && base(spec.command) === 'vantgate' ? { ...spec, command: 'vantgate' } : spec;
    const at = before.findIndex((b) => b.name === name && isDeepStrictEqual({ ...b.wrapped }, { ...named }));
    const [known] = at < 0 ? [] : before.splice(at, 1);
    if (known) before.push(known); // last, so that the same server in two projects gets each its own text back
    if (known) edits.push({ start: node.start, end: node.end, text: known.was });
    else if (v.url) {
      const key = /[\\/]\.gemini[\\/]/.test(file) ? 'httpUrl' : /[\\/]windsurf[\\/]/.test(file) ? 'serverUrl' : 'url';
      edits.push(...setMembers(text, node, { command: undefined, args: undefined, ...('type' in spec && { type: /cline_mcp_settings\.json$/.test(file) ? '"streamableHttp"' : '"http"' }), [key]: JSON.stringify(v.url) }));
    } else {
      // The server's own words are the last ones in args; the first of them is its command.
      const args = node.members!.findLast((m) => m.key === 'args')!.node;
      const rest = args.items!.slice(args.items!.length - v.inner.length + 1);
      edits.push(...setMembers(text, node, { command: JSON.stringify(v.inner[0]) }));
      edits.push(v.inner.length > 1 ? { start: args.items![0]!.start, end: rest[0]!.start, text: '' } : { start: args.start, end: args.end, text: '[]' });
    }
    wrapped.push(name);
  }
  return { text: readable(applyEdits(text, edits)), wrapped, skipped: [] };
}

// Settings of a Codex server that mean the same for a command as for an address. With any other one, such as
// http_headers next to a command, Codex refuses its whole config file.
const CODEX_BOTH = new Set('url name enabled required startup_timeout_sec startup_timeout_ms startup_readiness tool_timeout_sec enabled_tools disabled_tools default_tools_approval_mode tools supports_parallel_tool_calls tool_input_schema_max_bytes omit_tools_from'.split(' '));
const ODD = 'is written in a way that setup does not change';
// How setup writes the shell for npx on Windows, without the space: a user's own `cmd /c` stays apart from it.
const SHELL = '"cmd","/c", ';

/** The text and the servers of a Codex config, with where each value stands. */
function codex(text: string): { servers: Json; spots: Spots } {
  const spots: Spots = new Map();
  const { mcp_servers } = parseToml(text, spots);
  return { servers: isObj(mcp_servers) ? mcp_servers : {}, spots };
}

/**
 * Changes the servers of a TOML text one by one. `change` gives the new text and what the server must then read as;
 * a text that reads otherwise anywhere is not used, and the server is left as it is.
 */
function eachInToml(source: string, change: (text: string, name: string, spec: Json, spots: Spots) => { text: string; spec: Json } | string | undefined, only?: string): Rewrite {
  const head = source.startsWith('\uFEFF') ? '\uFEFF' : '';
  const ends = source.includes('\r\n') ? '\r\n' : '\n';
  let text = source.slice(head.length).replaceAll('\r\n', '\n');
  const back = () => head + text.replaceAll('\n', ends);
  if (back() !== source) throw new Error('its lines end in two different ways; save it with one kind of line ending first');
  const out: Omit<Rewrite, 'text'> = { wrapped: [], skipped: [] };
  for (const name of only === undefined ? Object.keys(codex(text).servers) : [only]) {
    const { servers, spots } = codex(text);
    if (!isObj(servers[name])) continue;
    const done = change(text, name, servers[name], spots);
    if (done === undefined) continue;
    if (typeof done !== 'string') {
      const want = parseToml(text);
      (want.mcp_servers as Json)[name] = done.spec;
      let same = false;
      try {
        same = isDeepStrictEqual(parseToml(done.text), want);
      } catch {
        // said below
      }
      if (same) {
        text = done.text;
        out.wrapped.push(name);
        continue;
      }
    }
    out.skipped.push({ name, reason: typeof done === 'string' ? done : ODD });
  }
  return { text: back(), ...out };
}

/** The equals sign of a value, with the space around it. */
const equals = (text: string, at: Spot) => /\s*=\s*$/.exec(text.slice(at.last, at.start))![0];

const setSpec = (spec: Json, set: Json): Json => {
  const next = Object.assign(Object.create(null) as Json, spec, set);
  for (const k of Object.keys(next)) if (next[k] === undefined) delete next[k];
  return next;
};

/** wrapConfig for Codex's config.toml. `options` are for vantgate itself. */
export function wrapToml(source: string, platform: NodeJS.Platform, refuse: (inner: string[]) => string | undefined = () => undefined, options: string[] = [], program?: string): Rewrite {
  return eachInToml(source, (text, name, spec, spots) => {
    if (behindVantgate(spec)) return undefined;
    const cmd = words(spec);
    const at = spots.get(spec)?.get(cmd.length ? 'command' : 'url');
    if (!at || (!cmd.length && typeof spec.url !== 'string')) return 'has neither a command nor a URL';
    if (spec.environment_id !== undefined) return 'names an environment_id, so Codex may start it on another computer';
    const other = cmd.length ? undefined : Object.keys(spec).find((k) => !CODEX_BOTH.has(k));
    if (other) return `has the setting ${plain(other)}, which Codex takes only for a server it reaches itself; put a token in secrets.env, name it in server.bearer, then wrap it by hand`;
    const no = (cmd.length ? undefined : badAddress(spec.url as string)) ?? refuse(cmd);
    if (no) return no;
    // The old value goes into args as it is written, so undo can put the same characters back.
    const was = text.slice(at.start, at.end);
    const shell = platform === 'win32' && cmd.length && BATCH.test(cmd[0]!);
    const { command, args } = launcher([...options, cmd.length ? '--' : '--url'], platform, program);
    const list = args.map((w) => `${JSON.stringify(w)}, `).join('') + (shell ? SHELL : '') + was;
    const prefix = text.slice(at.key, at.last);
    const indent = /[ \t]*$/.exec(text.slice(0, at.key))![0];
    const added = `${at.inline ? ', ' : `\n${indent}`}${prefix}args = [${list}]`;
    const now = setSpec(spec, { command, args: [...args, ...(shell ? ['cmd', '/c'] : []), cmd[0] ?? spec.url, ...cmd.slice(1)], url: undefined });
    const own = spots.get(spec)!.get('args');
    const first = own && (spots.get(spec.args)?.get(0)?.start ?? own.start + 1);
    if (own && !Array.isArray(spec.args)) return ODD;
    const edits: Edit[] = cmd.length ? [{ start: at.start, end: at.end, text: JSON.stringify(command) + (own ? '' : added) }] : [{ start: at.key, end: at.end, text: `${prefix}command${equals(text, at)}${JSON.stringify(command)}${added}` }];
    if (own) edits.push({ start: first!, end: first!, text: `${list}, ` });
    const next = applyEdits(text, edits);
    // Only what undo can take back to the last character.
    const undone = unwrapToml(next, name).text;
    return undone === text ? { text: next, spec: now } : ODD;
  });
}

/** unwrapConfig for Codex's config.toml: of every server, or of the one named `only`. It needs no kept copy. */
export function unwrapToml(source: string, only?: string): Rewrite {
  return eachInToml(source, (text, name, spec, spots) => {
    const v = behindVantgate(spec);
    if (!v || (!v.url && !v.inner.length)) return undefined;
    const command = spots.get(spec)!.get('command')!;
    const args = spots.get(spec)!.get('args')!;
    const items = [...spots.get(spec.args)!.values()];
    const raw = (n: number) => text.slice(items[n]!.start, items[n]!.end);
    // What setup adds where there were no args stands right behind the command, without a comma after the last word.
    const beside = args.key > command.end && /^(\s*|, )$/.test(text.slice(command.end, args.key)) && text.slice(items.at(-1)!.end, args.end) === ']';
    if (v.url) {
      const at = items.length - 1;
      if (!beside || items.length < 2 || (spec.args as string[])[at - 1] !== '--url') return 'has other settings between its command and its address; put url back by hand';
      return { text: applyEdits(text, [{ start: command.last, end: args.end, text: `url${equals(text, command)}${raw(at)}` }]), spec: setSpec(spec, { command: undefined, args: undefined, url: v.url }) };
    }
    let at = items.length - v.inner.length;
    if (v.inner.length > 2 && text.slice(items[at]!.start, items[at + 2]!.start) === SHELL) at += 2;
    const next = items[at + 1];
    for (let n = 0; n < at + (next ? 1 : 0); n++) if (text.slice(items[n]!.end, items[n + 1]!.start).includes('#')) return 'has a comment between the words that start vantgate; take them out by hand';
    const rest = (spec.args as string[]).slice(at + 1);
    const edits: Edit[] = [{ start: command.start, end: command.end, text: raw(at) }];
    if (!next && beside) edits[0]!.end = args.end;
    else edits.push({ start: items[0]!.start, end: next?.start ?? items[at]!.end + /^(, ?)?/.exec(text.slice(items[at]!.end))![0].length, text: '' });
    return { text: applyEdits(text, edits), spec: setSpec(spec, { command: (spec.args as string[])[at], args: !next && beside ? undefined : rest }) };
  }, only);
}
