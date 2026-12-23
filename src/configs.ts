// `vantgate audit` and `vantgate wrap`: find the MCP servers that clients will start from config
// files, flag the risky ones, and rewrite the configs so every server runs behind vantgate.
// A project's own config matters most: several IDEs start the servers it names as soon as the
// folder is opened, so a cloned repository can run code on the developer's machine.

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { basename, isAbsolute, join, resolve } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { checkServerUrl } from './http.ts';
import { applyEdits, type Edit, type JsonNode, parseText, prepend, setMembers } from './jsontext.ts';
import { loaderSigns, localCode } from './localcode.ts';
import { hasCredential } from './privacy.ts';
import { parseToml } from './toml.ts';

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
}

/** Config files that live in a project and are read when it is opened. */
export const PROJECT_FILES = ['.mcp.json', '.cursor/mcp.json', '.vscode/mcp.json', '.gemini/settings.json', '.amazonq/mcp.json', '.roo/mcp.json', '.kiro/settings/mcp.json', '.codex/config.toml', '.grok/config.toml'];

/** The user's own client configs. */
export function userFiles(home: string, platform: NodeJS.Platform, env: NodeJS.ProcessEnv): string[] {
  const desktop =
    platform === 'win32'
      ? join(env.APPDATA ?? join(home, 'AppData', 'Roaming'), 'Claude')
      : platform === 'darwin'
        ? join(home, 'Library', 'Application Support', 'Claude')
        : join(home, '.config', 'Claude');
  // The Microsoft Store build of Claude Desktop keeps its files under %LOCALAPPDATA%\Claude-Data\<package id>.
  const store = platform === 'win32' ? join(env.LOCALAPPDATA ?? join(home, 'AppData', 'Local'), 'Claude-Data') : undefined;
  let storeIds: string[] = [];
  try {
    if (store) storeIds = readdirSync(store);
  } catch {
    // no Store build on this computer
  }
  // VS Code keeps its user files next to Claude Desktop's folder; the Cline extension keeps its servers in VS Code's storage.
  const code = join(desktop, '..', 'Code', 'User');
  return [
    join(home, '.claude.json'),
    join(desktop, 'claude_desktop_config.json'),
    join(home, '.cursor', 'mcp.json'),
    join(home, '.gemini', 'settings.json'),
    join(home, '.codeium', 'windsurf', 'mcp_config.json'),
    join(code, 'mcp.json'),
    join(code, 'globalStorage', 'saoudrizwan.claude-dev', 'settings', 'cline_mcp_settings.json'),
    join(env.CODEX_HOME || join(home, '.codex'), 'config.toml'),
    join(home, '.grok', 'config.toml'),
    ...storeIds.map((id) => join(store!, id, 'claude_desktop_config.json')),
  ];
}

/** Codex and Grok keep their settings in TOML. */
export const isToml = (file: string) => /\.toml$/i.test(file);
const readConfig = (file: string, text: string): unknown => (isToml(file) ? parseToml(text) : parseConfig(text).data);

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
const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
export interface ServerEntry {
  name: string;
  spec: Json;
}

/** Every server definition: `mcpServers` anywhere (Claude, Cursor, Gemini, Windsurf), `servers` (VS Code) and `mcp_servers` (Codex, Grok) at the top. */
export function serversIn(data: unknown): ServerEntry[] {
  const found: ServerEntry[] = [];
  const add = (group: unknown) => {
    if (isObj(group)) for (const [name, spec] of Object.entries(group)) if (isObj(spec)) found.push({ name, spec });
  };
  const walk = (v: unknown, depth: number) => {
    if (!isObj(v) || depth > 6) return;
    for (const [k, x] of Object.entries(v)) {
      if (k === 'mcpServers') add(x);
      else walk(x, depth + 1);
    }
  };
  walk(data, 0);
  if (isObj(data)) for (const group of [data.servers, data.mcp_servers]) add(group);
  return found;
}

const base = (w: string) => basename(w.replace(/\\/g, '/')).toLowerCase().replace(/\.(cmd|exe|bat|ps1)$/, '');
const isVantgate = (w: string) => /^vantgate(@[\w.-]+)?$/.test(base(w)) || /vantgate[\\/]dist[\\/]cli\.js$/i.test(w);
const remoteUrl = (spec: Json) => [spec.url, spec.httpUrl, spec.serverUrl].find((u): u is string => typeof u === 'string');
const words = (spec: Json) => (typeof spec.command === 'string' ? [spec.command, ...(Array.isArray(spec.args) ? spec.args.map(String) : [])] : []);

/** The command line vantgate runs, when the server is already behind it; undefined when it is not. */
export function behindVantgate(spec: Json): { inner: string[]; url?: string } | undefined {
  const w = words(spec);
  const at = w.findIndex(isVantgate);
  if (at < 0 || at > 4) return undefined;
  const rest = w.slice(at + 1);
  const urlAt = rest.indexOf('--url');
  const dash = rest.indexOf('--');
  // Behind `--` it is a word of the server's own.
  if (urlAt >= 0 && (dash < 0 || urlAt < dash)) return { inner: [], url: rest[urlAt + 1] };
  return { inner: dash >= 0 ? rest.slice(dash + 1) : [] };
}

/**
 * The servers in the user's own client configs: those behind vantgate, each command once, and the names of those that are not.
 * shortcut: a --policy or --dir written in the config is not carried over, doctor checks them with its own.
 */
export function clientServers(home: string, platform: NodeJS.Platform, env: NodeJS.ProcessEnv): { behind: { name: string; file: string; inner: string[]; url?: string }[]; outside: { name: string; file: string }[] } {
  const found = new Map<string, { name: string; file: string; inner: string[]; url?: string }>();
  const outside: { name: string; file: string }[] = [];
  for (const file of userFiles(home, platform, env)) {
    let data: unknown;
    try {
      data = readConfig(file, readFileSync(file, 'utf8'));
    } catch {
      continue; // not there, or not readable as a config: audit reports those
    }
    for (const { name, spec } of serversIn(data)) {
      const w = behindVantgate(spec);
      const key = w && (w.url ?? JSON.stringify(w.inner));
      if (w && (w.url || w.inner.length)) found.set(key!, found.get(key!) ?? { name, file, ...w });
      else if (!w) outside.push({ name, file });
    }
  }
  return { behind: [...found.values()], outside };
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
    return image ? [{ ecosystem: 'image', spec: image, name: image, exact: /@sha256:[0-9a-f]{64}$/i.test(image) }] : [];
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
    const [, name, version] = (python ? /^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:(?:==|@)\s*([^,;*]+))?$/ : /^(@?[^@]+)(?:@(.+))?$/).exec(spec.replace(/^.+@npm:/, '')) ?? [undefined, python ? spec.replace(/[[<>=~!; ].*$/, '') : spec, undefined];
    return { ecosystem: python ? 'PyPI' : 'npm', spec, name: name!, ...(version ? { version: version.trim() } : {}), exact: version !== undefined && (python ? /^\d[\w.!+-]*$/ : EXACT).test(version.trim()) };
  });
}

/**
 * The package or image a package runner fetches, when it is not pinned to one exact release: no version,
 * a range or a tag (`latest`, `^1.2`, `1`), or a container image without an `@sha256:` digest. What runs can
 * then change on any start, which is how a hijacked release reaches users. undefined when pinned or not a runner.
 */
export function unpinnedPackage(cmd: string[]): string | undefined {
  return runnerPackages(cmd).find((p) => !p.exact)?.spec;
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

function checkCommand(cmd: string[], project: boolean, say: (level: Level, text: string) => void, cwd?: string) {
  if (!cmd.length) return;
  const code = cwd === undefined ? undefined : localCode(cmd, cwd);
  if (code?.signs.length) say('fail', `its code in ${code.folder} looks like a malware loader (${loaderSigns(code)}); do not start it`);
  else if (code && !project) say('info', `runs from ${code.folder}, which no registry or malware list covers; nothing in its code looks like a malware loader${code.partial ? ', but it was too large to read completely' : ''}`);
  const [first, ...rest] = cmd as [string, ...string[]];
  const prog = base(first);
  // Inline code: what runs is written in the config itself, not in a package anyone reviewed.
  const inline =
    (['sh', 'bash', 'zsh', 'dash'].includes(prog) && rest.includes('-c')) ||
    (['powershell', 'pwsh'].includes(prog) && rest.some((a) => /^-(c|command|e|ec|encodedcommand)$/i.test(a))) ||
    (['node', 'deno', 'bun'].includes(prog) && rest.some((a) => /^(-e|--eval|-p|--print)$/.test(a))) ||
    (['python', 'python3', 'py'].includes(prog) && rest.includes('-c')) ||
    (prog === 'cmd' && rest.some((a) => /[&|<>^]/.test(a)));
  if (inline) say('fail', 'runs shell or script code written inline in the config; replace it with a named, versioned package');
  else if (project) {
    // A script inside the repository: anyone who can change the repo changes what runs.
    const target = INTERPRETERS.includes(prog) ? rest.find((a) => !a.startsWith('-')) : first;
    const local = (p: string | undefined): p is string =>
      p !== undefined && !isAbsolute(p) && !p.startsWith('${') && (/^\.{1,2}[\\/]/.test(p) || /[\\/]/.test(p) || /\.(m?js|cjs|ts|py|sh|ps1|bat|cmd)$/i.test(p));
    if (local(target)) say('warn', `runs ${target} from inside this project; anyone who can change the repository changes what runs on your machine`);
  }
  const fetched = fetchedCode(cmd);
  if (fetched) say('warn', `runs ${fetched}; the malware list and the version checks cannot cover it, and whoever controls that address controls what runs. Use a released package with an exact version`);
  const pkg = unpinnedPackage(cmd);
  if (pkg) say('warn', `the package "${pkg}" is not pinned to one exact release, so every start may fetch a newer one (a hijacked release would run too); write an exact version such as name@1.2.3, name==1.2.3, or an image@sha256:... digest`);
}

function originOf(url: string) {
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
  const how = isToml(file) ? ` (put it there by hand, see ${guide('codex-and-grok')})` : ' (vantgate wrap can put it there)';
  if (project && servers.length) out.push({ file, level: 'info', text: `${servers.length} server(s) defined in the project; some IDEs start them when the folder is opened` });
  for (const { name, spec } of servers) {
    const say = (level: Level, t: string) => out.push({ file, server: name, level, text: t });
    const wrapped = behindVantgate(spec);
    const url = wrapped?.url ?? remoteUrl(spec);
    if (wrapped) say('info', 'runs behind vantgate');
    else if (url) say('warn', `remote server ${originOf(url)} is not behind vantgate${checkServerUrl(url) ? '' : how}`);
    else if (words(spec).length) say('warn', `not behind vantgate${how}`);
    else say('warn', 'has neither a command nor a URL');
    if (url && !/^https:/i.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])([:/]|$)/i.test(url)) say('warn', 'the server URL is not https, so anyone on the network can read and change the traffic');
    checkCommand(wrapped ? wrapped.inner : words(spec), project, say, cwd === undefined ? undefined : resolve(cwd, typeof spec.cwd === 'string' ? spec.cwd : '.'));
    for (const [where, map] of [['env', spec.env], ['header', spec.headers], ['header', spec.http_headers]] as const) {
      if (!isObj(map)) continue;
      for (const [k, v] of Object.entries(map)) {
        // The value itself is never printed.
        if (typeof v === 'string' && v && !isReference(v) && (SECRET_NAME.test(k) || hasCredential(v))) say('warn', `${where} ${k} holds a secret written into a file that may be shared or committed; move it to vantgate's secrets.env`);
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
    if (!existsSync(file)) return;
    files.push(file);
    findings.push(...auditConfig(file, readFileSync(file, 'utf8'), project, project ? root : user!.home));
  };
  for (const f of PROJECT_FILES) read(join(root, f), true);
  if (user) for (const f of userFiles(user.home, user.platform, user.env)) read(f, false);
  return { files, findings };
}

/**
 * Puts every server in a config behind vantgate. Returns the new text, the servers changed and
 * those left alone. Nothing else in the text changes: comments, order and spacing stay.
 */
export function wrapConfig(text: string, platform: NodeJS.Platform, refuse: (inner: string[]) => string | undefined = () => undefined): { text: string; wrapped: string[]; skipped: { name: string; reason: string }[] } {
  const { data, nodes } = parseConfig(text);
  const edits: Edit[] = [];
  const wrapped: string[] = [];
  const skipped: { name: string; reason: string }[] = [];
  // npm puts vantgate on PATH as a .cmd file on Windows, which only starts through a shell.
  const launcher = (args: string[]) => (platform === 'win32' ? { command: 'cmd', args: ['/c', 'vantgate', ...args] } : { command: 'vantgate', args });
  for (const { name, spec } of serversIn(data)) {
    if (behindVantgate(spec)) continue;
    const url = remoteUrl(spec);
    const cmd = words(spec);
    const no = cmd.length ? refuse(cmd) : undefined;
    if (no) {
      skipped.push({ name, reason: no });
      continue;
    }
    if (!cmd.length && url) {
      const bad = checkServerUrl(url);
      if (bad) {
        skipped.push({ name, reason: `has an address vantgate refuses: ${bad}` });
        continue;
      }
      if (spec.type === 'sse' || (URL.canParse(url) && /\/sse\/?$/.test(new URL(url).pathname))) {
        skipped.push({ name, reason: 'uses the old HTTP+SSE transport, which vantgate does not speak; use the server\'s Streamable HTTP address (often /mcp)' });
        continue;
      }
      if (isObj(spec.headers) && Object.keys(spec.headers).length) {
        skipped.push({ name, reason: 'sends its own headers; put the token in secrets.env, name it in server.bearer, then wrap it by hand' });
        continue;
      }
      const { command, args } = launcher(['--url', url]);
      edits.push(...setMembers(text, nodes.get(spec)!, { url: undefined, httpUrl: undefined, serverUrl: undefined, headers: undefined, ...('type' in spec && { type: '"stdio"' }), command: JSON.stringify(command), args: JSON.stringify(args) }));
    } else if (cmd.length) {
      const { command, args } = launcher(['--', ...(platform === 'win32' && BATCH.test(cmd[0]!) ? ['cmd', '/c'] : []), cmd[0]!]);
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
  return { text: applyEdits(text, edits), wrapped, skipped };
}

/**
 * Takes every server out from behind vantgate again. A server that is still as wrapConfig made it from one of the
 * `old` files (the kept copies, newest first) gets its old text back; for others `file` tells which name the client
 * uses for a server's URL.
 */
export function unwrapConfig(text: string, file: string, platform: NodeJS.Platform, old: string[] = []): { text: string; wrapped: string[]; skipped: { name: string; reason: string }[] } {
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
    const v = behindVantgate(spec);
    if (!v || (!v.url && !v.inner.length)) continue;
    const node = nodes.get(spec)!;
    const known = before.find((b) => b.name === name && isDeepStrictEqual(b.wrapped, spec));
    if (known) edits.push({ start: node.start, end: node.end, text: known.was });
    else if (v.url) {
      const key = /[\\/]\.gemini[\\/]/.test(file) ? 'httpUrl' : /[\\/]windsurf[\\/]/.test(file) ? 'serverUrl' : 'url';
      edits.push(...setMembers(text, node, { command: undefined, args: undefined, ...('type' in spec && { type: '"http"' }), [key]: JSON.stringify(v.url) }));
    } else {
      // The server's own words are the last ones in args; the first of them is its command.
      const args = node.members!.findLast((m) => m.key === 'args')!.node;
      const rest = args.items!.slice(args.items!.length - v.inner.length + 1);
      edits.push(...setMembers(text, node, { command: JSON.stringify(v.inner[0]) }));
      edits.push(v.inner.length > 1 ? { start: args.items![0]!.start, end: rest[0]!.start, text: '' } : { start: args.start, end: args.end, text: '[]' });
    }
    wrapped.push(name);
  }
  return { text: applyEdits(text, edits), wrapped, skipped: [] };
}
