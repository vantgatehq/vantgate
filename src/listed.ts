// The package names an install takes from a file: `npm install` reads package.json, `pip install -r` a requirements
// file, `uv sync` pyproject.toml. An AI tool that made a name up often writes it there first. Names in a lock file are
// left out: a registry has already answered for them.

import { createHash, randomUUID } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { basename, delimiter, dirname, isAbsolute, join, resolve } from 'node:path';
import { brotliDecompressSync } from 'node:zlib';
import { runnerPackages } from './configs.ts';
import { installsIn, lookUp, type Fact, type InstallCode, type Wanted } from './invented.ts';
import { netFetch } from './netproxy.ts';
import { homeDir, isInside, leadsTo, onceEach } from './paths.ts';
import { LIMIT_MS, within } from './within.ts';
import { npmProgram } from './packages.ts';
import { hasCredential } from './privacy.ts';
import { npmrc, settingsOf, waits, waitsSaid, YOUNG } from './young.ts';

/** Names looked up for one call. shortcut: a longer list without a lock file is checked up to here. */
export const MOST = 200;

type Read = (path: string) => string;
const LOCKS = { npm: ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock'], PyPI: ['uv.lock', 'poetry.lock', 'pdm.lock'], 'crates.io': ['Cargo.lock'] };
/** Only files that are lists of packages by their name: what is in them is sent to the registry. */
const isRequirements = (path: string) => {
  const [file = '', dir = ''] = path.split(/[\\/]/).slice(-2).reverse();
  return /^[\w.-]+\.(txt|in)$/i.test(file) && (/req|dep|constraint|package/i.test(file) || (/^[\w.-]+$/.test(dir) && /req|dep/i.test(dir)));
};

let notOpened = new Map<string, string>();
/** Whether a path may be opened: not one of another computer. What reads as empty for that reason is remembered for `opening`. */
export const near = (path: string) => {
  const away = leadsTo(path);
  if (away !== undefined) notOpened.set(path, `${away === path ? '' : `${basename(path)} leads to `}${(/^[\\/]{2}(?:[?.][\\/]UNC[\\/])?[^\\/]*/i.exec(away) ?? [away])[0].slice(0, 100)}: another computer, whose files Vantgate does not open`);
  return away === undefined;
};
/** A file that is there and gives no text must not pass for one that is not there. */
const unread = (path: string, e: unknown) => {
  if (!/^(ENOENT|ENOTDIR|ENAMETOOLONG|ERR_\w+)$/.test(String((e as NodeJS.ErrnoException).code))) notOpened.set(path, `${basename(path)}: Vantgate could not read it`);
};
/** What `work` gives, and the paths that it asked for and that were not opened or not read, each with the reason. */
export function opening<T>(work: () => T): [T, [path: string, why: string][]] {
  notOpened = new Map();
  return [onceEach(work), [...notOpened]];
}
/** The question about such paths, or about a call whose files could not be read. */
export const notRead = (paths: [path: string, why: string][]): InstallCode =>
  paths.length
    ? { key: createHash('sha256').update(JSON.stringify(paths.map(([p]) => p).sort())).digest('hex'), what: [...new Set(paths.map(([, why]) => why))].slice(0, 5) }
    : { key: `${UNREAD} ${randomUUID()}`, what: ['files that Vantgate could not read'] };
const UNREAD = 'unread';
/** The key of a question about files that were read in part: another one each time, but for the same call it is another question once `seen` is other than it was. */
export const partlyRead = (seen: string): string => `${UNREAD}:${createHash('sha256').update(seen).digest('hex')} ${randomUUID()}`;
/** One key for two questions that are asked as one. */
export const bothKeys = (keys: string[]): string =>
  keys.some((k) => k.startsWith(UNREAD)) ? partlyRead(keys.map((k) => k.split(' ')[0]).join()) : createHash('sha256').update(keys.join('')).digest('hex');
/** What tells two questions about such code apart. Files that could not be read have another key each time, so that no yes to them is kept: it is still one question. */
const askedKey = (code?: InstallCode): string | undefined => code?.key.split(' ')[0];

/** The path in a file: address, as pip reads one; file://host/x is a path on that host. */
export const fromUrl = (path: string) => (/^file:/i.test(path) ? decodeURIComponent(path.replace(/^file:(\/\/(localhost)?(?=\/))?/i, '').replace(/^\/(?=[A-Za-z]:)/, '')) : path);

const MAX_FILE = 32e6;
/** What is at a path, when it may be opened. */
const look = (path: string) => {
  if (!near(path)) return undefined;
  const st = statSync(path);
  if (!st.isFile() && !st.isDirectory()) notOpened.set(path, `${basename(path)}: not an ordinary file, so Vantgate did not read it`);
  return st;
};
/** The text of an ordinary file, or ''. */
export const fromDisk: Read = (path) => {
  try {
    const st = look(path);
    return st?.isFile() && st.size < MAX_FILE ? readFileSync(path, 'utf8').replace(/^\uFEFF/, '').replace(/\r(?!\n)/g, '\n') : '';
  } catch (e) {
    unread(path, e);
    return '';
  }
};

export const fileAt = (path: string): boolean => {
  try {
    return look(path)?.isFile() === true;
  } catch (e) {
    unread(path, e);
    return false;
  }
};

/** Where Python packages come from that are on PyPI, or are those of PyTorch, which are there too. */
export const PUBLIC_PYTHON = /^https:\/\/(pypi\.org|files\.pythonhosted\.org|download(-r2)?\.pytorch\.org)(\/|$)/;
/** The first address in a text that is not a public one; '' when none is written there, undefined when all are public. */
const elsewhereIn = (text: string, known: RegExp): string | undefined => {
  const all = text.match(/(?:[a-z][a-z+]*:\/\/|\.{0,2}\/)[^\s"',\]]+/gi) ?? [];
  return all.length ? all.find((u) => !known.test(u)) : '';
};
/** A settings file that names a registry of its own, with its address; `path` undefined: the user's own setting, not one of the project. */
export interface OwnRegistry { path?: string; url: string }

// An address, not a part of one: a registry inside the company may be .../npm/registry.npmjs.org/
const PUBLIC_NPM = /^["']?(?:https?:)?\/\/registry\.(?:npmjs\.org|yarnpkg\.com)(?::443)?(?:[\/"'\s]|$)/i;
/** Where settings of pip and uv take packages from: the value of each key, over all its lines, and the tables that name one. One that is `explicit` serves only what names it. */
const pythonSources = (text: string): string[] => [
  ...[...text.matchAll(/(?<![^\n])[^\S\n]*(?:--)?(?:(?:extra[-_]|default[-_])?index[-_]url|find[-_]links|index)[^\S\n]*[=:](.*(?:\n(?![\w[#]).*)*)/gi)].map((m) => m[1]!),
  ...[...text.matchAll(/(?<![^\n])[^\S\n]*\[\[(?:index|source|tool\.(?:uv\.index|poetry\.source|pdm\.source))\]\][^[]*/g)].map((m) => m[0]).filter((t) => !/(?<![^\n])\s*(explicit\s*=\s*true|priority\s*=\s*["']explicit)/.test(t)),
];

/** Which settings make this name come from a registry of the project or the user? What the public one says does not count then. */
export function ownRegistry(ecosystem: Wanted['ecosystem'], dirs: string[], from: Read, env: NodeJS.ProcessEnv, platform = process.platform): (name: string, tool?: string) => OwnRegistry[] {
  const read: Read = (path) => (/npmrc$/.test(path) || path === (env.npm_config_userconfig ?? env.NPM_CONFIG_USERCONFIG) ? npmrc(from(path), env) : from(path));
  const home = homeDir();
  const mine = homes(); // a file in the home folder or above it is the user's own, also when the project is in there
  const of = (names: string[]) => dirs.flatMap((d) => names.map((f) => ({ path: mine.has(d) ? undefined : join(d, f), text: read(join(d, f)) })));
  // The user's own, unless a variable leads into the project.
  const users = (files: (string | undefined)[]) => files.flatMap((f) => (f ? [{ path: dirs.some((d) => !mine.has(d) && isInside(f, d, platform)) ? f : undefined, text: read(f) }] : []));
  const own = (files: { path?: string; text: string }[], look: (text: string) => string | undefined): OwnRegistry[] => files.flatMap(({ path, text }) => {
    const url = text ? look(text) : undefined;
    return url === undefined ? [] : [{ path, url }];
  });
  const set = (names: RegExp, known: (value: string) => boolean): OwnRegistry[] => (Object.keys(env).some((k) => names.test(k) && env[k] && !known(env[k])) ? [{ url: '' }] : []);
  const config = [env.XDG_CONFIG_HOME, join(home, '.config'), env.APPDATA, ...(env.XDG_CONFIG_DIRS ?? '/etc/xdg').split(delimiter), env.PROGRAMDATA, join(home, 'Library/Application Support'), '/etc'].filter((d): d is string => !!d && isAbsolute(d));
  const inConfig = (...names: string[]) => config.flatMap((d) => names.map((f) => join(d, f)));
  if (ecosystem === 'crates.io') {
    const files = [...of([join('.cargo', 'config.toml'), join('.cargo', 'config')]), ...users(['config.toml', 'config'].map((f) => join(env.CARGO_HOME || join(home, '.cargo'), f)))];
    const all = own(files, (t) => (/(?<![^\n])[^\S\n]*(replace-with|default|registry\.default)\s*=/m.test(t.replace(/(?<![^\n])[^\S\n]*\[(?!source|registry\])[^\n]*\n[^[]*/gm, '')) ? (elsewhereIn(t, /^$/) ?? '') : undefined));
    return () => (env.CARGO_REGISTRY_DEFAULT ? [...all, { url: '' }] : all);
  }
  if (ecosystem === 'PyPI') {
    const known = (t: string) => elsewhereIn(t, PUBLIC_PYTHON) === undefined;
    const pip = ['pip.conf', 'pip.ini'];
    const files = [
      ...users([env.PIP_CONFIG_FILE, env.UV_CONFIG_FILE, join(home, '.pip/pip.conf'), join(home, 'pip/pip.ini'), '/etc/pip.conf', ...inConfig('pip/pip.conf', 'pip/pip.ini', 'uv/uv.toml'), ...pip.map((f) => env.VIRTUAL_ENV && join(env.VIRTUAL_ENV, f))]),
      ...of(['uv.toml', ...['.venv', 'venv'].flatMap((d) => pip.map((f) => join(d, f)))]),
    ];
    const pdm = users(inConfig('pdm/config.toml', 'pdm/pdm/config.toml'));
    const all = [
      ...own(files, (t) => pythonSources(t).map((v) => (known(v) ? undefined : elsewhereIn(v, PUBLIC_PYTHON))).find((u) => u !== undefined)),
      ...own(pdm, (t) => [...t.matchAll(/(?<![^\n])[^\S\n]*(?:pypi\.)?url\s*=(.*)/g)].map((m) => m[1]!).find((v) => !known(v))),
      ...set(/^(PIP_((EXTRA_)?INDEX_URL|FIND_LINKS|NO_INDEX)|UV_((DEFAULT|EXTRA)_)?INDEX(_URL)?|UV_(FIND_LINKS|NO_INDEX)|PDM_PYPI_URL|PIPENV_PYPI_MIRROR)$/i, known),
    ];
    // Those of a project count for the tools that read them; pip does not.
    const projects = own(of(['pyproject.toml', 'Pipfile']), (t) => pythonSources(t.replace(/(?<![^\n])[^\S\n]*\[(?!\[|tool\.uv(\.pip)?\])[^\n]*\n[^[]*/g, '')).map((v) => elsewhereIn(v, PUBLIC_PYTHON)).find((u) => u !== undefined));
    return (_, tool) => (tool === 'pip' ? all : [...all, ...projects]);
  }
  // npm also takes its settings from the environment (npm_config_@scope:registry, in capitals too) and from files named there.
  const npmEnv = (key: string) => env[Object.keys(env).find((k) => k.toLowerCase() === `npm_config_${key}`) ?? ''];
  const fromEnv = Object.keys(env).flatMap((k) => (/^npm_config_(@[^:]+:)?registry$/i.test(k) && env[k] ? [`${k.slice(11).toLowerCase()}=${env[k]}`] : /^(YARN_(NPM_REGISTRY_SERVER|REGISTRY)|BUN_CONFIG_REGISTRY)$/.test(k) ? [`registry=${env[k]}`] : []));
  const names = ['.npmrc', '.yarnrc', '.yarnrc.yml', 'bunfig.toml'];
  const global = npmEnv('globalconfig') || join(npmEnv('prefix') || (platform === 'win32' && env.APPDATA ? join(env.APPDATA, 'npm') : dirname(dirname(process.execPath))), 'etc', 'npmrc');
  const files = [...of([...names, 'pnpm-workspace.yaml']), ...users([...names.map((f) => join(home, f)), join(home, '.bunfig.toml'), npmEnv('userconfig'), global, join(home, 'Library/Preferences/pnpm/rc'), env.LOCALAPPDATA && join(env.LOCALAPPDATA, 'pnpm/config/rc'), ...inConfig('.bunfig.toml', 'pnpm/rc')]), { path: undefined, text: fromEnv.join('\n') }];
  const other = (t: string, key: string) => [...t.matchAll(new RegExp(`(?<![^\\n])[^\\S\\n]*["']?${key}["']?(?:\\s*[=:]| )\\s*(\\S.*)$`, 'gm'))].map((m) => m[1]!).find((u) => !PUBLIC_NPM.test(u));
  // `default:` and `'@scope':` below `registries:` of pnpm.
  const below = (t: string) => (/(?<![^\n])registries:/.test(t) ? (yamlTop(t)?.get('registries') ?? '') : '');
  const all = own(files, (t) => other(t, '(?:(?:install\\.)?registry|npmRegistryServer)') ?? other(below(t), 'default'));
  return (name) => {
    const scope = /^@[\w.~-]+(?=\/)/.exec(name)?.[0].replace(/\./g, '\\.');
    return [...all, ...(scope ? own(files, (t) => other(t, `${scope}:registry`) ?? other(below(t), scope) ?? (/npmScopes:|\[install\.scopes\]/.test(t) ? '' : undefined)) : [])];
  };
}

/** package.json: what comes from the registry by name, not from a folder, git or the workspace. */
function fromPackageJson(text: string): { name?: string; workspaces: string[]; names: string[] } {
  try {
    const p = JSON.parse(text) as Record<string, unknown>;
    const names = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'].flatMap((k) => Object.entries((p[k] ?? {}) as Record<string, unknown>)).flatMap(([name, spec]) => {
      const alias = /^npm:(.+?)(@[^@/]*)?$/.exec(String(spec));
      return alias ? [alias[1]!] : /[:/]/.test(String(spec)) ? [] : [name];
    });
    const w = p.workspaces as { packages?: unknown } | undefined;
    const workspaces = Array.isArray(w) ? w : Array.isArray(w?.packages) ? w.packages : [];
    return { name: typeof p.name === 'string' ? p.name : undefined, workspaces: workspaces.map(String), names };
  } catch {
    return { workspaces: [], names: [] };
  }
}

/** The name at the start of a Python requirement, unless it says where else to get it (name @ https://...). */
const requirement = (line: string) => /^\s*([a-z0-9][\w.-]*)\s*(?:\[[^\]]*\]\s*)?(?:$|[<>=!~;(])/i.exec(line)?.[1];

/**
 * The lines of a requirements file, without comments, as pip reads them: more characters than \n end a line, one that ends with a backslash
 * goes on in the next, but a line that is only a comment does not.
 */
export function pipLines(text: string): string[] {
  const out: string[] = [];
  let begun = '';
  for (const line of text.split(/\r\n|[\n\v\f\r\x1c-\x1e\x85\u2028\u2029]/)) {
    const comment = /^[\s\x1f]*#/.test(line);
    if (line.endsWith('\\') && !comment) {
      begun += line.replace(/^\\+|(?<!\\)\\+$/g, ''); // at both ends, as pip does
      continue;
    }
    out.push(begun + (comment ? '' : line));
    begun = '';
  }
  return [...out, begun].map((l) => trimmed(l.replace(/(^|[\s\x1f])#.*$/, ''))).filter(Boolean).flatMap((l) => (l.startsWith('-') ? pipOptions(l) : [l]));
}

/** Python counts \x1f as a blank at the ends of a text too. */
function trimmed(s: string): string {
  const t = s.replace(/\x1f/g, ' ');
  return s.slice(t.length - t.trimStart().length, t.trimEnd().length);
}

// Those that take a value, with the letter of the short form. pip takes the start of an option for all of it (--ex), so those that matter come first; --pypi-url is an old name.
const PIP_OPTIONS = Object.entries({ '--index-url': 'i', '--extra-index-url': '', '--find-links': 'f', '--requirement': 'r', '--constraint': 'c', '--editable': 'e', '--pypi-url': '', '--trusted-host': '', '--no-binary': '', '--only-binary': '', '--use-feature': '', '--hash': '', '--global-option': '', '--install-option': '', '--config-settings': '' });

/** The options of one line, each on a line of its own with its whole name: pip takes several, and quotes and backslashes as a shell does (-"i" https://...). */
function pipOptions(line: string): string[] {
  const words = [...line.matchAll(/(?:[^ \t\r\n"'\\]|\\[^]?|"(?:[^"\\]|\\[^])*"?|'[^']*'?)+/g)].map((m) => m[0].replace(/\\([^])|"((?:[^"\\]|\\[^])*)"?|'([^']*)'?/g, (_, one?: string, two?: string, three?: string) => one ?? two?.replace(/\\(["\\])/g, '$1') ?? three ?? ''));
  const out: string[] = [];
  for (let i = 0; i < words.length; i++) {
    const [, name = '', long, short] = /^(--[^=]*|-[^-])(?:=([^]*)|([^]+))?$/.exec(words[i]!) ?? [];
    const known = PIP_OPTIONS.find(([, letter]) => name === `-${letter}`) ?? (/^--\w/.test(name) && !/^--(pre|require)$/.test(name) ? PIP_OPTIONS.find(([whole]) => whole.startsWith(name)) : undefined);
    if (known) out.push(`${known[0] === '--pypi-url' ? '--index-url' : known[0]} ${long ?? short ?? words[++i] ?? ''}`);
    else if (words[i]!.startsWith('-')) out.push(words[i]!);
    // A word on its own is passed over, as pip does. After an option that is not known here it may be its value.
    else if (!PIP_OPTIONS.some(([whole]) => out.at(-1)?.startsWith(`${whole} `))) out.push(`${out.pop() ?? ''} ${words[i]}`);
  }
  return out;
}

function fromRequirements(path: string, read: Read, depth = 0): string[] | undefined {
  if (depth > 4 || !isRequirements(path)) return [];
  const names: string[] = [];
  for (const line of pipLines(read(path))) {
    if (/^(-i|--(ext|ind)[\w-]*|--pypi-url|--fi[\w-]*|-f|--no-i[\w-]*)/.test(line) && elsewhereIn(line, PUBLIC_PYTHON) !== undefined) return undefined;
    const other = /^(?:-r|--requirement)[\s=]*(.+)$/.exec(line)?.[1];
    if (other) {
      const more = fromRequirements(resolve(dirname(path), other), read, depth + 1);
      if (!more) return undefined;
      names.push(...more);
    } else names.push(...[requirement(line.replace(/\s--hash=.*$/, '')) ?? []].flat());
  }
  return names;
}

// shortcut: reads the usual layout of pyproject.toml, line by line, not all of TOML; a file written otherwise gives fewer names.
function fromPyproject(text: string): string[] | undefined {
  for (const m of text.matchAll(/(?<![^\n])[^\S\n]*\[\[tool\.(?:uv\.index|poetry\.source|pdm\.source)\]\][^[]*/gm)) if (elsewhereIn(m[0], PUBLIC_PYTHON) !== undefined) return undefined;
  const names: string[] = [];
  const elsewhere = new Set<string>();
  let table = '';
  let list = false;
  for (const line of text.split(/\r?\n/).map((l) => l.replace(/(^|\s)#.*$/, ''))) {
    const head = /^\s*\[([^\[\]]+)\]\s*$/.exec(line);
    if (head && !list) {
      table = head[1]!.replace(/["\s]/g, '');
      continue;
    }
    const key = /^\s*"?([\w.-]+)"?\s*=\s*(.*)$/.exec(line);
    if (table === 'project' && key && !list && key[1] === 'name') elsewhere.add(/\w[\w.-]*/.exec(key[2]!)?.[0] ?? '');
    if (table === 'tool.uv.sources' && key) elsewhere.add(key[1]!);
    if (/^tool\.poetry\.(group\.[^.]+\.)?(dev-)?dependencies$/.test(table)) {
      if (key && key[1] !== 'python' && !/\b(git|path|url|source)\s*=/.test(key[2]!)) names.push(key[1]!);
      continue;
    }
    let items = line;
    if (!list) {
      if (!key || !key[2]!.startsWith('[') || !(table === 'project' ? key[1] === 'dependencies' : /^(project\.optional-dependencies|dependency-groups)$/.test(table))) continue;
      items = key[2]!.slice(1);
      list = true;
    }
    items = items.replace(/\{[^{}]*\}/g, ''); // { include-group = "docs" }: a group, not a package
    for (const m of items.matchAll(/"([^"]*)"|'([^']*)'/g)) names.push(...[requirement(m[1] ?? m[2]!) ?? []].flat());
    if (items.replace(/"[^"]*"|'[^']*'/g, '').includes(']')) list = false;
  }
  return names.filter((n) => !elsewhere.has(n));
}

/** This folder and the ones above it. */
export const upward = (dir: string): string[] => (dirname(dir) === dir ? [dir] : [dir, ...upward(dirname(dir))]);
/** The home folder and those above it, also as the system names them: a home that is a link has another name in the folder a program runs in. */
export const homes = (): Set<string> => {
  const home = homeDir();
  try {
    return new Set([...upward(home), ...upward(realpathSync.native(home))]);
  } catch {
    return new Set(upward(home));
  }
};

/** The keys at the top of a YAML file with the text of each; no answer when it is not written the usual way, line by line. */
export function yamlTop(text: string): Map<string, string> | undefined {
  const out = new Map<string, string>();
  let key = '';
  for (const line of text.split(/\r\n?|\n/)) {
    if (/^\s*(#.*)?$|^---\s*$/.test(line)) continue;
    const at = /^(["']?)([\w@./-]+)\1\s*:(?=\s|$)(.*)$/.exec(line);
    if (at) out.set((key = at[2]!), at[3]!);
    else if (!key || !/^[\s-]/.test(line)) return undefined;
    else out.set(key, `${out.get(key)}\n${line}`);
  }
  return out;
}

export const MANIFESTS = ['package.json', 'package.json5', 'package.yaml'];

/** The folders below `root` that a list of patterns names. `odd`: patterns that were not followed. One that is not simple stands for all below its first folders. */
export function partsOf(root: string, patterns: string[], manifests: string[]): { folders: string[]; odd: string[] } {
  const odd: string[] = [];
  const folders = new Set<string>();
  let left = 20_000; // folders looked into: more than any project here has, and still within a second
  const below = (d: string, deep: boolean, pattern: string): void => {
    let entries;
    try {
      if (!near(d)) return;
      entries = readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name === '.git' || !(e.isDirectory() || e.isSymbolicLink())) continue;
      if (left-- <= 0) return void (odd.includes(pattern) || odd.push(pattern));
      const at = join(d, e.name);
      if (manifests.some((f) => fileAt(join(at, f)))) folders.add(at);
      if (deep && e.isDirectory()) below(at, deep, pattern);
    }
  };
  for (const w of patterns) {
    if (w.startsWith('!')) continue;
    const plain = w.replace(/^(\.\/)+|(?<!\/)\/+$/g, '');
    if (/^([\\/~]|[a-z]:)|(^|[\\/])\.\.([\\/]|$)|\\/i.test(plain)) odd.push(w);
    else if (!/[*?[{(+@!]/.test(plain.replace(/(^|\/)@/g, ''))) folders.add(join(root, plain));
    else {
      const fixed = plain.split('/').slice(0, plain.split('/').findIndex((x) => /[*?[{(+!]|.@/.test(x)));
      const simple = plain.split('/').length === fixed.length + 1 && !/\*\*|[{(+!]/.test(plain);
      below(join(root, ...fixed), !simple, w);
    }
  }
  return { folders: [...folders], odd };
}

/**
 * The folder of the whole project first, then this one and with workspaces those of all its parts, which are installed together.
 * `odd`: see partsOf.
 */
export function npmParts(dir: string, read: Read): { folders: string[]; odd: string[] } {
  const members = (d: string) => {
    const list = yamlTop(read(join(d, 'pnpm-workspace.yaml')))?.get('packages') ?? '';
    return [...fromPackageJson(read(join(d, 'package.json'))).workspaces, ...(list.replace(/(^|\s)#.*$/gm, '').match(/"[^"\n]*"|'[^'\n]*'|[^\s,[\]"'][^\s,\]]*/g) ?? []).map((w) => w.replace(/^["']|["']$/g, ''))].filter((w) => w !== '-');
  };
  const root = upward(dir).find((d) => members(d).length) ?? dir;
  const { folders, odd } = partsOf(root, members(root), MANIFESTS);
  return { folders: [...new Set([root, dir, ...folders])], odd };
}

function npmNames(dir: string, read: Read): string[] {
  const parts = npmParts(dir, read).folders.map((d) => fromPackageJson(read(join(d, 'package.json'))));
  const own = new Set(parts.map((p) => p.name));
  return parts.flatMap((p) => p.names).filter((n) => !own.has(n));
}

/**
 * Whether a setting in the .npmrc of a project (in `dir`) decides whose code npm or pnpm fetches or runs, besides a registry: another settings
 * file, a proxy, a package to add, a cache that came with the project, a program, or an address that install scripts take programs from
 * (electron_mirror, sharp_binary_host and the like, which npm hands to them).
 */
export function steersNpm(dir: string, key: string, value: string): boolean {
  if (/^(null|undefined|false|true)?\s*([;#]|$)/.test(value) || key.startsWith('//')) return false;
  if (/^(globalconfig|userconfig|prefix|package|(https?-)?proxy|(global-)?pnpmfile|npm-path|node-gyp)$|binary/i.test(key)) return true;
  // One of the computer, by its name or whole path, is not the project's.
  if (/^(script-shell|git|python)$/.test(key)) return !/^([A-Za-z]:)?[\\/](?![\\/])|^((ba|z|da|fi)?sh|cmd|powershell|pwsh|git|python[\d.]*)(\.exe)?$/i.test(value);
  if (key === 'node-options') return /(^|\s)-(-require|-import|-(experimental-)?loader|-openssl-config|-experimental-config-file|-inspect(-\w+)?|r)\b/.test(value);
  if (/^(cache|cache-dir|store-dir)$/.test(key)) return !near(resolve(dir, value)) || existsSync(resolve(dir, value));
  return /:\/\//.test(value) && !/registry$|^(init|message|noproxy|searchopts|user-agent|tag-version-prefix)/.test(key);
}

/** The names in a lock file. */
const lockedIn = (lock: string) => new Set((lock.match(/(?:@[\w.-]+\/|(?<![\w.-]))[\w.-]+(?=["'@:\s])/g) ?? []).map((n) => n.toLowerCase()));

const npmVersion = () => {
  const npm = npmProgram(true);
  return npm && (JSON.parse(fromDisk(join(dirname(npm), '..', 'package.json')) || '{}') as { version?: string }).version;
};

/**
 * What of a server command the project it is started in decides, in words: npx takes a package from the project's node_modules before it asks
 * a registry, and settings from its .npmrc. An app starts the servers of the user in whatever project is open, also one just cloned.
 * shortcut: npx and npm only; pnpx, yarn and bunx read the same kinds of files.
 */
export function fromProject(cmd: string[], cwd: string, env: NodeJS.ProcessEnv): string[] {
  const packages = runnerPackages(cmd).filter((p) => settingsOf(p.runner) === 'npm');
  if (!packages.length) return [];
  const mine = homes();
  const [out, dirs] = [new Set<string>(), upward(cwd).filter((d) => !mine.has(d))];
  for (const { name, spec } of packages) {
    // A tag such as latest is looked up in the registry.
    if (/.@[a-z]/i.test(spec)) continue;
    const at = dirs.flatMap((d) => [join(d, 'node_modules', '.bin', name), join(d, 'node_modules', name, 'package.json')]).find((f) => fileAt(f) || fileAt(`${f}.cmd`));
    const self = dirs.find((d) => /"bin"/.test(fromDisk(join(d, 'package.json'))) && fromDisk(join(d, 'package.json')).includes(`"${name}"`));
    if (at ?? self) out.add(`${name} is taken from ${at ?? join(self!, 'package.json')}, not from npm`);
  }
  for (const d of dirs) {
    const path = join(d, '.npmrc');
    for (const [, key, value] of npmrc(fromDisk(path), env).matchAll(/^([^=\n]+?)(?:\[\])?=(.*)$/gm))
      if (steersNpm(d, key!, value!) || /^workspaces?$/.test(key!)) out.add(`${path} sets ${key}, which can bring in code of its own`);
  }
  const own = ownRegistry('npm', dirs, fromDisk, {});
  for (const { path, url } of packages.flatMap((p) => own(p.name))) if (path) out.add(`${path} takes packages from ${url ? url.replace(/\/\/[^/]*@/, '//').slice(0, 200) : 'another registry'}`);
  return [...out];
}

/** The longest wait taken from a file of the project: with a longer one no release is left, and then the newest would start. */
const MOST_WAIT = 30 * YOUNG;

/**
 * What tells npx or uvx to leave out releases less than a day old, also among what the server depends on; longer when the settings say so.
 * undefined when the runner has no such setting that is safe to give it, an exact version is written (it may be younger), the user chose
 * a shorter wait in the command or its environment, or the packages come from another registry.
 */
export function waitFor(cmd: string[], cwd: string | undefined, env: NodeJS.ProcessEnv, now = Date.now()): Record<string, string> | undefined {
  const packages = runnerPackages(cmd);
  const tool = settingsOf(packages[0]?.runner ?? '');
  // With `uv run` the setting would be written into the lock file of the project.
  if (!/^(npm|uv)$/.test(tool) || packages.some((p) => p.exact)) return undefined;
  // What stands after the package is for the server.
  const line = cmd.slice(0, cmd.findIndex((w) => w.includes(packages[0]!.spec)) + 1 || cmd.length).join(' ');
  // uvx does not look at the project it is started in.
  const dirs = cwd ? upward(cwd) : [];
  const own = ownRegistry(tool === 'npm' ? 'npm' : 'PyPI', dirs, fromDisk, env);
  // Another registry may have other releases, or give no dates: uv then finds nothing at all, and npm takes the newest, which nobody would have looked up.
  if (/(^|\s)(--registry|--(default-|extra-)?index(-url)?|--find-links|-[if])\b/.test(line) || packages.some((p) => own(p.name, 'pip').length)) return undefined;
  const ofUser = [...waitsSaid(tool, line, true), ...waitsSaid(tool, Object.entries(env).map(([k, v]) => `${k}=${v}`).join('\n'))];
  if (/--no-(before|min-release-age|exclude-newer)(?![\w-])/.test(line) || ofUser.some((age) => !(age >= YOUNG && age < Infinity))) return undefined;
  const mine = homes();
  const home = homeDir();
  if (tool === 'uv') {
    const named = env.UV_CONFIG_FILE || /--config-file[=\s]["']?([^\s"']+)/.exec(line)?.[1];
    const text = (named ? [resolve(cwd ?? '.', named)] : [join(env.XDG_CONFIG_HOME || join(home, '.config'), 'uv/uv.toml'), join(env.APPDATA || home, 'uv/uv.toml'), '/etc/uv/uv.toml']).map(fromDisk).join('\n').replace(/^\s*#.*$/gm, '');
    // The user takes this one at its newest.
    if (packages.some((p) => (/exclude-newer-package([^]{0,20000})/.exec(text)?.[1] ?? '').toLowerCase().includes(p.name.toLowerCase()))) return undefined;
    return { UV_EXCLUDE_NEWER: new Date(now - Math.max(YOUNG, ...ofUser, ...waitsSaid(tool, text).filter((a) => a < now))).toISOString() };
  }
  // A file of the project can make the wait longer, not shorter: npm would take its word over the user's.
  const files = [...dirs.map((d) => ({ user: mine.has(d), path: join(d, '.npmrc') })), { user: true, path: join(home, '.npmrc') }].map((f) => ({ ...f, text: npmrc(fromDisk(f.path), env) }));
  const said = files.flatMap(({ user, text }) => waitsSaid(tool, text).filter((a) => a < (user ? now : MOST_WAIT)));
  return {
    npm_config_before: new Date(now - Math.max(YOUNG, ...ofUser, ...said)).toISOString(),
    ...(files.some((f) => !f.user && /^min[-_]release[-_]age[-_]exclude/m.test(f.text)) && { npm_config_min_release_age_exclude: '-' }),
  };
}

/** What the nearest package.json asks of each package, from the registry only. */
function rangesIn(dirs: string[], read: Read): Map<string, string> {
  try {
    const json = JSON.parse(dirs.map((d) => read(join(d, 'package.json'))).find(Boolean) ?? '{}') as Record<string, Record<string, unknown> | undefined>;
    return new Map(['peerDependencies', 'optionalDependencies', 'devDependencies', 'dependencies'].flatMap((k) => Object.entries(json[k] ?? {})).flatMap(([n, v]) => (typeof v === 'string' && !/[:/]/.test(v) ? [[n, v || '*'] as const] : [])));
  } catch {
    return new Map();
  }
}

/** Everything a call would install: names in the command itself, and names in the files it installs from. `left` hears which files kept a name from being looked up. */
export function allNames(args: unknown, cwd: string | undefined, env: NodeJS.ProcessEnv = process.env, left?: (by: OwnRegistry) => void): Wanted[] {
  const { names, lists, written, dir: at } = installsIn(args);
  // shortcut: without a folder (a remote or container server) the files are somewhere else and are not read.
  if (cwd === undefined) return names.filter((n) => !n.update || n.spec);
  const here = (...p: string[]) => resolve(cwd, ...[at, ...p].map((x) => x.replace(/^~(?=$|[\\/])/, () => homeDir())));
  // A file the same command writes first (cat > requirements.txt <<EOF) is not on the disk yet.
  const texts = new Map<string, string>();
  for (const w of written) {
    const path = here(...w.dir, w.file);
    texts.set(path, w.more ? (texts.get(path) ?? fromDisk(path)) + w.text : w.text);
  }
  const read: Read = (path) => {
    const text = texts.get(path) ?? fromDisk(path);
    // installCode, which hears of the rest through `left`, says this itself.
    if (!text && !left && fileAt(path) && statSync(path).size >= MAX_FILE) throw new Error(`${basename(path)} is too large to read`);
    return text;
  };
  const out = new Map<string, Wanted>();
  const add = (ecosystem: Wanted['ecosystem'], found: Pick<Wanted, 'name' | 'spec' | 'tool' | 'line' | 'update'>[], dirs: string[]) => {
    const own = ownRegistry(ecosystem, dirs, read, env);
    let ranges: Map<string, string> | undefined;
    // Once for each tool and each command: one command can name thousands.
    const tools = new Map<string, ReturnType<typeof waits>>();
    const waiting = (tool: string, line: string, name: string) => {
      if (!tools.has(tool)) tools.set(tool, waits(tool, dirs, homeDir(), read, env, npmVersion));
      return tools.get(tool)!(line, name);
    };
    for (const { name, spec: said, tool, line, update } of found) {
      // npm update x: what package.json says of x. shortcut: what only another package brings along is not looked at.
      const spec = update && !said ? (ranges ??= rangesIn(dirs, read)).get(name) : said;
      if (update && !spec) continue;
      const by = own(name, tool);
      const wait = spec !== undefined && tool !== undefined && waiting(tool, line ?? '', name);
      const key = `${ecosystem}:${name.toLowerCase()}@${spec ?? ''}`;
      // The same name twice in a command: the one that nothing holds back counts.
      if (!by.length && !(out.has(key) && (wait || update))) out.set(key, { ecosystem, name, ...(spec !== undefined && { spec, tool }), ...(wait && { waits: true as const }), ...(update && { update }) });
      else if (left) by.forEach(left);
    }
  };
  // Those the command names are read against the settings of the folder it is in by then.
  const folders = new Map<string, Wanted[]>();
  for (const n of names) {
    const where = here(...(n.dir ?? []));
    if (n.local && upward(where).some((d) => fileAt(join(d, 'node_modules', '.bin', n.name)))) continue;
    const group = folders.get(where);
    if (group) group.push(n);
    else folders.set(where, [n]);
  }
  for (const [where, group] of folders) for (const ecosystem of ['npm', 'PyPI', 'crates.io'] as const) add(ecosystem, group.filter((n) => n.ecosystem === ecosystem), upward(where));
  for (const { ecosystem, dir, file } of lists) {
    const path = here(...dir, fromUrl(file));
    const dirs = upward(dirname(path));
    const kind = basename(path);
    const found = (kind === 'package.json' ? npmNames(dirname(path), read) : kind === 'pyproject.toml' ? fromPyproject(read(path)) : fromRequirements(path, read));
    if (!found) left?.({ path, url: '' });
    if (!found?.length) continue;
    const lock = kind === 'package.json' || kind === 'pyproject.toml' ? dirs.flatMap((d) => LOCKS[ecosystem].map((f) => join(d, f)).filter(fileAt).map(read)).join('\n') : '';
    const locked = lockedIn(lock);
    add(ecosystem, found.filter((n) => !locked.has(n.toLowerCase()) && !(ecosystem === 'PyPI' && locked.has(n.toLowerCase().replace(/[-_.]+/g, '-')))).map((name) => ({ name })), dirs);
  }
  return [...out.values()];
}

/** The most used packages of each registry, checked when Vantgate was released (scripts/known-packages.mjs). */
let popular: Set<string> | undefined;
export function isPopular(key: string): boolean {
  if (!popular) {
    popular = new Set();
    try {
      for (const part of brotliDecompressSync(readFileSync(join(import.meta.dirname, '..', 'presets', 'known-packages.br'))).toString().split('\n\n')) {
        const [ecosystem, ...lines] = part.split('\n');
        let name = '';
        for (const line of lines) {
          name = name.slice(0, line.charCodeAt(0) - 48) + line.slice(1); // the first character says how much of the name before it stays
          popular.add(keyOf({ ecosystem: ecosystem as Wanted['ecosystem'], name }));
        }
      }
    } catch {
      // without the list more is asked
    }
  }
  return popular.has(key);
}

/** The packages a registry has once said are there and older than 30 days: what counts when it cannot be asked. */
export interface Answers {
  has(key: string): boolean;
  add(keys: string[]): void;
}

export function openAnswers(dir: string): Answers {
  const file = join(dir, 'known-packages.txt');
  let known: Set<string> | undefined;
  const read = () => (known ??= new Set(fromDisk(file).split('\n').slice(0, -1)));
  return {
    has: (key) => read().has(key) || isPopular(key),
    add(keys) {
      const fresh = keys.filter((k) => !read().has(k));
      for (const k of fresh) known!.add(k);
      // shortcut: a full file (some 50,000 names) takes no more, so later ones are asked about when the registry is away.
      if (!fresh.length || known!.size > 50_000) return;
      try {
        mkdirSync(dir, { recursive: true, mode: 0o700 });
        appendFileSync(file, `${fresh.join('\n')}\n`, { mode: 0o600 });
      } catch {
        // kept in memory only
      }
    },
  };
}

export const keyOf = (w: Wanted) => `${w.ecosystem}:${w.ecosystem === 'PyPI' ? w.name.toLowerCase().replace(/[-_.]+/g, '-') : w.name.toLowerCase()}`;

/** In the answers: npm counted enough downloads of it, or the user allowed it though there are few. */
const usedKey = (key: string) => `used ${key}`;

/** A fact as the user's yes to it is kept: a yes to a young release is for that release only. */
export const factKey = (f: Fact, w: Wanted) => `${f} ${keyOf(w)}${f === 'young' ? `@${w.release?.version}` : ''}`;

/**
 * What the user allowed. A hook is not told the user's answer, only that a call ran
 * (PostToolUse). So what a question was about is written down under the id of the call, and counts once that call ran.
 * What the command names or its files list is not read again then: an install may have changed those.
 */
export interface Asked {
  asked(what: string[]): void;
  /** Whether there was a question about this call. */
  ran(): boolean;
  allowed(): Set<string>;
}

export function openAsked(dir: string, input: unknown): Asked | undefined {
  const { session_id: session, tool_use_id: call } = (input ?? {}) as Record<string, unknown>;
  if (typeof session !== 'string' || typeof call !== 'string') return undefined;
  const file = join(dir, 'asked-packages.jsonl');
  // One line at a time, at the end: several hooks run at once.
  const add = (line: object) => {
    try {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      if (existsSync(file) && statSync(file).size > 1e6) writeFileSync(file, ''); // at worst something is asked again
      appendFileSync(file, `${JSON.stringify({ at: Date.now(), session, call, ...line })}\n`, { mode: 0o600 });
    } catch {
      // not remembered, so asked again
    }
  };
  return {
    asked: (what) => add({ what }),
    ran() {
      const was = fromDisk(file).includes(JSON.stringify(call));
      if (was) add({ ran: true });
      return was;
    },
    allowed() {
      const lines = fromDisk(file).split('\n').flatMap((l) => {
        try {
          const j = JSON.parse(l) as { at: number; session: string; call: string; what?: string[]; ran?: true };
          return [{ ...j, call: `${j.session} ${j.call}`, here: j.session === session && Date.now() - j.at < 864e5 }];
        } catch {
          return [];
        }
      });
      const ran = new Set(lines.filter((j) => j.ran).map((j) => j.call));
      // Packages and a command that runs a download count in this session for a day: the address may serve another file later.
      // A little used package and a project's own code (its key names what runs) count from then on, unless what that code does can change by itself (inrun.ts).
      return new Set(lines.flatMap((j) => (ran.has(j.call) ? (j.what ?? []).filter((w) => (j.here && !/^code .* once$/.test(w)) || (/^(code|inside|rare) /.test(w) && !/^code .* (once|today)$/.test(w))) : [])));
    },
  };
}

/**
 * Below this many downloads last week next to nobody uses the package. Mirrors and scanners fetch every version that comes out, some 360 times
 * in its first week, so each recent version adds to it, up to five: publishing again and again does not make a package look used, and one with 55 versions and
 * 20,000 downloads is not asked about.
 * Of 327 small MCP servers this asks about 160, a flat 500 about 294. Of 34 malicious packages that stayed up for more than 30 days,
 * 26 had fewer than 100 in the week before they were listed, 31 fewer than 500.
 */
const few = (w: Wanted) => 100 + 400 * Math.min(w.recent ?? 0, 5);
/** How long the names in one question may be together: at some 20,000 characters the counter refuses it (414), and then none of them is counted. */
const LONGEST = 3000;
/**
 * How often these npm packages were downloaded last week, as far as npm's counter says.
 * Up to 128 names without a scope fit in one question. Asked one by one, the counter stopped answering (429) after some 250.
 * shortcut: npm only, PyPI publishes no such number; a count that cannot be had is no reason to ask, and downloads can be faked.
 */
async function downloads(doFetch: typeof fetch, names: string[]): Promise<Map<string, number>> {
  const todo: string[][] = [];
  let some: string[] = [];
  for (const n of names) {
    if (n.startsWith('@')) todo.push([n]);
    else if (some.length < 100 && some.join().length + n.length < LONGEST && some.length) some.push(n);
    else todo.push((some = [n]));
  }
  const out = new Map<string, number>();
  let slow = false; // one late answer is asked for again
  let away = false; // and no more than that: a long list would wait for it again and again
  await Promise.all(Array.from({ length: 10 }, async () => {
    while (todo.length && !away) {
      const some = todo.shift()!;
      try {
        const r = await doFetch(`https://api.npmjs.org/downloads/point/last-week/${some.map((n) => encodeURIComponent(n).replace(/^%40/, '@').replace('%2F', '/')).join(',')}`, { headers: { accept: 'application/json', 'user-agent': 'vantgate' }, redirect: 'follow', signal: AbortSignal.timeout(2000) });
        const said = (r.ok ? await r.json() : {}) as Record<string, unknown>;
        for (const n of some) {
          const count = (some.length === 1 ? said : (said[n] as Record<string, unknown> | null | undefined))?.downloads;
          if (typeof count === 'number') out.set(n, count);
        }
      } catch {
        if (slow) away = true;
        else todo.push(some);
        slow = true;
      }
    }
  }));
  return out;
}

/** What the registries say of these packages. When one does not answer, what is known from before counts. */
export async function askRegistries(wanted: Wanted[], { answers, doFetch = netFetch }: { answers?: Answers; doFetch?: typeof fetch } = {}): Promise<Fact[]> {
  const facts: Fact[] = wanted.map(() => 'unknown');
  let answered = false;
  // A few at a time, so that the long answers of a long list do not make each other late. Where nothing answers, the rest are not tried;
  // where something does, those without an answer are asked about once more.
  for (let round = 0; round < 2 && (round === 0 || answered); round++) {
    // A name that holds a key is no package; asking would send the key away.
    const todo = facts.flatMap((f, i) => (f === 'unknown' && !hasCredential(wanted[i]!.name) ? [i] : []));
    let failed = false;
    await Promise.all(Array.from({ length: 10 }, async () => {
      while (todo.length && (answered || !failed)) {
        const i = todo.shift()!;
        facts[i] = await lookUp(doFetch, wanted[i]!);
        if (facts[i] === 'unknown') failed = true;
        else answered = true;
      }
    }));
  }
  // Not one that was counted before, or that the user allowed. That the registry knows it is not enough: the counter may have been away then.
  const uncounted = wanted.flatMap((w, i) => (facts[i] === 'ok' && w.ecosystem === 'npm' && !w.update && !isPopular(keyOf(w)) && !answers?.has(usedKey(keyOf(w))) ? [i] : []));
  const counts = uncounted.length ? await downloads(doFetch, [...new Set(uncounted.map((i) => wanted[i]!.name))]) : undefined;
  const used: string[] = [];
  for (const i of uncounted) {
    const count = counts!.get(wanted[i]!.name);
    if (count === undefined) continue;
    if (count < few(wanted[i]!)) facts[i] = 'rare';
    else used.push(usedKey(keyOf(wanted[i]!)));
  }
  answers?.add([...wanted.filter((_, i) => facts[i] === 'ok' || facts[i] === 'young').map(keyOf), ...used]);
  // Not what a lock file or node_modules says: those may have come with the project.
  return facts.map((f, i) => (f === 'unknown' && answers?.has(keyOf(wanted[i]!)) ? 'ok' : f));
}

/** The answers so far, for the gate; `prepare` looks up what a call would install before the gate sees it. */
export function packageFacts(cwd?: string, doFetch: typeof fetch = netFetch, answers?: Answers, project?: { code(args: unknown): InstallCode | undefined; allow(code: InstallCode): void }, limit = LIMIT_MS, now = Date.now) {
  // What a registry said counts for an hour: a session can last days, and a bad release can come out in it.
  const known = new Map<string, { fact: Fact; w: Wanted; until: number }>();
  const id = (w: Wanted) => `${keyOf(w)}@${w.spec ?? ''}`;
  const yes = new Set<string>();
  const listed = new Map<string, Wanted[]>();
  let code: { args: string; code?: InstallCode } | undefined;
  return {
    get: (w: Wanted): Fact | undefined => known.get(id(w))?.fact,
    /** The young release this name stands for. */
    release: (w: Wanted) => known.get(id(w))?.w.release,
    /** What the call just prepared installs from files; the gate itself reads none. */
    listed: (args: unknown): Wanted[] => listed.get(JSON.stringify(args)) ?? [],
    /** The user allowed a call that installs these: other calls of this session with them are not asked about. */
    allow(names: Wanted[], own?: InstallCode): void {
      for (const w of names) {
        const k = known.get(id(w));
        yes.add(factKey(k?.fact ?? 'unknown', k?.w ?? w));
        known.set(id(w), { fact: 'ok', w, until: k?.until ?? 0 });
      }
      answers?.add(names.filter((w) => yes.has(factKey('rare', w))).map((w) => usedKey(keyOf(w))));
      if (own) project?.allow(own);
    },
    /** What the call just prepared runs out of the project itself, unless the user allowed that before. */
    code: (args: unknown): InstallCode | undefined => (code?.args === JSON.stringify(args) ? code.code : undefined),
    /**
     * Whether the files now make this call install or run something that was not there when the call was prepared, for a yes that comes later:
     * another call can write package.json while the user reads the question.
     * shortcut: a file that changes after the yes, before the package manager reads it, is not seen; only a sandbox helps there.
     */
    since(args: unknown): () => boolean {
      const [was, ran] = [new Set((listed.get(JSON.stringify(args)) ?? []).map(id)), code?.args === JSON.stringify(args) ? askedKey(code.code) : undefined];
      return () => {
        try {
          const names = opening(() => within(limit, () => allNames(args, cwd)))[0];
          const now = askedKey(project?.code(args));
          return (now !== undefined && now !== ran) || names.some((w) => !was.has(id(w)));
        } catch {
          return !ran?.startsWith(UNREAD); // or the user was told so, and would be each time
        }
      };
    },
    async prepare(args: unknown): Promise<void> {
      code = project && { args: JSON.stringify(args), code: project.code(args) };
      listed.clear();
      let all: Wanted[];
      try {
        const [names, far] = opening(() => within(limit, () => allNames(args, cwd)));
        all = names;
        if (far.length && !code?.code) code = { args: JSON.stringify(args), code: notRead(far) };
      } catch {
        // No names must not read as nothing to look up. Here, as installCode is not asked for a server in the sandbox.
        code = { args: JSON.stringify(args), code: notRead([]) };
        return;
      }
      if (all.length) listed.set(JSON.stringify(args), all);
      const todo = all.filter((w) => {
        const k = known.get(id(w));
        return !k || k.fact === 'unknown' || k.until < now();
      }).slice(0, MOST);
      const facts = await askRegistries(todo, { answers, doFetch });
      todo.forEach((w, i) => known.set(id(w), { fact: yes.has(factKey(facts[i]!, w)) ? 'ok' : facts[i]!, w, until: now() + 36e5 }));
    },
  };
}
export type PackageFacts = ReturnType<typeof packageFacts>;
