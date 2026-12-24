// Before a server started with npx, uvx and the like runs, asks the public malware list (OSV, which carries
// the OpenSSF malicious-packages reports) whether that release is known to be malicious. Such code runs the
// moment the server starts, before any message Vantgate could check. Also warns about a release so new that
// nobody may have reported it yet. Only the package's name and version are sent.
// What the package depends on is checked too: the exact tree npx installed before, or, before the first
// install, the one npm or uv works out without installing anything; otherwise the tree deps.dev lists for the
// release, which it lacks for many recent ones.

import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, delimiter, dirname, join } from 'node:path';
import { type RunnerPackage, runnerPackages } from './configs.ts';
import { readLimited } from './http.ts';
import { netFetch } from './netproxy.ts';
import { fromDisk, isPopular, keyOf, ownRegistry, upward } from './listed.ts';
import { absoluteOr, homeDir } from './paths.ts';
import { allows, newestOf, YOUNG } from './young.ts';

export interface PackageVerdict {
  /** name@version, as looked up. */
  what: string;
  /** Ids of the malware reports. */
  malware: string[];
  /** Ids of advisories rated high or critical for exactly this version of the server package itself (not what it depends on). */
  vulnerable?: string[];
  /** Hours since the release was published, when it is younger than NEW_HOURS. */
  newHours?: number;
  /** The newest release, left out because it is less than a day old: `what` is the one before it. */
  left?: { version: string; hours: number };
  /** With `wait`: whether a release that is old enough is there. */
  waits?: boolean;
  /** The malware list could not be asked. */
  unknown?: true;
  /** It comes from a registry that the user's settings or the command name, so nothing was asked and its name stays on this computer. */
  own?: true;
  /** How many packages it depends on were looked up; undefined when no list of them was found. */
  dependencies?: number;
}

interface Pkg {
  name: string;
  version: string;
}

const NEW_HOURS = 72;
// PyPI takes mcp_server.git and MCP-Server-Git for one name; npm names have only one spelling anyway.
const plainName = (n: string) => n.toLowerCase().replace(/[-_.]+/g, '-');
const NAME = { npm: /^(?:@[a-z0-9~_.-]+\/)?[a-z0-9~_.-]+$/i, PyPI: /^[a-z0-9][a-z0-9._-]*$/i };

type Json = Record<string, unknown>;
const obj = (v: unknown): Json => (typeof v === 'object' && v !== null ? (v as Json) : {});

async function getJson(doFetch: typeof fetch, url: string, body: unknown, signal: AbortSignal): Promise<Json> {
  const r = await doFetch(url, { signal, redirect: 'error', ...(body ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : {}) });
  if (!r.ok || !r.body) throw new Error('no answer');
  const text = await readLimited(r.body, 32 * 1024 * 1024);
  if (text === undefined) throw new Error('answer too large');
  return obj(JSON.parse(text));
}

interface Fetched {
  version?: string;
  at?: number;
  left?: PackageVerdict['left'];
  waits?: boolean;
}
/** The release a runner would fetch (the newest one unless it is written down) and when it was published. `wait`: when it leaves out what is younger than a day. */
async function release(doFetch: typeof fetch, { ecosystem, name, spec, version: wanted, exact }: RunnerPackage, signal: AbortSignal, wait: number | undefined, now: number): Promise<Fetched> {
  const cut = wait ?? now - YOUNG;
  const settled = (out: Record<string, number>, newest: string | undefined, before: () => string | undefined): Fetched => {
    const old = newest !== undefined && out[newest]! <= cut ? newest : wait !== undefined && !exact ? before() : undefined;
    const version = old ?? newest;
    if (version === undefined) return {};
    return { version, at: out[version] ?? NaN, waits: old !== undefined, ...(old && newest && old !== newest && { left: { version: newest, hours: Math.max(0, Math.floor((now - (out[newest] ?? now)) / 36e5)) } }) };
  };
  if (ecosystem === 'npm') {
    const d = await getJson(doFetch, `https://registry.npmjs.org/${name.replace('/', '%2f')}`, undefined, signal);
    const tags = obj(d['dist-tags']);
    const { created: _, modified: __, ...time } = obj(d.time);
    const there = d.versions ? obj(d.versions) : time; // `time` also names what was taken down
    const out = Object.fromEntries(Object.entries(time).filter(([v]) => v in there).map(([v, t]) => [v, Date.parse(String(t))]));
    // npm takes a deprecated release, or one that asks for another Node.js, only when there is no other or a tag stands for it.
    const poor = (v: string) => Boolean(obj(there[v]).deprecated) || !allows(String(obj(obj(there[v]).engines).node ?? '*'), process.versions.node, 'npm', true);
    const latest = String(tags.latest);
    const range = wanted && !Object.hasOwn(tags, wanted) ? wanted : '';
    const tag = exact ? wanted!.replace(/^v/, '') : wanted && !range ? String(tags[wanted]) : undefined;
    const newest = tag ?? newestOf(range, out, { poor, latest }) ?? (typeof tags.latest === 'string' ? latest : undefined);
    return settled(out, newest, () => newestOf(tag ? `<=${tag}` : range, out, { poor, latest, by: cut }));
  }
  const d = await getJson(doFetch, `https://pypi.org/pypi/${name}/${exact ? `${wanted}/` : ''}json`, undefined, signal);
  const info = String(obj(d.info).version);
  const dates = (files: unknown) => Math.max(...(Array.isArray(files) ? files : []).map((f) => Date.parse(String(obj(f).upload_time_iso_8601))));
  // shortcut: a release that asks for another Python is not left out; uv then takes an older one.
  const files = Object.entries(obj(d.releases)).filter(([, f]) => Array.isArray(f) && f.some((x) => !obj(x).yanked));
  const out = { [info]: dates(d.urls), ...Object.fromEntries(files.map(([v, f]) => [v, dates(f)])) };
  const range = /[=<>~!].*$/.exec(spec)?.[0] ?? '';
  return settled(out, (exact ? undefined : newestOf(range, out, { registry: 'PyPI' })) ?? info, () => newestOf(range, out, { registry: 'PyPI', by: cut }));
}

/** npm's cache folder, whose _npx folder holds what npx installed. shortcut: one moved in .npmrc is not found. */
export function npmCache(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): string {
  return env.npm_config_cache || env.NPM_CONFIG_CACHE || (platform === 'win32' ? join(absoluteOr(env.LOCALAPPDATA, homeDir(), platform), 'npm-cache') : join(absoluteOr(env.HOME, homeDir(), platform), '.npm'));
}

/** The packages in a lock file, from the public registry only: other names stay on this computer. */
function locked(file: string): Pkg[] {
  return Object.entries(obj(obj(JSON.parse(readFileSync(file, 'utf8'))).packages)).flatMap(([path, entry]) => {
    const { name = path.split('node_modules/').at(-1), version, resolved } = obj(entry);
    return typeof name === 'string' && NAME.npm.test(name) && typeof version === 'string' && String(resolved).startsWith('https://registry.npmjs.org/') ? [{ name, version }] : [];
  });
}

const onPath = () => (process.env.PATH ?? '').split(delimiter).filter(Boolean);
/** npm's own program, next to node or on the PATH; `path` true: the one a command `npm` starts. */
export function npmProgram(path = false): string | undefined {
  for (const dir of path ? onPath() : [dirname(process.execPath), ...onPath()]) {
    const beside = join(dir, 'node_modules', 'npm', 'bin', 'npm-cli.js');
    if (existsSync(beside)) return beside;
    const link = join(dir, 'npm');
    if (existsSync(link) && basename(realpathSync(link)) === 'npm-cli.js') return realpathSync(link);
  }
  return undefined;
}

/** The pinned list `uv pip compile` prints, packages from pypi.org only: other names stay on this computer. */
export function compiled(text: string): Pkg[] {
  return [...text.matchAll(/^([A-Za-z0-9][\w.-]*)==([^\s;]+)(?![^\s;])[^\n]*\n\s+# from https:\/\/pypi\.org\/simple\/?\s*$/gm)].map((m) => ({ name: m[1]!, version: m[2]! }));
}

/** The tree uv would install. --no-build: working out a source package's needs would run its code. */
async function plannedPython({ name, version }: Pkg, timeoutMs: number, wait: Record<string, string>): Promise<Pkg[] | undefined> {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-tree-'));
  try {
    const text = await new Promise<string>((done) => {
      const child = spawn('uv', ['pip', 'compile', '--quiet', '--no-header', '--no-annotate', '--emit-index-annotation', '--no-build', '-'], { cwd: dir, stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true, timeout: timeoutMs, env: { ...process.env, ...wait, UV_PYTHON_DOWNLOADS: 'never', NO_COLOR: '1' } });
      let out = '';
      child.stdout.on('data', (d) => (out += d));
      child.on('error', () => done(''));
      child.on('close', (code) => done(code === 0 ? out : ''));
      child.stdin.on('error', () => {}); // uv is not there or ended early
      child.stdin.end(`${name}==${version}\n`);
    });
    const list = compiled(text);
    return list.length ? list : undefined;
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

/**
 * Node's own lock: npm may start no other program. For a package taken from git, npm before 11.10 (which has --allow-git) starts npm once more in
 * the fetched folder without --ignore-scripts, and that runs its code and reads its .npmrc. With the lock npm stops there, as with --allow-git=none.
 */
const NO_PROGRAMS = ['--permission', '--allow-fs-read=*', '--allow-fs-write=*', ...(process.allowedNodeEnvironmentFlags.has('--allow-net') ? ['--allow-net'] : [])];

/** The tree npm or uv would install for a release. Only package descriptions are fetched; nothing is installed or run. */
export async function planned(ecosystem: 'npm' | 'PyPI', { name, version }: Pkg, timeoutMs = 15_000, wait: Record<string, string> = {}): Promise<Pkg[] | undefined> {
  if (ecosystem === 'PyPI') return plannedPython({ name, version }, timeoutMs, wait);
  const npm = npmProgram();
  if (!npm) return undefined;
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-tree-'));
  try {
    await new Promise<void>((done) => {
      const child = spawn(process.execPath, [...NO_PROGRAMS, npm, 'install', '--prefix', dir, '--package-lock-only', '--ignore-scripts', '--allow-git=none', '--no-audit', '--no-fund', '--', `${name}@${version}`], { cwd: dir, stdio: 'ignore', windowsHide: true, timeout: timeoutMs, env: { ...process.env, ...wait } });
      child.on('error', () => done());
      child.on('close', () => done());
    });
    return locked(join(dir, 'package-lock.json'));
  } catch {
    return undefined;
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

/** The folder where npx installs these packages: npm names it after them. (Only npm 11 and later also write them into its package.json.) */
export const npxFolder = (cache: string, specs: string[]) => join(cache, '_npx', createHash('sha512').update([...specs].sort((a, b) => a.localeCompare(b, 'en')).join('\n')).digest('hex').slice(0, 16));
const lockIn = (folder: string) => join(folder, 'node_modules', '.package-lock.json');

/** What npx installed before for these packages. */
function installed(cache: string, specs: string[]): Pkg[] {
  try {
    return locked(lockIn(npxFolder(cache, specs)));
  } catch {
    return []; // not used yet, or half written
  }
}

/**
 * What to do about half a download of npx, for a server that stopped before it answered. npx looks only whether the server's
 * own package is in its folder, so when the first download was cut off, it starts what is there from then on. A whole one has
 * .package-lock.json, which npm writes last. npm 10 may also write it over a half that it took for whole: `missing` says that
 * the server could not find a part of itself. Nothing is deleted here: the folder is the user's.
 */
export function cutOff(cmd: string[], env: NodeJS.ProcessEnv, missing = false, platform: NodeJS.Platform = process.platform): string | undefined {
  const specs = runnerPackages(cmd).filter((p) => p.ecosystem === 'npm').map((p) => p.spec);
  const folder = npxFolder(npmCache(env, platform), specs);
  if (!specs.length || !existsSync(join(folder, 'node_modules')) || (!missing && existsSync(lockIn(folder)))) return;
  return `its download was cut off, and npx does not repair that by itself. Close your AI apps, delete the folder ${folder} and start again`;
}

const LEAVES_SCRIPTS = /^npm_config_ignore_scripts$/i;
/**
 * Tells npx (and older pnpm and Yarn; the other runners do so by themselves) to install a server without running the install
 * scripts of its packages: many malicious packages do their harm there. Nothing when the user has set this, or when
 * the code does not come by name from a registry: a git repository or a folder may have to be built first.
 */
export function noScripts(cmd: string[], env: NodeJS.ProcessEnv): Record<string, string> {
  const packages = runnerPackages(cmd);
  if (!packages.length || !packages.every((p) => p.ecosystem === 'npm' && NAME.npm.test(p.name))) return {};
  // npm takes an empty variable for one that is not set. Under its own name, for Windows knows only one spelling of it.
  const unless = (re: RegExp, name: string, value: string) => (Object.keys(env).some((k) => re.test(k) && env[k]) ? {} : { [Object.keys(env).find((k) => re.test(k)) ?? name]: value });
  return {
    ...unless(LEAVES_SCRIPTS, 'npm_config_ignore_scripts', 'true'),
    // npm's own default, said here so that an .npmrc inside a package cannot name another program as git.
    ...unless(/^npm_config_git$/i, 'npm_config_git', 'git'),
    ...(cmd.some((w) => /(^|[\\/])yarn(pkg)?(\.cmd)?$/i.test(w)) ? unless(/^yarn_enable_scripts$/i, 'YARN_ENABLE_SCRIPTS', 'false') : {}),
  };
}

/**
 * The packages of an npx server whose install scripts were left out: when they were installed, and a sentence that says how
 * to run the scripts for this server only. `env`: what the server was started with. npm before 11 runs the scripts of a part
 * from git all the same, so those are named too.
 */
export function leftOut(cmd: string[], env: NodeJS.ProcessEnv): { names: string[]; at: number; text: string } | undefined {
  if (!Object.keys(env).some((k) => LEAVES_SCRIPTS.test(k) && env[k] === 'true') || /--(no-ignore-scripts|ignore-scripts[= ]false)\b/.test(cmd.join(' '))) return undefined;
  const at = npxFolder(npmCache(env), runnerPackages(cmd).map((p) => p.spec));
  try {
    const installed = Object.entries(obj(obj(JSON.parse(readFileSync(lockIn(at), 'utf8'))).packages)).map(([path, entry]) => ({ name: path.split('node_modules/').at(-1)!, ...obj(entry) }) as { name: string; hasInstallScript?: unknown; resolved?: unknown }).filter((p) => NAME.npm.test(p.name));
    const of = (which: typeof installed) => [...new Set(which.map((p) => p.name))];
    const names = of(installed.filter((p) => p.hasInstallScript === true));
    const git = of(installed.filter((p) => /^git\b/.test(String(p.resolved))));
    if (!names.length && !git.length) return undefined;
    const some = (all: string[]) => `${all.slice(0, 5).join(', ')}${all.length > 5 ? ` and ${all.length - 5} more` : ''}`;
    // Each package by its name: when a package folder was changed since, npm without names also runs scripts that the
    // registry did not tell of. npm 12 needs the option, which older ones pass over; --prefix keeps it to this folder.
    const text = [
      ...(names.length ? [`npx installed this server without running the install scripts of ${some(names)}. If the server fails over a missing file, program or browser and you trust these packages, run their scripts, for this server only, with: npm rebuild --dangerously-allow-all-scripts --prefix "${at}" ${names.join(' ')}`] : []),
      ...(git.length ? [`this server takes ${some(git)} straight from a git address, not from the registry. npm 10 and older run the scripts of such a part all the same; npm 11 and newer do not`] : []),
    ].join('\nvantgate: ');
    return { names: [...new Set([...names, ...git])], at: statSync(lockIn(at)).mtimeMs, text };
  } catch {
    return undefined; // npx installed nothing there
  }
}

/** The dependencies of a release, as deps.dev resolved them. */
async function listed(doFetch: typeof fetch, ecosystem: 'npm' | 'PyPI', { name, version }: Pkg, signal: AbortSignal): Promise<Pkg[]> {
  const d = await getJson(doFetch, `https://api.deps.dev/v3/systems/${ecosystem.toLowerCase()}/packages/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}:dependencies`, undefined, signal);
  return (Array.isArray(d.nodes) ? d.nodes : []).filter((n) => obj(n).relation !== 'SELF').flatMap((n) => {
    const k = obj(obj(n).versionKey);
    return typeof k.name === 'string' && typeof k.version === 'string' ? [{ name: k.name, version: k.version }] : [];
  });
}

/** Those of the packages that have a malware report, withdrawn ones included. */
async function suspects(doFetch: typeof fetch, ecosystem: string, all: Pkg[], signal: AbortSignal): Promise<Pkg[]> {
  const out: Pkg[] = [];
  for (let i = 0; i < all.length; i += 1000) {
    const part = all.slice(i, i + 1000);
    const { results } = await getJson(doFetch, 'https://api.osv.dev/v1/querybatch', { queries: part.map(({ name, version }) => ({ package: { ecosystem, name }, version })) }, signal);
    if (!Array.isArray(results) || results.length !== part.length) throw new Error('no answer');
    part.forEach((p, k) => {
      const { vulns, next_page_token: more } = obj(results[k]);
      if (more || (Array.isArray(vulns) && vulns.some((v) => String(obj(v).id).startsWith('MAL-')))) out.push(p);
    });
  }
  return out;
}

/** Servers everybody knows to be public, which known-packages does not hold. */
const KNOWN_SERVERS = /^(@modelcontextprotocol\/server-[a-z-]+|@playwright\/mcp|@upstash\/context7-mcp|@notionhq\/notion-mcp-server|mcp-remote|chrome-devtools-mcp|firecrawl-mcp|mcp-server-(fetch|git|time|sqlite))$/;

/**
 * Whether a package comes from a registry of the user: the settings of the user, or the command itself, name one. What only a file of the project
 * says does not count, or a project could turn the lookup off. A name that everybody knows is public also behind a company's own mirror.
 */
export function fromOwnRegistry(cmd: string[], ecosystem: 'npm' | 'PyPI', name: string, cwd = process.cwd(), env = process.env): boolean {
  const said: Record<string, string> = {};
  const option = ecosystem === 'npm' ? /^--((?:@[^:]+:)?registry)(?:=(.*))?$/ : /^(?:--((?:default-|extra-)?index(?:-url)?|pypi-url)|-i)(?:=(.*))?$/;
  // Also inside the text of a shell: sh -c "npx --registry https://... x".
  const words = cmd.flatMap((w) => (/\s/.test(w) ? w.split(/[\s"';&|]+/) : [w]));
  words.forEach((w, i) => {
    const [all, key, value] = option.exec(w) ?? [];
    if (all) said[ecosystem === 'npm' ? `npm_config_${key}` : `PIP_${key?.startsWith('extra') ? 'EXTRA_' : ''}INDEX_URL`] = value ?? words[i + 1] ?? '';
    const [, variable, set] = /^(\w+)=(.+)$/.exec(w) ?? [];
    if (variable) said[variable] = set!;
  });
  return !KNOWN_SERVERS.test(name) && !isPopular(keyOf({ ecosystem, name })) && ownRegistry(ecosystem, upward(cwd), fromDisk, { ...env, ...said })(name, 'pip').some((o) => o.path === undefined);
}

/** Looks up every package a server command would fetch, and what those depend on. Empty when the command is not a package runner. */
export async function checkPackages(cmd: string[], { doFetch = netFetch, timeoutMs = 5000, now = Date.now(), cache = npmCache(), plan = planned, own = (p) => fromOwnRegistry(cmd, p.ecosystem, p.name), wait }: { wait?: Record<string, string>; doFetch?: typeof fetch; timeoutMs?: number; now?: number; cache?: string; plan?: typeof planned; own?: (p: { ecosystem: 'npm' | 'PyPI'; name: string }) => boolean } = {}): Promise<PackageVerdict[]> {
  const packages = runnerPackages(cmd);
  const before = packages.some((p) => p.ecosystem === 'npm') ? installed(cache, packages.map((p) => p.spec)) : [];
  const verdicts = await Promise.all(
    packages
      .filter((p): p is RunnerPackage & { ecosystem: 'npm' | 'PyPI' } => p.ecosystem !== 'image' && NAME[p.ecosystem].test(p.name))
      .map(async (p) => {
        const { name } = p;
        if (own(p)) return [{ what: p.version ? `${name}@${p.version}` : name, malware: [], own: true as const }];
        const signal = AbortSignal.timeout(timeoutMs);
        // An exact version is looked up at once; the registry is then only asked for its age.
        const ask = async (version: string, of = name, by = signal): Promise<string[]> => {
          const vulns = (await getJson(doFetch, 'https://api.osv.dev/v1/query', { package: { ecosystem: p.ecosystem, name: of }, version }, by)).vulns;
          const live = (Array.isArray(vulns) ? vulns.map(obj) : []).filter((v) => !v.withdrawn);
          // shortcut: only the server package itself, and only advisories its database rates high or critical; lower ones and dependencies would warn on most servers.
          if (of === name) {
            const serious = live.filter((v) => /^(HIGH|CRITICAL)$/.test(String(obj(v.database_specific).severity)) && typeof v.id === 'string' && /^[A-Za-z]+-[\w-]+$/.test(v.id) && !v.id.startsWith('MAL-')).map((v) => v.id as string);
            if (serious.length) verdict.vulnerable = serious.slice(0, 5);
          }
          return live.flatMap((v) => [v.id, ...(Array.isArray(v.aliases) ? v.aliases : [])].filter((id): id is string => typeof id === 'string' && /^MAL-[\d-]+$/.test(id)).slice(0, 1));
        };
        const known = release(doFetch, p, signal, wait && (Date.parse(wait.npm_config_before ?? wait.UV_EXCLUDE_NEWER ?? '') || now - YOUNG), now).catch((): Fetched => ({}));
        const version = p.exact ? p.version!.replace(/^v/, '') : (await known).version;
        const { left, waits } = wait ? await known : {};
        const verdict: PackageVerdict = { what: version ? `${name}@${version}` : name, malware: [], ...(left && { left }), ...(wait && { waits: waits === true }) };
        if (version === undefined) return [{ ...verdict, unknown: true as const }];
        const bad: PackageVerdict[] = [];
        const fromList = () => listed(doFetch, p.ecosystem, { name, version }, AbortSignal.timeout(timeoutMs)).catch(() => undefined);
        // What npx installed says nothing about what a newer release brings along.
        const graph = p.ecosystem === 'PyPI' || !before.some((d) => d.name === name && d.version === version) ? plan(p.ecosystem, { name, version }, 15_000, waits ? wait : {}).then((t) => t ?? fromList()) : fromList();
        try {
          verdict.malware = await ask(version);
          const all = new Map([...(p.ecosystem === 'npm' ? before : []), ...((await graph) ?? [])].map((d) => [`${d.name}@${d.version}`, d]));
          for (const [k, d] of all) if (d.version === version && plainName(d.name) === plainName(name)) all.delete(k);
          const later = AbortSignal.timeout(timeoutMs); // working out the tree may have used up the first one
          for (const d of await suspects(doFetch, p.ecosystem, [...all.values()], later)) {
            const malware = await ask(d.version, d.name, later);
            if (malware.length) bad.push({ what: `${d.name}@${d.version} (needed by ${verdict.what})`, malware });
          }
          if ((await graph) || all.size) verdict.dependencies = all.size;
        } catch {
          verdict.unknown = true;
        }
        const hours = (now - ((await known).at ?? NaN)) / 36e5;
        if (hours < NEW_HOURS) verdict.newHours = Math.max(0, Math.floor(hours));
        return [verdict, ...bad];
      }),
  );
  return verdicts.flat();
}

/**
 * The lookup takes most of a second, and the server waits for it. A server pinned to exact releases that got a
 * clean answer within the last day is not kept waiting: this returns at once with a function that looks it up
 * again while the server runs, and that rejects (after forgetting the clean answer) when `judge` throws.
 * Otherwise the lookup is judged here, before the server starts, and nothing is returned.
 * `okFile` holds nothing; its time is the time of the last clean answer.
 */
export async function checkedStart(okFile: string, pinned: boolean, look: () => Promise<PackageVerdict[]>, judge: (found: PackageVerdict[], running: boolean) => void, now = Date.now()): Promise<(() => Promise<void>) | undefined> {
  const settle = (found: PackageVerdict[], running: boolean) => {
    try {
      judge(found, running);
    } catch (e) {
      rmSync(okFile, { force: true });
      throw e;
    }
    try {
      // An answer that could not be had is not a clean one; the old time stays.
      if (pinned && found.length > 0 && found.every((p) => !p.malware.length && !p.unknown)) writeFileSync(okFile, '');
    } catch {
      // the next start looks it up first again
    }
  };
  let fresh = false;
  try {
    fresh = pinned && now - statSync(okFile).mtimeMs < 864e5;
  } catch {
    // never checked
  }
  if (fresh) return async () => settle(await look(), true);
  settle(await look(), false);
  return undefined;
}
