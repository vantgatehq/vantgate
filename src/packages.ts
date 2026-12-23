// Before a server started with npx, uvx and the like runs, asks the public malware list (OSV, which carries
// the OpenSSF malicious-packages reports) whether that release is known to be malicious. Such code runs the
// moment the server starts, before any message Vantgate could check. Also warns about a release so new that
// nobody may have reported it yet. Only the package's name and version are sent.
// What the package depends on is checked too: the exact tree npx installed before, or, before the first
// install, the one npm or uv works out without installing anything; otherwise the tree deps.dev lists for the
// release, which it lacks for many recent ones.

import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, delimiter, dirname, join } from 'node:path';
import { type RunnerPackage, runnerPackages } from './configs.ts';
import { readLimited } from './http.ts';
import { netFetch } from './netproxy.ts';
import { absoluteOr, homeDir } from './paths.ts';

export interface PackageVerdict {
  /** name@version, as looked up. */
  what: string;
  /** Ids of the malware reports. */
  malware: string[];
  /** Ids of advisories rated high or critical for exactly this version of the server package itself (not what it depends on). */
  vulnerable?: string[];
  /** Hours since the release was published, when it is younger than NEW_HOURS. */
  newHours?: number;
  /** The malware list could not be asked. */
  unknown?: true;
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

/** The release a runner would fetch (the newest one unless it is written down) and when it was published. */
async function release(doFetch: typeof fetch, { ecosystem, name, version: wanted, exact }: RunnerPackage, signal: AbortSignal): Promise<{ version?: string; at?: number }> {
  if (ecosystem === 'npm') {
    const d = await getJson(doFetch, `https://registry.npmjs.org/${name.replace('/', '%2f')}`, undefined, signal);
    const tags = obj(d['dist-tags']);
    const version = exact ? wanted!.replace(/^v/, '') : (tags[wanted ?? 'latest'] ?? tags.latest);
    return typeof version === 'string' ? { version, at: Date.parse(String(obj(d.time)[version])) } : {};
  }
  const d = await getJson(doFetch, `https://pypi.org/pypi/${name}/${exact ? `${wanted}/` : ''}json`, undefined, signal);
  const file = obj(Array.isArray(d.urls) ? d.urls[0] : undefined);
  return { version: String(obj(d.info).version), at: Date.parse(String(file.upload_time_iso_8601)) };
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
async function plannedPython({ name, version }: Pkg, timeoutMs: number): Promise<Pkg[] | undefined> {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-tree-'));
  try {
    const text = await new Promise<string>((done) => {
      const child = spawn('uv', ['pip', 'compile', '--quiet', '--no-header', '--no-annotate', '--emit-index-annotation', '--no-build', '-'], { cwd: dir, stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true, timeout: timeoutMs, env: { ...process.env, UV_PYTHON_DOWNLOADS: 'never', NO_COLOR: '1' } });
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
export async function planned(ecosystem: 'npm' | 'PyPI', { name, version }: Pkg, timeoutMs = 15_000): Promise<Pkg[] | undefined> {
  if (ecosystem === 'PyPI') return plannedPython({ name, version }, timeoutMs);
  const npm = npmProgram();
  if (!npm) return undefined;
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-tree-'));
  try {
    await new Promise<void>((done) => {
      const child = spawn(process.execPath, [...NO_PROGRAMS, npm, 'install', '--prefix', dir, '--package-lock-only', '--ignore-scripts', '--allow-git=none', '--no-audit', '--no-fund', '--', `${name}@${version}`], { cwd: dir, stdio: 'ignore', windowsHide: true, timeout: timeoutMs });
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

/** What npx installed before for these packages. */
function installed(cache: string, specs: string[]): Pkg[] {
  const found = new Map<string, Pkg>();
  let folders: string[] = [];
  try {
    folders = readdirSync(join(cache, '_npx'));
  } catch {
    // npx was not used yet
  }
  for (const folder of folders) {
    try {
      const at = join(cache, '_npx', folder);
      const kept = obj(obj(JSON.parse(readFileSync(join(at, 'package.json'), 'utf8')))._npx).packages;
      if (!Array.isArray(kept) || !specs.every((s) => kept.includes(s))) continue;
      for (const p of locked(join(at, 'node_modules', '.package-lock.json'))) found.set(`${p.name}@${p.version}`, p);
    } catch {
      // half written or of another npm version
    }
  }
  return [...found.values()];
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

/** Looks up every package a server command would fetch, and what those depend on. Empty when the command is not a package runner. */
export async function checkPackages(cmd: string[], { doFetch = netFetch, timeoutMs = 5000, now = Date.now(), cache = npmCache(), plan = planned }: { doFetch?: typeof fetch; timeoutMs?: number; now?: number; cache?: string; plan?: typeof planned } = {}): Promise<PackageVerdict[]> {
  const packages = runnerPackages(cmd);
  const before = packages.some((p) => p.ecosystem === 'npm') ? installed(cache, packages.map((p) => p.spec)) : [];
  const verdicts = await Promise.all(
    packages
      .filter((p): p is RunnerPackage & { ecosystem: 'npm' | 'PyPI' } => p.ecosystem !== 'image' && NAME[p.ecosystem].test(p.name))
      .map(async (p) => {
        const { name } = p;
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
        const known = release(doFetch, p, signal).catch((): { version?: string; at?: number } => ({}));
        const version = p.exact ? p.version!.replace(/^v/, '') : (await known).version;
        const verdict: PackageVerdict = { what: version ? `${name}@${version}` : name, malware: [] };
        if (version === undefined) return [{ ...verdict, unknown: true as const }];
        const bad: PackageVerdict[] = [];
        const fromList = () => listed(doFetch, p.ecosystem, { name, version }, AbortSignal.timeout(timeoutMs)).catch(() => undefined);
        const graph = p.ecosystem === 'PyPI' || !before.length ? plan(p.ecosystem, { name, version }).then((t) => t ?? fromList()) : fromList();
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
