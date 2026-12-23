import { homedir, userInfo } from 'node:os';
import { isAbsolute, posix, win32 } from 'node:path';

/**
 * vantgate's own files (policy, pins, audit log) must not be reachable through the tools it
 * guards: a server that can rewrite the policy or the pins can switch the guard off. These
 * helpers decide, without touching the disk, whether a tool argument refers to such a path.
 */
export interface PathEnv {
  cwd: string;
  home: string;
  platform: NodeJS.Platform;
  env: Record<string, string | undefined>;
}

const caseInsensitive = (platform: NodeJS.Platform) => platform === 'win32' || platform === 'darwin';

/** True when `child` is `parent` or lies inside it. Both must be absolute. */
export function isInside(child: string, parent: string, platform: NodeJS.Platform): boolean {
  const p = platform === 'win32' ? win32 : posix;
  const rel = p.relative(fold(parent, platform), fold(child, platform));
  return rel === '' || (!rel.startsWith('..') && !p.isAbsolute(rel));
}

const fold = (s: string, platform: NodeJS.Platform) => (caseInsensitive(platform) ? s.toLowerCase() : s);
const slashes = (s: string) => s.replace(/\\/g, '/').replace(/(?<!\/)\/+$/, '');

/** Expands %VAR%, $VAR, ${VAR}, $env:VAR and a leading ~, so a path written with them is still recognised. */
function expand(s: string, { env, home }: PathEnv): string {
  const get = (name: string) => env[name] ?? env[Object.keys(env).find((k) => k.toLowerCase() === name.toLowerCase()) ?? ''] ?? '';
  return s
    .replace(/%([A-Za-z_][A-Za-z0-9_]*)%/g, (_, n) => get(n))
    .replace(/\$env:([A-Za-z_][A-Za-z0-9_]*)/gi, (_, n) => get(n))
    .replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_, n) => get(n))
    .replace(/\$([A-Za-z_][A-Za-z0-9_]*)/g, (_, n) => get(n))
    .replace(/(^|[\s"'`=])~(?=[\/\\]|$)/g, (_, pre) => pre + home);
}

function decode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** Returns a checker that tells whether a string mentions any of the protected paths. */
export function protectPaths(paths: string[], penv: PathEnv): (value: string) => boolean {
  const p = penv.platform === 'win32' ? win32 : posix;
  const roots = paths.map((x) => p.resolve(penv.cwd, x));
  // Text forms to look for anywhere in a string, e.g. inside a shell command.
  const needles = new Set<string>();
  for (const root of roots) {
    needles.add(fold(slashes(root), penv.platform));
    const rel = p.relative(penv.cwd, root);
    if (rel) needles.add(fold(slashes(rel), penv.platform));
  }

  // A bare name resolves to cwd/name. That is a protected path only as `rel` above, or when cwd itself is inside one.
  const cwdInside = roots.some((root) => isInside(penv.cwd, root, penv.platform));

  return (value) => {
    const seen = new Set<string>();
    const forms = new Set([value, decode(value)]);
    for (const f of [...forms]) forms.add(expand(f, penv));
    for (const form of forms) {
      const flat = fold(slashes(form), penv.platform);
      // The name must end where the match ends: "/state" is in "/state/x" but not in "/state-old/x".
      for (const n of needles) {
        for (let i = flat.indexOf(n); i >= 0; i = flat.indexOf(n, i + 1)) {
          if (!/[\p{L}\p{N}_.~-]/u.test(flat[i + n.length] ?? '')) return true;
        }
      }
      // Each word on its own, resolved, so "/a/b/../c" and relative paths are caught too.
      for (let token of form.split(/[\s"'`=,;|&<>()]+/)) {
        token = token.replace(/^file:\/\/(localhost)?/i, '');
        if (penv.platform === 'win32') token = token.replace(/^\/([A-Za-z]:)/, '$1');
        if (!token || seen.has(token) || (!cwdInside && !/[\\/:]|^\.\.$/.test(token))) continue;
        seen.add(token);
        const abs = p.resolve(penv.cwd, token);
        if (roots.some((root) => isInside(abs, root, penv.platform))) return true;
      }
    }
    // shortcut: symlinks, hard links, 8.3 short names and globs ("C:/Users/*/AppData") are not resolved here; the startup check in cli.ts keeps the state outside the folders the server is given, which is the real defence.
    return false;
  };
}

const UNC = /^[\\/]{2}(?![?.][\\/][a-z]:)/i;
/**
 * Whether a path lies on another computer: \\host\share, //host/share, \\?\UNC\host\share. Windows connects there as soon as a program looks
 * for the file, sends the user's login and waits, so Vantgate does not look: a command or a file somebody else wrote may name it.
 * A share that we are started from, or that holds the home folder or the user's settings, is in use already. On other systems // is an ordinary path.
 * shortcut: a link in the project that leads to another computer is not seen; git makes links on Windows only with core.symlinks.
 */
export function elsewhere(path: string, near?: string[], platform = process.platform): boolean {
  if (platform !== 'win32') return false;
  const full = win32.resolve(path);
  if (!UNC.test(full) && !UNC.test(path)) return false;
  const share = (p: string) => win32.parse(p.replace(/^\\\\\?\\UNC\\/i, '\\\\')).root.toLowerCase();
  return !(near ?? [process.cwd(), homeDir(), process.env.APPDATA ?? '.']).some((n) => UNC.test(win32.resolve(n)) && share(win32.resolve(n)) === share(full));
}

export function* stringsIn(v: unknown): Generator<string> {
  if (typeof v === 'string') yield v;
  else if (Array.isArray(v)) for (const x of v) yield* stringsIn(x);
  else if (typeof v === 'object' && v !== null)
    for (const [k, x] of Object.entries(v)) {
      yield k;
      yield* stringsIn(x);
    }
}

/** The user's home folder. HOME may be empty or relative, which means a place under the current folder, often the project: then the one of the account counts. */
export function homeDir(ways: (() => string)[] = [homedir, () => userInfo().homedir]): string {
  for (const way of ways)
    try {
      const home = way();
      if (isAbsolute(home)) return home;
    } catch {
      // not known this way
    }
  throw new Error(`the home folder is not known: set ${process.platform === 'win32' ? 'USERPROFILE' : 'HOME'} to its full path`);
}

/** A folder from the environment. An empty or relative value would mean a place under the current folder, often the project: then `other` counts. */
export const absoluteOr = (value: string | undefined, other: string, platform: NodeJS.Platform) => (value && (platform === 'win32' ? win32 : posix).isAbsolute(value) ? value : other);

/** Where vantgate keeps its state by default: a per-user folder, never the project. VANTGATE_HOME is taken as given: the user names the folder there. */
export function defaultStateDir({ home, platform, env }: PathEnv): string {
  if (env.VANTGATE_HOME) return env.VANTGATE_HOME;
  if (platform === 'win32') return win32.join(absoluteOr(env.APPDATA, win32.join(home, 'AppData', 'Roaming'), platform), 'vantgate');
  if (platform === 'darwin') return posix.join(home, 'Library', 'Application Support', 'vantgate');
  return posix.join(absoluteOr(env.XDG_STATE_HOME, posix.join(home, '.local', 'state'), platform), 'vantgate');
}
