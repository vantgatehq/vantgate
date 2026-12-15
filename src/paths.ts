import { posix, win32 } from 'node:path';

/**
 * mcpwarden's own files (policy, pins, audit log) must not be reachable through the tools it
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
const slashes = (s: string) => s.replace(/\\/g, '/').replace(/\/+$/, '');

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

  return (value) => {
    const forms = new Set([value, decode(value)]);
    for (const f of [...forms]) forms.add(expand(f, penv));
    for (const form of forms) {
      const flat = fold(slashes(form), penv.platform);
      for (const n of needles) if (flat.includes(n)) return true;
      // Each word on its own, resolved, so "/a/b/../c" and relative paths are caught too.
      for (let token of form.split(/[\s"'`=,;|&<>()]+/)) {
        token = token.replace(/^file:\/\/(localhost)?/i, '');
        if (penv.platform === 'win32') token = token.replace(/^\/([A-Za-z]:)/, '$1');
        if (!token) continue;
        const abs = p.resolve(penv.cwd, token);
        if (roots.some((root) => isInside(abs, root, penv.platform))) return true;
      }
    }
    // shortcut: symlinks, hard links, 8.3 short names and globs ("C:/Users/*/AppData") are not resolved here; the startup check in cli.ts keeps the state outside the folders the server is given, which is the real defence.
    return false;
  };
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

/** Where mcpwarden keeps its state by default: a per-user folder, never the project. */
export function defaultStateDir({ home, platform, env }: PathEnv): string {
  if (env.MCPWARDEN_HOME) return env.MCPWARDEN_HOME;
  if (platform === 'win32') return win32.join(env.APPDATA ?? win32.join(home, 'AppData', 'Roaming'), 'mcpwarden');
  if (platform === 'darwin') return posix.join(home, 'Library', 'Application Support', 'mcpwarden');
  return posix.join(env.XDG_STATE_HOME ?? posix.join(home, '.local', 'state'), 'mcpwarden');
}
