import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, readlinkSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, resolve, win32 } from 'node:path';
import { openAudit } from './audit.ts';
import { runnerPackages } from './configs.ts';
import { rootOwns, rootProblem } from './held.ts';
import { defaultStateDir, homeDir, isInside, type PathEnv } from './paths.ts';
import type { Policy } from './policy.ts';
import { noScripts } from './packages.ts';
import { hasCredential } from './privacy.ts';
import { type Launch, sandboxed } from './sandbox.ts';
import { closeNew, openFolder, untouched } from './winacl.ts';

/** Where everything lives for one proxied server. Shared by the proxy and `vantgate doctor`. */
export interface Setup {
  penv: PathEnv;
  dir: string;
  policyFile: string;
  secretsFile: string;
  auditFile: string;
  /** Exists while the user has stopped everything (`vantgate stop`). */
  stopFile: string;
  pinsFile: string;
  /** The OAuth login of a remote server, when there is one. */
  loginFile: string;
  command: string | undefined;
  commandArgs: string[];
  /** The server command line, or its URL for a remote server, as it is written into records: without secrets (see withoutSecrets). */
  server: string;
  /** The server without version and arguments, to tell another copy of it from another program. */
  program: string;
  /** A remote MCP server (Streamable HTTP) instead of a command. */
  url: string | undefined;
  /** For `doctor`: the variables that the client's config gives this server. */
  given?: Record<string, string>;
  /** For `doctor`: how long to wait for an answer, when the first start may have to download the server. */
  patience?: number;
}

const SECRET_NAME = /key|token|secret|passw(or)?d|auth|credential|bearer/i;

/**
 * The server command or URL as it is written into records (audit log, pins, change history, reports): the value of an
 * option or variable whose name says it is a secret, a key in a published format (a URL with a password is one) and the values
 * of a URL's query are left out.
 * shortcut: a secret given as a bare argument in a format of its own is not recognized; pass secrets through `server.env` instead.
 */
export function withoutSecrets(args: string[]): string[] {
  return args.map((a, i) => {
    if (/^https?:\/\//i.test(a)) return hasCredential(a) ? '[hidden]' : a.replace(/([?&][^=&#]+)=[^&#]*/g, '$1=[hidden]');
    const named = /^(-{0,2}[^=\s]+)=/.exec(a);
    if (named && SECRET_NAME.test(named[1]!)) return `${named[1]}=[hidden]`;
    const before = args[i - 1];
    if (before !== undefined && /^--?[^=\s]+$/.test(before) && SECRET_NAME.test(before) && !a.startsWith('-')) return '[hidden]';
    return hasCredential(a) ? '[hidden]' : a;
  });
}

/** What runs, without version and arguments: the same program started twice may offer the same tools. */
function programOf(url: string | undefined, cmd: string[]): string {
  if (url !== undefined) return url.replace(/[?#].*$/s, '');
  const packages = runnerPackages(cmd).map((p) => `${p.ecosystem}:${p.ecosystem === 'image' ? p.name.replace(/@.*$|:[^/:]*$/, '') : p.name}`);
  return packages.join(' ') || [cmd[0], cmd.slice(1).find((a) => !a.startsWith('-'))].join(' ');
}

export function resolveSetup(options: { policy?: string; dir?: string; url?: string }, positionals: string[]): Setup {
  const penv: PathEnv = { cwd: process.cwd(), home: homeDir(), platform: process.platform, env: process.env };
  const dir = resolve(options.dir ?? defaultStateDir(penv));
  const server = options.url ?? positionals.join(' ');
  const [command, ...commandArgs] = positionals;
  const key = createHash('sha256').update(server).digest('hex').slice(0, 12);
  return {
    penv,
    dir,
    policyFile: resolve(options.policy ?? join(dir, 'policy.yaml')),
    secretsFile: join(dir, 'secrets.env'),
    auditFile: join(dir, 'audit.jsonl'),
    stopFile: join(dir, 'stopped'),
    pinsFile: join(dir, `pins-${key}.json`),
    loginFile: join(dir, `login-${key}.json`),
    command,
    commandArgs,
    server: withoutSecrets(options.url === undefined ? positionals : [options.url]).join(' '),
    program: programOf(options.url, withoutSecrets(positionals)),
    url: options.url,
  };
}

const linkTarget = (p: string) => {
  try {
    return readlinkSync(p);
  } catch {
    return undefined;
  }
};

const isThere = (p: string) => {
  try {
    lstatSync(p);
    return true;
  } catch (e) {
    return !/^(?:ENOENT|ENAMETOOLONG)$/.test((e as NodeJS.ErrnoException).code ?? ''); // not ours to read, say: in doubt it is there
  }
};

/** For `under` checks: the real path through symbolic links, via the deepest part of `p` that exists. */
export function followLinks(p: string, mustExist: boolean): string | undefined {
  const windows = process.platform === 'win32';
  let links = 0;
  const follow = (given: string): string | undefined => {
    // "link/" and "link//x" name the link too: a server takes the spare "/" and "./" out before it opens it. Only Windows takes ".." out before it follows a link.
    let head = windows ? resolve(given) : given.replace(/\/(?:\.?\/)+/g, '/').replace(/(?<=.)\/$/, '');
    const back = !windows && /(?:^|\/)\.\.(?:\/|$)/.test(head);
    if ((back || links > 2) && head.length > 4096) return undefined; // longer than Linux and macOS open, and slow to follow
    const rest: string[] = [];
    for (;;) {
      try {
        if (head.length > 33_000) throw new Error('too long'); // no system opens it (Windows: 32,767 characters), and asking about each of its folders takes seconds
        const real = realpathSync.native(head);
        return rest.length ? join(real, rest.reverse().join('/')) : real;
      } catch {
        if (mustExist) return undefined;
        if (back) {
          // The system does not open "gone/../link/../x", but Python's resolve() goes through it step by step.
          let at: string | undefined = isAbsolute(head) ? '/' : process.cwd();
          for (const step of head.split('/').filter(Boolean)) {
            if (step === '..') at = dirname(at);
            else if (linkTarget((at = join(at, step))) !== undefined) at = follow(at);
            if (at === undefined) return undefined;
          }
          return at;
        }
        // A link to a file that is not there yet: writing to it makes that file, so what counts is where it points.
        const to = head.length <= 33_000 ? linkTarget(head) : undefined;
        if (to !== undefined) {
          if (++links > 40) return undefined;
          const folder = realPath(dirname(head));
          return follow([windows ? resolve(folder, to) : isAbsolute(to) ? to : `${folder}/${to}`, ...rest.reverse()].join('/'));
        }
        const up = dirname(head);
        if (up === head) return undefined;
        // Below a folder that is not there is nothing either, no link: go up by half of a long path at once (on Windows each step takes some 0.4 ms).
        const half = head.length > 1000 ? dirname(head.slice(0, Math.min(head.length / 2, 33_000))) : up;
        if (half !== up && !isThere(half)) {
          rest.push(head.slice(half.length));
          head = half;
          continue;
        }
        rest.push(basename(head));
        head = up;
      }
    }
  };
  return follow(p);
}

export const realPath = (p: string) => {
  try {
    return realpathSync.native(p);
  } catch {
    return p;
  }
};

/**
 * The policy and the state must live where the server cannot reach: not in the project the
 * client started us in, and not in any folder named on the server's command line.
 */
export function locationProblems(s: Setup): string[] {
  // Clients without a project open start servers in the home folder or in / (Claude Desktop on macOS). Everything
  // of the user is inside those, vantgate's folder included; that says nothing about what the server was given.
  const nowhere = isInside(realPath(s.penv.home), realPath(s.penv.cwd), s.penv.platform);
  const reachable = [
    ...(nowhere ? [] : [s.penv.cwd]),
    ...s.commandArgs.filter((a) => {
      try {
        return statSync(a).isDirectory();
      } catch {
        return false;
      }
    }),
  ].map((d) => realPath(resolve(d)));
  const problems: string[] = [];
  for (const [what, path] of [['policy file', s.policyFile], ['state folder', s.dir]] as const) {
    const where = reachable.find((d) => isInside(path, d, s.penv.platform) || isInside(realPath(path), d, s.penv.platform));
    if (where !== undefined) problems.push(`the ${what} ${path} is inside ${where}, which the server can reach; move it outside (default: ${defaultStateDir(s.penv)})`);
  }
  return problems;
}

/** Reads NAME=value lines. Only the names the policy asks for are returned. */
export function loadSecrets(file: string, names: string[]): Map<string, string> {
  const secrets = new Map<string, string>();
  if (!names.length) return secrets;
  if (!existsSync(file)) throw new Error(`secrets: the policy lists server.secrets but ${file} does not exist`);
  const all = new Map<string, string>();
  for (const line of readFileSync(file, 'utf8').split(/\r?\n/)) {
    const m = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$/.exec(line);
    if (m) all.set(m[1]!, m[2]!.trim().replace(/^(['"])(.*)\1$/, '$2'));
  }
  for (const name of names) {
    const value = all.get(name);
    if (value === undefined) throw new Error(`secrets: ${name} is missing from ${file}`);
    // A short value would be cut out of ordinary text everywhere it happens to appear.
    if (value.length < 8) throw new Error(`secrets: ${name} is shorter than 8 characters`);
    secrets.set(name, value);
  }
  return secrets;
}

// What a server needs to start at all; everything else in vantgate's environment stays behind.
const BASE_ENV: Record<string, string[]> = {
  win32: ['SystemRoot', 'SystemDrive', 'windir', 'ComSpec', 'PATH', 'PATHEXT', 'TEMP', 'TMP', 'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH',
    'APPDATA', 'LOCALAPPDATA', 'ProgramData', 'ProgramFiles', 'ProgramFiles(x86)', 'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE', 'OS', 'USERNAME'],
  other: ['PATH', 'HOME', 'USER', 'LOGNAME', 'SHELL', 'LANG', 'LC_ALL', 'TERM', 'TMPDIR', 'TZ'],
};

/** The sandbox's home folder for this server, kept between starts. */
export const privateHomeOf = (s: Setup) => join(s.dir, 'sandbox', basename(s.pinsFile, '.json'));

const CMD_META = /([()\][%!^"`<>&|;, *?])/g;

/**
 * `cmd /c <batch file> <args>` as one command line that cmd.exe cannot misread. Node quotes arguments for programs, not
 * for cmd: `x&y` or `a"b&c` would run `y` or `c` as a command of their own. A batch file reads its arguments a second
 * time (%*, %1), so each is escaped twice. Undefined when the line is not cmd starting a batch file: that is left as written.
 * shortcut: the Windows sandbox builds its own command line and does not use this, check it before relying on both together
 */
/** cmd.exe by its place in Windows: a name alone is looked up on PATH, and older runtimes look in the current folder first. */
export const CMD = () => `${process.env.SystemRoot || 'C:\\Windows'}\\System32\\cmd.exe`;

export function batchLine(command: string, args: string[], path: string, exists: (f: string) => boolean = existsSync): { command: string; args: string[]; verbatim: true } | undefined {
  const c = args.findIndex((a) => /^(\/[a-z])*\/c$/i.test(a));
  const target = args[c + 1];
  if (!/^cmd(\.exe)?$/i.test(win32.basename(command)) || c < 0 || !target || !args.slice(0, c).every((a) => a.startsWith('/'))) return undefined;
  // What cmd would start: the first of .com, .exe, .bat, .cmd in each folder of PATH.
  const found = /\.(com|exe|bat|cmd)$/i.test(target) ? target : ['', ...path.split(win32.delimiter)].flatMap((d) => ['.com', '.exe', '.bat', '.cmd'].map((e) => win32.join(d, target + e))).find((f) => exists(f));
  if (!found || !/\.(cmd|bat)$/i.test(found)) return undefined;
  // cmd ends a command at a line break, whatever comes before it; there is no way to pass one.
  if (args.slice(c + 1).some((a) => /[\r\n]/.test(a))) throw new Error('an argument of the server command holds a line break, which cmd cannot pass to a batch file; remove it or start the program without cmd');
  const arg = (a: string) => `"${a.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\*)$/, '$1$1')}"`.replace(CMD_META, '^$1').replace(CMD_META, '^$1');
  return { command: /[\\/]/.test(command) ? command : CMD(), args: ['/d', '/s', '/c', `"${[target.replace(CMD_META, '^$1'), ...args.slice(c + 2).map(arg)].join(' ')}"`], verbatim: true };
}

/**
 * On Windows npx, npm and pnpm are batch files, which only cmd can start: how to write the command. Not done unasked,
 * because cmd reads arguments in its own way. Without `path` only a name that ends in .cmd or .bat is one.
 */
export function batchHint(command: string, path = '', exists?: (f: string) => boolean, platform: NodeJS.Platform = process.platform): string | undefined {
  const found = platform === 'win32' && !/[\r\n]/.test(command) && (path || /\.(cmd|bat)$/i.test(command)) && batchLine('cmd', ['/c', command], path, exists);
  return found ? `${command} is a batch file, which Windows starts only through cmd. Write the server command as: cmd /c ${/\s/.test(command) ? `"${command}"` : command} ...` : undefined;
}

/** How to start the server: as given, or inside the sandbox when the policy asks for it. */
export function launch(s: Setup, policy: Policy, env: Record<string, string>): Launch {
  const plain = { command: s.command!, args: s.commandArgs, env };
  // In the sandbox the install scripts are shut in like the server itself.
  if (!policy.server.sandbox) return { ...plain, env: { ...env, ...noScripts([plain.command, ...plain.args], env) }, ...(s.penv.platform === 'win32' ? batchLine(plain.command, plain.args, env.PATH ?? env.Path ?? '') : {}) };
  const privateHome = privateHomeOf(s);
  return sandboxed(policy.server.sandbox, plain, { platform: s.penv.platform, home: s.penv.home, cwd: s.penv.cwd, own: [s.dir, s.policyFile], privateHome });
}

/** The server's environment: a small base, the names the policy passes, and the brokered secrets. */
export function childEnv(policy: Policy, secrets: Map<string, string>, env: NodeJS.ProcessEnv, platform: NodeJS.Platform) {
  const out: Record<string, string> = {};
  for (const name of [...(BASE_ENV[platform] ?? BASE_ENV.other!), ...policy.server.env]) {
    const value = env[name];
    if (value !== undefined) out[name] = value;
  }
  for (const [name, value] of secrets) out[name] = value;
  return out;
}

/**
 * A sentence for the user when this computer reaches the network through a proxy the server is not told about.
 * The variables are not passed on their own: a proxy address may carry a user name and password.
 */
export function proxyHint(policy: Policy, env: NodeJS.ProcessEnv): string | undefined {
  const names = Object.keys(env).filter((n) => /^(https?|all)_proxy$/i.test(n) && env[n] && !policy.server.env.includes(n));
  if (!names.length) return undefined;
  const all = [...names, ...Object.keys(env).filter((n) => /^no_proxy$/i.test(n) && !policy.server.env.includes(n))].sort();
  return `this computer reaches the network through a proxy (${names.sort().join(', ')}), and the server is not told about it; if the server has to download or reach something, add these names to server.env in the policy: ${all.join(', ')}`;
}

/** What in the state folder belongs to another account of this computer: that account could set the policy or hide a warning. */
export function foreignState(dir: string, uid = process.getuid?.()): string | undefined {
  // Windows folders inherit the access rules of the profile. root may use a folder of the user it works for (sudo, a container volume).
  if (!uid || !existsSync(dir)) return;
  // Both sides resolved: on macOS a home or temp folder can be reached through a link (/var is /private/var).
  const names = isInside(realPath(homeDir()), realPath(dir), process.platform) ? [] : readdirSync(dir).map((n) => join(dir, n));
  for (const f of [dir, ...names]) {
    const owner = (f === dir ? statSync(f) : lstatSync(f, { throwIfNoEntry: false }))?.uid;
    if (owner !== undefined && owner !== uid && owner !== 0) return `${f} belongs to another account of this computer (uid ${owner}), which could change what vantgate allows; delete it or use another state folder (--dir)`;
  }
}

/** The mode a state folder should have. New ones are made with 0700; one made by hand (mkdir, umask 002) can be open to other accounts. */
export function closedMode(dir: string, uid = process.getuid?.()): { now: number; want: number } | undefined {
  if (uid === undefined || !existsSync(dir)) return;
  const now = statSync(dir).mode & 0o7777;
  // Others may need to read a home folder, or a system folder root was pointed at; nobody else needs to write there.
  const shared = isInside(realPath(homeDir()), realPath(dir), process.platform) || (uid === 0 && !existsSync(join(dir, 'policy.yaml')));
  return { now, want: now & 0o1000 ? now : now & (shared ? ~0o022 : ~0o077) };
}

/** Makes the state folder if it is missing, closed to the other accounts of this computer. */
export function makeStateDir(dir: string): void {
  const made = mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (!made || process.platform !== 'win32') return;
  // The first folder that was missing: whoever can rename that one can swap what is in it.
  const problem = closeNew(made);
  if (problem) console.error(`vantgate: ${problem}`);
  if (!untouched(made)) throw new Error(`something was put into ${dir} while it was being made; look at it, delete it and start again`);
}

/**
 * Closes an existing state folder to the other accounts, before anything in it is read. Throws when it is not the user's own.
 * `use`: "read" for a command that writes nothing, "serve" for a proxy, or the folders that a command writes to.
 */
export function closeStateDir(dir: string, use: 'read' | 'serve' | string[] = [dir]): void {
  const foreign = foreignState(dir);
  if (foreign) throw new Error(foreign);
  closeMode(dir);
  const problem = use === 'read' ? undefined : rootProblem(dir, use === 'serve' ? [] : use);
  if (problem) throw new Error(problem);
}

function closeMode(dir: string): void {
  const m = closedMode(dir);
  if (process.platform === 'win32' && existsSync(dir)) {
    const open = openFolder(dir);
    if (open) console.error(`vantgate: ${open}`);
  }
  // Whoever holds the folder can make it a link to another one, so root leaves its mode alone.
  if (!m || m.now === m.want || !rootOwns(dir)) return;
  try {
    chmodSync(dir, m.want);
  } catch {
    // Not ours to change (a root-owned volume) or a disk without modes: `vantgate doctor` says so.
  }
}

/** `vantgate stop` and `vantgate resume`: every running proxy looks at this file before each message, so it works at once. */
export function setStopped(s: Setup, on: boolean, via: string): void {
  if (existsSync(s.stopFile) === on) return;
  makeStateDir(s.dir);
  if (on) writeFileSync(s.stopFile, `${new Date().toISOString()}\n`, { mode: 0o600 });
  else rmSync(s.stopFile);
  openAudit(s.auditFile)({ event: on ? 'stop' : 'resume', via });
}

/**
 * Stops a server and, on Windows, every program it started: npx and cmd are only launchers there, and ending
 * the launcher leaves the real server running for as long as it likes.
 * shortcut: elsewhere only the started program gets the signal; a launcher there passes it on or its child ends when its input closes. Use a process group if a server is found that does neither.
 */
export function stopTree(child: { pid?: number; kill: () => boolean }, platform: NodeJS.Platform = process.platform): void {
  if (platform === 'win32' && child.pid !== undefined) {
    try {
      // taskkill is part of Windows; its full path keeps a program of the same name on PATH out.
      if (spawnSync(join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'taskkill.exe'), ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true }).status === 0) return;
    } catch {
      // fall through to the plain stop
    }
  }
  child.kill();
}
