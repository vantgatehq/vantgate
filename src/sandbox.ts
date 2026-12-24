// Runs a local server in the operating system's own sandbox (`server.sandbox` in the policy): bubblewrap on
// Linux, sandbox-exec on macOS. The server sees the system's programs, its own private home folder and the
// folders the policy names, and has no network unless the policy says so. It cannot reach Vantgate's state
// folder, the user's home, or the sockets of Docker, SSH agents and the desktop.
// Anything that keeps the sandbox from working stops the start: there is no quiet fallback.
// shortcut: Unix sockets inside an allowed folder stay reachable on Linux.
// On Windows it is an AppContainer, set up in winbox.ts.
// shortcut: with `network: true` every host can be reached, the local network included.

import { existsSync, mkdirSync, realpathSync, statSync } from 'node:fs';
import { basename, delimiter, dirname, join, sep } from 'node:path';
import { planWindows, windowsLaunch } from './winbox.ts';

export interface Sandbox {
  read: string[];
  write: string[];
  network: boolean;
}

export interface Launch {
  command: string;
  args: string[];
  env: Record<string, string>;
  /** Where to start it, when that is not vantgate's own folder. */
  cwd?: string;
  /** Windows: `args` is a finished command line for cmd.exe and must not be quoted again. */
  verbatim?: boolean;
}

interface Host {
  platform: NodeJS.Platform;
  home: string;
  cwd: string;
  /** Vantgate's own folder and files, hidden whatever else is allowed. */
  own: string[];
  /** The private home folder of this server, kept between starts (package caches, the server's own files). */
  privateHome: string;
}

const inside = (p: string, dir: string) => p === dir || p.startsWith(dir.endsWith(sep) ? dir : dir + sep);

export function which(command: string, path: string): string | undefined {
  if (command.includes(sep)) return existsSync(command) ? command : undefined;
  return path.split(delimiter).filter(Boolean).map((d) => join(d, command)).find(existsSync);
}

/**
 * Where the programs live when they are installed in the home folder (nvm, Volta, a tool cache): readable, or
 * nothing would start. Of the command's own folder also what lies next to it (bin and lib of one Node version),
 * but not of general ones: ~/.local and ~/.cargo hold other programs' data and logins.
 */
function programFolders(command: string, env: Record<string, string>, home: string): string[] {
  const found = which(command, env.PATH ?? '');
  const files = found ? [found, realpathSync(found)] : [];
  const out = new Set<string>();
  for (const dir of (env.PATH ?? '').split(delimiter)) if (inside(dir, home) && dir !== home && existsSync(dir)) out.add(dir);
  for (const dir of files.map((f) => dirname(f))) {
    if (!inside(dir, home) || dir === home) continue;
    const up = dirname(dir);
    const own = basename(dir) === 'bin' && up !== home && basename(up) !== '.local' && (existsSync(join(up, 'lib')) || basename(up) === '.volta');
    out.add(own ? up : dir);
  }
  return [...out];
}

/** The policy's folders, the deeper ones last so that they decide (a read-only folder inside a writable one). */
const folders = (box: Sandbox, programs: string[]) =>
  [...[...programs, ...box.read].map((path) => ({ path, write: false })), ...box.write.map((path) => ({ path, write: true }))].sort((a, b) => a.path.length - b.path.length);

/** The folder the client started us in, when the server may see it, else its private home: a program in a folder it cannot read fails at once. */
const startIn = (box: Sandbox, host: Host, home: string) => ([...box.write, ...box.read].some((p) => inside(host.cwd, p)) ? host.cwd : home);

/** Folders in which other people's and other programs' files lie, hidden on Linux as the home folder is. */
const HIDDEN = ['/tmp', '/var/tmp', '/run', '/mnt', '/media', '/home', '/root'];
/** Whether a server in the sandbox sees `p` only when the policy names it. */
export const hidesPath = (p: string, home: string, platform: NodeJS.Platform) => platform === 'win32' || [home, ...(platform === 'darwin' ? ['/Users', '/Volumes', '/tmp', '/var', '/private'] : HIDDEN)].some((d) => inside(p, d));

function bubblewrap(box: Sandbox, launch: Launch, host: Host, programs: string[]): Launch {
  const hide = (p: string) => (!existsSync(p) ? [] : statSync(p).isDirectory() ? ['--tmpfs', p] : ['--ro-bind', '/dev/null', p]);
  const a = ['--unshare-all', '--die-with-parent', '--new-session', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc'];
  if (box.network) a.push('--share-net');
  // /run holds the sockets of Docker, D-Bus and the desktop; /mnt and /media other disks.
  for (const d of HIDDEN) a.push(...hide(d));
  // Where /etc/resolv.conf points on systems with systemd-resolved.
  if (box.network) a.push('--ro-bind-try', '/run/systemd/resolve', '/run/systemd/resolve');
  a.push('--bind', host.privateHome, host.home);
  const shown = folders(box, programs);
  for (const { path, write } of shown) a.push(write ? '--bind' : '--ro-bind', path, path);
  // Only where something above showed them again: the mount would otherwise leave an empty folder in the private home.
  for (const p of host.own) if (shown.some(({ path }) => inside(p, path)) || ![...HIDDEN, host.home].some((d) => inside(p, d))) a.push(...hide(p));
  a.push('--chdir', startIn(box, host, host.home), '--', launch.command, ...launch.args);
  const { TMPDIR: _, ...env } = launch.env; // /tmp is empty and private in there
  return { command: 'bwrap', args: a, env };
}

function seatbelt(box: Sandbox, launch: Launch, host: Host, programs: string[]): Launch {
  const q = (s: string) => `"${s.replace(/["\\]/g, '\\$&')}"`;
  // Rules see real paths (/tmp is /private/tmp).
  const under = (paths: string[]) => [...new Set(paths.flatMap((p) => [p, realpathSync(p)]))].map((p) => `(subpath ${q(p)})`).join(' ');
  const allow = (what: string, paths: string[]) => (paths.length ? [`(allow ${what} ${under(paths)})`] : []);
  const temp = join(host.privateHome, 'tmp');
  mkdirSync(temp, { recursive: true, mode: 0o700 });
  // The last rule that matches decides.
  const profile = [
    '(version 1)',
    '(allow default)',
    '(deny network*)',
    ...(box.network ? ['(allow network*)', '(deny network-outbound (remote unix-socket))', '(allow network-outbound (literal "/private/var/run/mDNSResponder"))'] : []),
    '(deny file-write*)',
    '(allow file-write* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty") (literal "/dev/dtracehelper"))',
    '(deny file-read* (subpath "/Users") (subpath "/Volumes") (subpath "/private/tmp") (subpath "/private/var/tmp") (subpath "/private/var/folders") (subpath "/private/var/root"))',
    `(deny file-read* ${under([host.home])})`,
    // Programs resolve their own path, which looks at every folder above it: names only, not contents.
    '(allow file-read-metadata)',
    ...folders(box, programs).flatMap(({ path, write }) => (write ? allow('file-read* file-write*', [path]) : [`(deny file-write* ${under([path])})`, ...allow('file-read*', [path])])),
    `(deny file-read* file-write* ${under(host.own.filter(existsSync))})`,
    ...allow('file-read* file-write*', [host.privateHome]),
    `(allow file-read-metadata ${[...new Set([host.privateHome, realpathSync(host.privateHome)].flatMap((p) => [dirname(p), dirname(dirname(p))]))].map((p) => `(literal ${q(p)})`).join(' ')})`,
    // The keychain, and ways to have another program do the work outside the sandbox.
    '(deny mach-lookup (global-name "com.apple.SecurityServer") (global-name "com.apple.securityd.xpc") (global-name "com.apple.coreservices.launchservicesd") (global-name "com.apple.coreservices.appleevents"))',
    '(deny appleevent-send)',
    '(deny job-creation)',
  ].join('\n');
  return { command: '/usr/bin/sandbox-exec', args: ['-p', profile, launch.command, ...launch.args], env: { ...launch.env, HOME: host.privateHome, TMPDIR: temp }, cwd: startIn(box, host, host.privateHome) };
}

/** The command that starts the server inside the sandbox. Throws when that is not possible here. */
export function sandboxed(box: Sandbox, launch: Launch, host: Host): Launch {
  const { platform } = host;
  if (platform !== 'linux' && platform !== 'darwin' && platform !== 'win32') throw new Error('server.sandbox works on Linux, macOS and Windows only; run the server in a container (docker run ...) and remove server.sandbox from the policy');
  for (const p of [...box.read, ...box.write]) if (!existsSync(p)) throw new Error(`server.sandbox names ${p}, which does not exist`);
  if (platform === 'win32') {
    mkdirSync(host.privateHome, { recursive: true, mode: 0o700 });
    const plan = planWindows({ ...box, command: launch.command, args: launch.args, env: launch.env, cwd: host.cwd, privateHome: host.privateHome, own: host.own, programs: [] });
    return windowsLaunch(plan, launch.env);
  }
  const tool = platform === 'linux' ? 'bwrap' : '/usr/bin/sandbox-exec';
  if (!which(tool, launch.env.PATH ?? '')) throw new Error(`server.sandbox needs ${platform === 'linux' ? 'bubblewrap (install the package "bubblewrap" with your package manager)' : tool}, which was not found`);
  mkdirSync(host.privateHome, { recursive: true, mode: 0o700 });
  return (platform === 'linux' ? bubblewrap : seatbelt)(box, launch, host, programFolders(launch.command, launch.env, host.home));
}

/** Server arguments that are existing paths in the home folder which the sandbox hides: usually a forgotten entry. */
export function hiddenArguments(box: Sandbox, args: string[], home: string): string[] {
  return args.filter((a) => inside(a, home) && existsSync(a) && ![...box.read, ...box.write].some((p) => inside(a, p)));
}
