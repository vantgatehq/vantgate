import { readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { uptime } from 'node:os';
import { join, resolve } from 'node:path';
import { innerCommands, shellCommands, slashed, tooDeep } from './named.ts';
import { scriptLeaks } from './outgoing.ts';
import { elsewhere, homeDir } from './paths.ts';

// A proxy that lets a flagged text through leaves a file with its process number in the state folder, and `vantgate hook`
// asks about more commands while that proxy runs: the shell of the client never passes through a proxy.
// shortcut: another client open at the same time is asked too, and a client started with another state folder (--dir) is not.

let marked = false;
export function markWarned(dir: string) {
  if (marked) return;
  const file = join(dir, `warned-${process.pid}`);
  writeFileSync(file, '', { mode: 0o600 });
  marked = true;
  process.on('exit', () => rmSync(file, { force: true }));
}

const DAY_MS = 864e5;
/** The same for one session of a client, when a hook let a flagged result through (output.ts): no proxy runs there that could stand for it. */
export function markSession(dir: string, session: unknown) {
  if (typeof session !== 'string' || !/^[\w-]{8,64}$/.test(session) || /^\d+$/.test(session)) return;
  try {
    writeFileSync(join(dir, `warned-${session}`), '', { mode: 0o600, flag: 'wx' });
  } catch {
    // marked already, or no state folder
  }
}

const runs = (pid: number) => {
  try {
    return process.kill(pid, 0);
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === 'EPERM';
  }
};

/** When a proxy that runs now, or a hook in this session, first let a flagged text through (ms), or 0. Clears what stopped proxies and old sessions left behind. */
export function warnedSince(dir: string, session?: unknown): number {
  let names: string[];
  try {
    names = readdirSync(dir).filter((n) => /^warned-[\w-]+$/.test(n));
  } catch {
    return 0; // no state folder: no proxy
  }
  let first = 0;
  for (const n of names) {
    const file = join(dir, n);
    try {
      // After a restart of the computer the number belongs to another program.
      const at = statSync(file).mtimeMs;
      if (/\D/.test(n.slice(7))) {
        if (at < Date.now() - DAY_MS) rmSync(file, { force: true });
        else if (n.slice(7) === session && (!first || at < first)) first = at;
        continue;
      }
      if (!runs(Number(n.slice(7))) || at <= Date.now() - uptime() * 1000 - 60_000) rmSync(file, { force: true });
      else if (!first || at < first) first = at;
    } catch {
      // another hook cleared it
    }
  }
  return first;
}

// The time the system keeps of the last change of a file: `touch -d` and `cp -p` do not set it back.
// shortcut: of a file over 1 MB nothing is read, and it passes.
const changedSince = (since: number) => (path: string) => {
  try {
    const s = statSync(path);
    return s.isFile() && s.ctimeMs >= since && s.size <= 1_000_000 ? readFileSync(path, 'utf8') : undefined;
  } catch {
    return undefined;
  }
};

const HOME = /^(?:~|\$HOME)(?=[\\/]|$)/;
const LOOKS = /^\s*(?:cd|pushd|popd|cat|ls|head|tail|less|grep|rg|wc|diff|git|rm|mv|cp|mkdir|chmod|touch|echo|sed|stat|file)\s/;
/** Whether a command runs a script that was written after the warning and sends something out or shows a key; one the script names counts too. */
export function runsNewSender(command: string, cwd: string, since: number, read = changedSince(since)): boolean {
  const seen = new Set<string>();
  const end = Date.now() + 5_000; // a hook that takes too long is passed over, so what is left unread is asked about
  const sends = (text: string, dir: string, depth: number): boolean => {
    const names = new Set(text.match(/[^\s"'`=;|&<>(){},:[\]]+/g));
    for (const n of [...names].slice(0, 2_000)) {
      if (Date.now() > end) return true;
      for (const ending of ['', '.py', '.js', '.ts', '.mjs', '.sh']) {
        const path = resolve(dir, n.replace(HOME, homeDir()) + ending);
        // On Windows a look at //host/share signs in to that host, and the rest of a URL reads like one.
        if (seen.has(path) || /^[\\/]{2}/.test(n) || elsewhere(path)) continue;
        seen.add(path);
        const script = read(path);
        if (script !== undefined && (scriptLeaks(script) || (depth < 2 && sends(script, resolve(path, '..'), depth + 1)))) return true;
      }
    }
    return false;
  };
  const all = slashed(command.slice(0, 100_000));
  for (const s of [all, ...innerCommands(all)]) {
    if (tooDeep(s)) return true;
    const { commands } = shellCommands(s);
    for (const [n, c] of commands.entries()) {
      const part = s.slice(c.start, commands[n + 1]?.start);
      if (!LOOKS.test(part) && c.dirs.some((dir) => sends(`${part}${/\b(npm|pnpm|yarn|bun)\b/.test(part) ? ' package.json' : /\bmake\b/.test(part) ? ' Makefile' : ''}`, resolve(cwd, dir.replace(HOME, homeDir())), 0))) return true;
    }
  }
  return false;
}

