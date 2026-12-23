import { readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { uptime } from 'node:os';
import { join } from 'node:path';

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

const runs = (pid: number) => {
  try {
    return process.kill(pid, 0);
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === 'EPERM';
  }
};

/** Whether a proxy that runs now has let a flagged text through. Clears what stopped proxies left behind. */
export function isWarned(dir: string): boolean {
  let names: string[];
  try {
    names = readdirSync(dir).filter((n) => /^warned-\d+$/.test(n));
  } catch {
    return false; // no state folder: no proxy
  }
  return names.filter((n) => {
    const file = join(dir, n);
    try {
      // After a restart of the computer the number belongs to another program.
      if (runs(Number(n.slice(7))) && statSync(file).mtimeMs > Date.now() - uptime() * 1000 - 60_000) return true;
      rmSync(file, { force: true });
    } catch {
      // another hook cleared it
    }
    return false;
  }).length > 0;
}
