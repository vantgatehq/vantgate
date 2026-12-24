import { mkdirSync, readFileSync, renameSync, rmdirSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { hostname } from 'node:os';

// Lock files for what several proxies change together. The file names the program that holds it, so the lock of one
// that was stopped in the middle is seen at once.
const me = `${hostname()} ${process.pid}`;

function owner(lock: string): string {
  try {
    return readFileSync(lock, 'utf8');
  } catch {
    return '';
  }
}

export const isMine = (lock: string) => owner(lock) === me;

/** Takes the lock, or returns false when another program has it. */
export function take(lock: string): boolean {
  try {
    writeFileSync(lock, me, { flag: 'wx', mode: 0o600 });
    return true;
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code!;
    // Windows answers EPERM while another process is still deleting the lock file.
    if (['EEXIST', 'EPERM', 'EACCES', 'EBUSY'].includes(code)) return false;
    // On a full disk the file is made but stays empty.
    if (code === 'ENOSPC') rmSync(lock, { force: true });
    throw e;
  }
}

export function release(lock: string) {
  if (isMine(lock)) rmSync(lock, { force: true });
}

/** How long ago the holder took the lock or last said that it still has it. */
export const age = (lock: string) => Date.now() - (statSync(lock, { throwIfNoEntry: false })?.mtimeMs ?? Date.now());

/** Says every 2 seconds that the lock is still held, until the returned function is called. */
export function keepFresh(lock: string): () => void {
  const timer = setInterval(() => {
    try {
      if (isMine(lock)) utimesSync(lock, new Date(), new Date());
    } catch {
      // removed at this moment, or a file system without times: then it ages as before
    }
  }, 2000);
  timer.unref();
  return () => clearInterval(timer);
}

/** Removes the lock when its holder is gone, or has had it for longer than `staleMs`. */
export function clear(lock: string, staleMs: number, always = false) {
  const who = owner(lock);
  const [host, pid] = who.split(' ');
  let gone = always || age(lock) > staleMs;
  // In a container that shares this folder the number means nothing here.
  if (!gone && host === hostname() && Number(pid)) {
    try {
      process.kill(Number(pid), 0);
    } catch (e) {
      gone = (e as NodeJS.ErrnoException).code === 'ESRCH';
    }
  }
  if (!gone) return;
  // One at a time: of two that find the same dead lock, the slower one would remove the new lock of the faster.
  // shortcut: a clearer stopped in here leaves its own mark, and two that remove that in the same instant may both go on.
  const mark = `${lock}.clear`;
  try {
    if (!take(mark)) {
      // A mark from later than now, as after the clock was set back, would keep the dead lock for as long as that.
      if (Math.abs(Date.now() - (statSync(mark, { throwIfNoEntry: false })?.mtimeMs ?? Date.now())) > 2000) rmSync(mark, { force: true });
      return;
    }
    try {
      if (owner(lock) === who) rmSync(lock, { force: true });
    } finally {
      release(mark);
    }
  } catch {
    // another process is removing it too
  }
}

/** Writes a file as a whole: when the disk is full or the program is stopped in between, the old text stays. */
export function replaceFile(file: string, text: string) {
  const tmp = `${file}.${process.pid}.tmp`;
  try {
    writeFileSync(tmp, text, { mode: 0o600 });
    try {
      renameSync(tmp, file);
    } catch {
      writeFileSync(file, text, { mode: 0o600 }); // Windows, while something reads it
    }
  } finally {
    rmSync(tmp, { force: true });
  }
}

/**
 * Runs `fn` while holding the folder `<file>.lock`. That is the lock Claude Code takes for its own config (seen with
 * 2.1.356), so neither program writes over what the other has just written. A folder untouched for 10 seconds was left behind.
 */
export function withFolderLock<T>(file: string, fn: () => T): T {
  const lock = `${file}.lock`;
  for (const start = performance.now(); ; Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20)) {
    try {
      mkdirSync(lock);
      break;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e;
      const waited = performance.now() - start;
      if (waited > 20_000) throw new Error('another program holds it; close it and run this again');
      if (Date.now() - (statSync(lock, { throwIfNoEntry: false })?.mtimeMs ?? Date.now()) > 10_000 || waited > 15_000)
        try {
          rmdirSync(lock);
        } catch {
          // gone already
        }
    }
  }
  try {
    return fn();
  } finally {
    rmdirSync(lock);
  }
}
