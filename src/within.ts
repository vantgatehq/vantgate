// A time limit on work that never comes back to the event loop, such as a regular expression on a text made to be slow.
// A timer cannot stop that. Node's vm can, in the middle of a search, for about 0.1 ms a call; a thread takes 130 to start.
import { Script } from 'node:vm';

/** For the checks of one call or answer. An ordinary text of 3 MB needs a third of it at most: more means that it was made to be slow. */
export const LIMIT_MS = 10_000;

// A script sees only what is global.
const KEY = Symbol.for('vantgate.within');
const place = globalThis as { [KEY]?: () => void };
const script = new Script('globalThis[Symbol.for("vantgate.within")]()');

/** What `work` gives, or an error when that takes longer than `ms`. `work` must only read: it may be stopped anywhere, and its catch and finally do not run then. */
export function within<T>(ms: number, work: () => T): T {
  let out!: T;
  const outer = place[KEY];
  place[KEY] = () => void (out = work());
  try {
    script.runInThisContext({ timeout: Math.min(Math.max(1, Math.ceil(ms)), 2 ** 31 - 1) });
  } finally {
    place[KEY] = outer;
  }
  return out;
}

/** Whether an error says that `within` stopped the work. */
export const wasStopped = (e: unknown) => (e as NodeJS.ErrnoException | null)?.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT';
