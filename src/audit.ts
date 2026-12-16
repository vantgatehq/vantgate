import { createHash } from 'node:crypto';
import { appendFileSync, closeSync, existsSync, openSync, readFileSync, readSync, rmSync, statSync, writeFileSync } from 'node:fs';

/**
 * Append-only audit log in which every line carries the hash of the line before it, so an
 * edited or deleted line breaks the chain. A small head file records the last hash and the
 * line count, so cutting lines off the end is noticed too.
 */
const GENESIS = '0'.repeat(64);
const sha = (s: string) => createHash('sha256').update(s).digest('hex');

// Several proxies (one per MCP server) share one log, so every write takes a lock file and
// chains onto the line that is really last in the file, not the last one this process wrote.
const LOCK_WAIT_MS = 5000;
const STALE_LOCK_MS = 10000;
const pause = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

function withLock<T>(lock: string, fn: () => T): T {
  const start = Date.now();
  for (;;) {
    try {
      closeSync(openSync(lock, 'wx'));
      break;
    } catch (e) {
      // Windows answers EPERM while another process is still deleting the lock file.
      if (!['EEXIST', 'EPERM', 'EACCES', 'EBUSY'].includes((e as NodeJS.ErrnoException).code!) || Date.now() - start > 2 * LOCK_WAIT_MS) throw e;
      let age = 0;
      try {
        age = Date.now() - statSync(lock).mtimeMs;
      } catch {
        continue; // released between our two calls
      }
      // A writer that died holding the lock would block every proxy forever.
      if (age > STALE_LOCK_MS || Date.now() - start > LOCK_WAIT_MS) {
        try {
          rmSync(lock, { force: true });
        } catch {
          // another process is removing it too
        }
      } else pause(5);
    }
  }
  try {
    return fn();
  } finally {
    rmSync(lock, { force: true });
  }
}

/** The last line of the log and the line count, read from the head file when it agrees with the log. */
function tail(file: string, head: string): { prev: string; count: number } {
  if (!existsSync(file)) return { prev: GENESIS, count: 0 };
  const size = statSync(file).size;
  if (existsSync(head)) {
    try {
      const h = JSON.parse(readFileSync(head, 'utf8'));
      const fd = openSync(file, 'r');
      const len = Math.min(size, 1 << 16);
      const buf = Buffer.alloc(len);
      readSync(fd, buf, 0, len, size - len);
      closeSync(fd);
      const lines = buf.toString('utf8').split('\n').filter(Boolean);
      // The head is trusted only if it names the line that is really last; otherwise count again.
      if (lines.length && sha(lines.at(-1)!) === h.last && Number.isInteger(h.lines)) return { prev: h.last, count: h.lines };
    } catch {
      // fall through and count the whole file
    }
  }
  const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean);
  // shortcut: a log broken before this run is continued, not repaired; `vantgate verify-log` reports it.
  return { prev: lines.length ? sha(lines.at(-1)!) : GENESIS, count: lines.length };
}

export function openAudit(file: string): (entry: Record<string, unknown>) => void {
  const head = `${file}.head`;
  return (entry) =>
    withLock(`${file}.lock`, () => {
      const { prev, count } = tail(file, head);
      const line = JSON.stringify({ ts: new Date().toISOString(), ...entry, prev });
      appendFileSync(file, line + '\n');
      writeFileSync(head, JSON.stringify({ lines: count + 1, last: sha(line) }) + '\n');
    });
}

export interface AuditCheck {
  ok: boolean;
  lines: number;
  /** 1-based line number where the chain breaks, or 0 when the head file disagrees. */
  brokenAt?: number;
  reason?: string;
}

export function verifyAudit(file: string): AuditCheck {
  if (!existsSync(file)) return { ok: true, lines: 0 };
  const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean);
  let prev = GENESIS;
  for (const [i, line] of lines.entries()) {
    let entry: { prev?: unknown };
    try {
      entry = JSON.parse(line);
    } catch {
      return { ok: false, lines: lines.length, brokenAt: i + 1, reason: 'not JSON' };
    }
    if (entry.prev !== prev) return { ok: false, lines: lines.length, brokenAt: i + 1, reason: 'hash chain broken (a line was changed, removed or inserted)' };
    prev = sha(line);
  }
  const headFile = `${file}.head`;
  if (existsSync(headFile)) {
    const head = JSON.parse(readFileSync(headFile, 'utf8'));
    if (head.lines !== lines.length || head.last !== prev)
      return { ok: false, lines: lines.length, brokenAt: 0, reason: 'the log does not end where the head file says (lines cut off the end?)' };
  }
  return { ok: true, lines: lines.length };
}
