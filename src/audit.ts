import { createHash } from 'node:crypto';
import { appendFileSync, closeSync, existsSync, openSync, readdirSync, readFileSync, readSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';

/**
 * Append-only audit log in which every line carries the hash of the line before it, so an
 * edited or deleted line breaks the chain. A small head file records the last hash and the
 * line count, so cutting lines off the end is noticed too.
 * A log that has grown to MAX_BYTES is set aside as audit.1.jsonl, audit.2.jsonl and so on, and the chain goes
 * on in a new file. Nothing is deleted.
 */
const MAX_BYTES = 20 * 1024 * 1024;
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

/** The files set aside before this one, the oldest first. */
function older(file: string): { file: string; n: number }[] {
  const stem = basename(file).replace(/\.jsonl$/, '');
  if (!existsSync(dirname(file))) return [];
  return readdirSync(dirname(file))
    .flatMap((f) => (f.startsWith(`${stem}.`) && /^\.\d+\.jsonl$/.test(f.slice(stem.length)) ? [{ file: join(dirname(file), f), n: Number(f.slice(stem.length + 1, -6)) }] : []))
    .sort((a, b) => a.n - b.n);
}

/** The whole log as text, or only the files written to since `since`. Empty when there is none. */
export function readAudit(file: string, since = 0): string {
  return [...older(file).map((o) => o.file), file].filter((f) => existsSync(f) && statSync(f).mtimeMs >= since).map((f) => readFileSync(f, 'utf8')).join('');
}

/** The entries on settings (start, pins, policy-change), the newest first. Any other line a proxy wrote comes as { program: true }, unread. */
export function* newestFirst(file: string): Generator<Record<string, unknown>> {
  for (const f of [file, ...older(file).map((o) => o.file).reverse()]) {
    if (!existsSync(f)) continue;
    for (const line of readFileSync(f, 'utf8').split('\n').reverse()) {
      if (!line) continue;
      if (!/"event":"(start|pins|policy-change)"/.test(line)) {
        if (line.includes('"program":')) yield { program: true };
        continue;
      }
      try {
        yield JSON.parse(line);
      } catch {
        // a damaged line: verify-log reports it
      }
    }
  }
}

/** The last line of the log and the line count, read from the head file when it agrees with the log. */
function tail(file: string, head: string): { prev: string; count: number } {
  if (!existsSync(file)) {
    const before = older(file).at(-1);
    return { prev: before ? tail(before.file, '').prev : GENESIS, count: 0 };
  }
  const size = statSync(file).size;
  if (head && existsSync(head)) {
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

export function openAudit(file: string, maxBytes = MAX_BYTES): (entry: Record<string, unknown>) => void {
  const head = `${file}.head`;
  return (entry) =>
    withLock(`${file}.lock`, () => {
      let { prev, count } = tail(file, head);
      if (count && statSync(file).size >= maxBytes) {
        try {
          renameSync(file, file.replace(/\.jsonl$/, `.${(older(file).at(-1)?.n ?? 0) + 1}.jsonl`));
          count = 0;
        } catch {
          // something has it open (Windows): go on in the same file and try again next time
        }
      }
      const line = JSON.stringify({ ts: new Date().toISOString(), ...entry, prev });
      appendFileSync(file, line + '\n', { mode: 0o600 });
      writeFileSync(head, JSON.stringify({ lines: count + 1, last: sha(line) }) + '\n', { mode: 0o600 });
    });
}

export interface AuditCheck {
  ok: boolean;
  lines: number;
  /** 1-based line number where the chain breaks, or 0 when the head file disagrees. */
  brokenAt?: number;
  reason?: string;
  /** The file with the break, when it is one set aside before. */
  file?: string;
  /** Files that came before the oldest one here and are gone. */
  missing?: number;
  /** The hash of the last line. */
  last?: string;
  /** Whether a line with the hash asked for is in the log. */
  found?: boolean;
}

/** With `expect`, also whether the chain runs through the line with that hash. */
/** A proxy may be writing while the log is checked: the line is there and the head file not yet, or the head file is half written. Looked at again before it counts as broken. */
export function verifyAudit(file: string, expect?: string): AuditCheck {
  for (let tries = 0; ; tries++) {
    const check = verifyOnce(file, expect);
    if (check.ok || check.brokenAt !== 0 || tries === 2) return check;
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
  }
}

function verifyOnce(file: string, expect?: string): AuditCheck {
  let found = false;
  const before = older(file);
  let total = 0;
  let prev: string | undefined = GENESIS;
  let count = 0;
  let next = 1;
  for (const { file: f, n } of [...before, ...(existsSync(file) ? [{ file, n: (before.at(-1)?.n ?? 0) + 1 }] : [])]) {
    const where = f === file ? {} : { file: f };
    const lines = readFileSync(f, 'utf8').split('\n').filter(Boolean);
    // Old files may be moved away on purpose; a gap in the middle is a break.
    if (n !== next) {
      if (total) return { ok: false, lines: total, brokenAt: 0, reason: `the file number ${next} is missing`, ...where };
      prev = undefined;
    }
    for (const [i, line] of lines.entries()) {
      let entry: { prev?: unknown };
      try {
        entry = JSON.parse(line);
      } catch {
        return { ok: false, lines: total + lines.length, brokenAt: i + 1, reason: 'not JSON', ...where };
      }
      if (prev !== undefined && entry.prev !== prev) return { ok: false, lines: total + lines.length, brokenAt: i + 1, reason: 'hash chain broken (a line was changed, removed or inserted)', ...where };
      prev = sha(line);
      if (prev === expect) found = true;
    }
    total += lines.length;
    count = lines.length;
    next = n + 1;
  }
  const missing = before.length && before[0]!.n > 1 ? { missing: before[0]!.n - 1 } : {};
  const headFile = `${file}.head`;
  if (existsSync(headFile)) {
    let head: { lines?: number; last?: string } | undefined;
    try {
      head = JSON.parse(readFileSync(headFile, 'utf8'));
    } catch {
      // empty or half written: reported as a log that does not end where it says
    }
    if (head?.lines !== count || head?.last !== prev) return { ok: false, lines: total, brokenAt: 0, reason: 'the log does not end where the head file says (lines cut off the end?)', ...missing };
  }
  return { ok: true, lines: total, ...(total ? { last: prev } : {}), ...(expect === undefined ? {} : { found }), ...missing };
}
