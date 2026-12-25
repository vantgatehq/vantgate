import { createHash } from 'node:crypto';
import { appendFileSync, closeSync, existsSync, openSync, readdirSync, readFileSync, readSync, renameSync, statSync, truncateSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { clear, isMine, release, take } from './lock.ts';

/**
 * Append-only audit log in which every line carries the hash of the line before it, so an
 * edited or deleted line breaks the chain. A small head file records the last hash and the
 * line count, so cutting lines off the end is noticed too. The next write would hide that, so before it goes on
 * from a log that does not end where the head says, it records so in a line of its own (`log-changed`).
 * A log that has grown to MAX_BYTES is set aside as audit.1.jsonl, audit.2.jsonl and so on, and the chain goes
 * on in a new file. Nothing is deleted.
 */
const MAX_BYTES = 20 * 1024 * 1024;
const GENESIS = '0'.repeat(64);
const sha = (s: string) => createHash('sha256').update(s).digest('hex');

// Several proxies (one per MCP server) share one log, so every write takes a lock file and
// chains onto the line that is really last in the file, not the last one this process wrote.
const STALE_LOCK_MS = 10_000;
const pause = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

function withLock<T>(lock: string, fn: () => T): T {
  // Not the clock of the day: set back, it would make this wait for hours.
  let seen = -1;
  let since = 0;
  for (const start = performance.now(); !take(lock); pause(5)) {
    const now = performance.now();
    if (now - start > 2 * STALE_LOCK_MS) throw new Error('the audit log is held by another program');
    const st = statSync(lock, { throwIfNoEntry: false });
    if (!st) continue; // let go a moment ago: whoever has it next is not to lose it
    const made = st.mtimeMs;
    if (made !== seen) [seen, since] = [made, now];
    // Without a name it was cut off while it was made, or a version before 0.1.13 holds it, for milliseconds.
    clear(lock, STALE_LOCK_MS, now - since > (st.size === 0 ? 2000 : STALE_LOCK_MS));
  }
  try {
    return fn();
  } finally {
    release(lock);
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

/** The servers (as `start` names them) that ran through vantgate since it was last taken out of the configs. */
export function startedServers(auditText: string): Set<string> {
  const out = new Set<string>();
  for (const line of auditText.split('\n')) {
    if (!/"event":"(start|policy-change)"/.test(line)) continue;
    try {
      const e = JSON.parse(line);
      if (e.event === 'start' && typeof e.server === 'string') out.add(e.server);
      else if (e.via === 'setup' && e.undo) out.clear();
    } catch {
      // a broken line: doctor says so
    }
  }
  return out;
}

/** The whole log as text, or only the files written to since `since`. Empty when there is none. */
export function readAudit(file: string, since = 0): string {
  const files = [...older(file).map((o) => o.file), file].filter((f) => existsSync(f) && statSync(f).mtimeMs >= since);
  try {
    return files.map((f) => readFileSync(f, 'utf8')).join('');
  } catch (e) {
    // shortcut: a text of more than 512 MB, some two million calls, cannot be made; read file by file when somebody has that many.
    if (e instanceof RangeError) throw new Error(`the audit log (${files.length} files) is too large to read at once; move the oldest ${basename(file).replace(/\.jsonl$/, '')}.*.jsonl files to another folder and run this again`);
    throw e;
  }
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

interface Head {
  lines: number;
  last: string;
}
function readHead(file: string): Head | undefined {
  try {
    const h = JSON.parse(readFileSync(`${file}.head`, 'utf8'));
    return Number.isInteger(h.lines) && typeof h.last === 'string' ? h : undefined;
  } catch {
    return undefined;
  }
}
/** Replaced as a whole: a program stopped in between leaves the old one or the new one. */
function writeHead(file: string, h: Head) {
  const text = JSON.stringify(h) + '\n';
  const tmp = `${file}.head.tmp`;
  writeFileSync(tmp, text, { mode: 0o600 });
  try {
    renameSync(tmp, `${file}.head`);
  } catch {
    writeFileSync(`${file}.head`, text, { mode: 0o600 }); // Windows, while something reads it
  }
}

function isJson(line: string): boolean {
  try {
    JSON.parse(line);
    return true;
  } catch {
    return false;
  }
}

/** The lines of a file, and what stands after the last line break: a line that was not written to its end. */
function linesOf(file: string): { lines: string[]; rest: string } {
  const parts = readFileSync(file, 'utf8').split('\n');
  const rest = parts.pop()!;
  return { lines: parts.filter(Boolean), rest };
}

/**
 * Why the log does not end where the head says, if it does not. `before` is the hash the file goes on from, `earlier`
 * the head from just before the lines were read: when it names one of them and the head is past them all by now, the
 * apps went on writing meanwhile. Lines that somebody took away are missing for the earlier head too.
 */
function endProblem(file: string, lines: string[], before: string, earlier?: Head): string | undefined {
  const head = readHead(file);
  const last = lines.length ? sha(lines.at(-1)!) : before;
  if (head?.lines === lines.length && head.last === last) return undefined;
  // The writer was stopped after the line and before the head; a new file may just have been begun.
  const one = lines.length > 1 ? sha(lines.at(-2)!) : before;
  if (lines.length && head?.last === one && (lines.length === 1 || head.lines === lines.length - 1)) return undefined;
  if (!head && !existsSync(`${file}.head`) && lines.length <= 1 && before === GENESIS) return undefined;
  if (earlier && head && head.lines > lines.length && earlier.lines <= lines.length && earlier.last === (earlier.lines ? sha(lines[earlier.lines - 1]!) : before)) return undefined;
  return head ? `it ended after ${head.lines} lines and now has ${lines.length}${head.lines === lines.length ? ', the last of them another one' : ''}` : 'the head file is missing or unreadable';
}

/** The last line of the log and the line count, from the head file when it agrees with the log. */
function tail(file: string): { prev: string; count: number; problem?: string; rest?: number } {
  const older1 = () => {
    const f = older(file).at(-1)?.file;
    const last = f && linesOf(f).lines.at(-1);
    return last ? sha(last) : GENESIS;
  };
  const h = readHead(file);
  if (!existsSync(file)) {
    const prev = older1();
    return { prev, count: 0, problem: h && h.last !== prev ? endProblem(file, [], prev) : undefined };
  }
  const size = statSync(file).size;
  if (h) {
    const fd = openSync(file, 'r');
    const len = Math.min(size, 1 << 16);
    const buf = Buffer.alloc(len);
    readSync(fd, buf, 0, len, size - len);
    closeSync(fd);
    const lines = buf.toString('utf8').split('\n');
    // The head is trusted only if it names the line that is really last; otherwise count again.
    if (lines.length > 1 && lines.pop() === '' && sha(lines.at(-1)!) === h.last) return { prev: h.last, count: h.lines };
  }
  const { lines, rest } = linesOf(file);
  const before = older1();
  const at = (l: string[]) => ({ prev: l.length ? sha(l.at(-1)!) : before, count: l.length, problem: endProblem(file, l, before) });
  // An editor may have taken only the last line break away.
  const whole = rest.endsWith('}') && isJson(rest) && at([...lines, rest]);
  if (whole && !whole.problem) return { ...whole, rest: 0 };
  return { ...at(lines), ...(rest && { rest: Buffer.byteLength(rest) }) };
}

export function openAudit(file: string, maxBytes = MAX_BYTES): (entry: Record<string, unknown>) => void {
  const lock = `${file}.lock`;
  return (entry) =>
    withLock(lock, () => {
      let { prev, count, problem, rest } = tail(file);
      let size = existsSync(file) ? statSync(file).size : 0;
      if (rest) truncateSync(file, (size -= rest)); // half a line, from a power cut or a full disk
      if (count && size >= maxBytes) {
        try {
          renameSync(file, file.replace(/\.jsonl$/, `.${(older(file).at(-1)?.n ?? 0) + 1}.jsonl`));
          count = size = 0;
        } catch {
          // something has it open (Windows): go on in the same file and try again next time
        }
      }
      let text = rest === 0 ? '\n' : '';
      const add = (e: Record<string, unknown>) => {
        const line = JSON.stringify({ ts: new Date().toISOString(), ...e, prev });
        text += line + '\n';
        prev = sha(line);
        count++;
      };
      // shortcut: a log broken before this run is continued, not repaired; `vantgate verify-log` reports it.
      if (problem) add({ event: 'log-changed', reason: problem });
      add(rest ? { ...entry, halfLineRemoved: rest } : entry);
      // A program that slept for long (a closed laptop) may have lost the lock, and another has written since.
      if (!isMine(lock)) throw new Error('the audit log was written by another program meanwhile');
      try {
        appendFileSync(file, text, { mode: 0o600 });
        writeHead(file, { lines: count, last: prev });
      } catch (e) {
        // A full disk takes a part of the line: all of it or nothing.
        if (existsSync(file)) truncateSync(file, size);
        throw e;
      }
    });
}

export interface AuditCheck {
  ok: boolean;
  lines: number;
  /** 1-based line number where the chain breaks, or 0 when the head file disagrees. */
  brokenAt?: number;
  reason?: string;
  /** The line with the break goes on from the same line as the one before it, as two proxies that write at once leave it. A line put in by hand looks the same. */
  twin?: boolean;
  /** The file with the break, when it is one set aside before. */
  file?: string;
  /** Files that came before the oldest one here and are gone. */
  missing?: number;
  /** The hash of the last line. */
  last?: string;
  /** Whether a line with the hash asked for is in the log. */
  found?: boolean;
  /** Bytes of an unfinished line at the end, as a power cut leaves it. It is not part of the log; the next write removes it. */
  unfinished?: number;
  /** Where the clock was first set back by more than a minute, and how often: times after it cannot be compared with those before. */
  clockBack?: { ts: string; before: string; times: number };
}

/**
 * With `expect`, also whether the chain runs through the line with that hash.
 * A proxy may be writing while the log is checked: the line is there and the head file not yet, the head file is half
 * written, or the log was just set aside and a new one begun. Looked at again before it counts as broken.
 */
export function verifyAudit(file: string, expect?: string): AuditCheck {
  for (let tries = 0; ; tries++) {
    const files = older(file).length;
    const check = verifyOnce(file, expect);
    if (check.ok || tries === 2 || (check.brokenAt !== 0 && older(file).length === files)) return check;
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
  }
}

function verifyOnce(file: string, expect?: string): AuditCheck {
  let found = false;
  const before = older(file);
  let total = 0;
  let prev: string | undefined = GENESIS;
  let from: unknown; // what the line before goes on from
  let start = GENESIS; // what the last file goes on from
  let next = 1;
  let ts = '';
  let clockBack: AuditCheck['clockBack'];
  let current: string[] = [];
  let unfinished = 0;
  let head: Head | undefined;
  for (const { file: f, n } of [...before, ...(existsSync(file) ? [{ file, n: (before.at(-1)?.n ?? 0) + 1 }] : [])]) {
    const where = f === file ? {} : { file: f };
    if (f === file) head = readHead(file); // before the lines: see endProblem
    const { lines, rest } = linesOf(f);
    // Half a line at the very end is what a power cut leaves; the next write clears it away.
    if (rest && (f !== file || endProblem(file, lines, prev ?? '', head))) lines.push(rest);
    else unfinished = Buffer.byteLength(rest);
    // Old files may be moved away on purpose; a gap in the middle is a break.
    if (n !== next) {
      if (total) return { ok: false, lines: total, brokenAt: 0, reason: `the file number ${next} is missing`, ...where };
      prev = undefined;
    }
    if (f === file) {
      start = prev ?? '';
      current = lines;
    }
    for (const [i, line] of lines.entries()) {
      const broken = (reason: string) => ({ ok: false, lines: total + lines.length, brokenAt: i + 1, reason, ...where });
      let entry: { prev?: unknown; event?: unknown; reason?: unknown; ts?: unknown };
      try {
        entry = Object(JSON.parse(line));
      } catch {
        return broken('not JSON');
      }
      if (prev !== undefined && entry.prev !== prev) return { ...broken('hash chain broken (a line was changed, removed or inserted)'), ...(entry.prev === from && { twin: true }) };
      if (entry.event === 'log-changed') return broken(`before this line was written, the log was changed: ${String(entry.reason)}`);
      if (typeof entry.ts === 'string') {
        if (Date.parse(ts) - Date.parse(entry.ts) > 60_000) clockBack = { ts: entry.ts, before: ts, ...clockBack, times: (clockBack?.times ?? 0) + 1 };
        ts = entry.ts;
      }
      from = entry.prev;
      prev = sha(line);
      if (prev === expect) found = true;
    }
    total += lines.length;
    next = n + 1;
  }
  const missing = before.length && before[0]!.n > 1 ? { missing: before[0]!.n - 1 } : {};
  const problem = existsSync(file) ? endProblem(file, current, start, head) : total || readHead(file) ? (readHead(file)?.last === prev ? undefined : 'the newest file is missing') : undefined;
  if (problem) return { ok: false, lines: total, brokenAt: 0, reason: `the log does not end where it did after the last write (${problem})`, ...missing };
  return { ok: true, lines: total, ...(total ? { last: prev } : {}), ...(expect === undefined ? {} : { found }), ...missing, ...(unfinished && { unfinished }), ...(clockBack && { clockBack }) };
}
