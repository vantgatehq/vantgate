import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';

/**
 * Append-only audit log in which every line carries the hash of the line before it, so an
 * edited or deleted line breaks the chain. A small head file records the last hash and the
 * line count, so cutting lines off the end is noticed too.
 */
const GENESIS = '0'.repeat(64);
const sha = (s: string) => createHash('sha256').update(s).digest('hex');

export function openAudit(file: string): (entry: Record<string, unknown>) => void {
  const head = `${file}.head`;
  let prev = GENESIS;
  let count = 0;
  if (existsSync(file)) {
    const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean);
    count = lines.length;
    // shortcut: a log broken before this run is continued, not repaired; `mcpwarden verify-log` reports it.
    if (count) prev = sha(lines.at(-1)!);
  }
  return (entry) => {
    const line = JSON.stringify({ ts: new Date().toISOString(), ...entry, prev });
    appendFileSync(file, line + '\n');
    prev = sha(line);
    count++;
    writeFileSync(head, JSON.stringify({ lines: count, last: prev }) + '\n');
  };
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
