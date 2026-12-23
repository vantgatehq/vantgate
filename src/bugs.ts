import { createHash } from 'node:crypto';
import { arch, platform, release, userInfo } from 'node:os';
import { join } from 'node:path';

/**
 * A local bug database (<state>/bugs.sqlite). When vantgate itself fails (an exception in the
 * gate, a crash), the failure is recorded here automatically, grouped by a fingerprint so the
 * same bug is one row with a count. Nothing leaves the machine: `vantgate bug-report` prints
 * the rows for the user to paste into an issue.
 *
 * What is stored is chosen so a security tool's bug record cannot leak what it guards: the
 * error's type, a message with quoted text and long tokens removed, and stack frames reduced
 * to function and file:line inside vantgate. Never message contents, tool arguments, policy
 * patterns, environment values or secrets.
 */
export interface BugContext {
  /** Where it happened, e.g. "gate.fromClient", "uncaughtException". */
  where: string;
  /** The JSON-RPC method being handled, only when it is one vantgate knows by name. */
  method?: string;
}

export interface BugRow {
  fingerprint: string;
  kind: string;
  where_: string;
  method: string | null;
  message: string;
  stack: string;
  version: string;
  node: string;
  os: string;
  first_seen: string;
  last_seen: string;
  count: number;
  /** How much of `count` has already been shared with the collector. */
  sent: number;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS bugs (
  fingerprint TEXT NOT NULL,
  version     TEXT NOT NULL,
  kind        TEXT NOT NULL,
  where_      TEXT NOT NULL,
  method      TEXT,
  message     TEXT NOT NULL,
  stack       TEXT NOT NULL,
  node        TEXT NOT NULL,
  os          TEXT NOT NULL,
  first_seen  TEXT NOT NULL,
  last_seen   TEXT NOT NULL,
  count       INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (fingerprint, version)
)`;

/** Strips anything that could carry user data out of an error message. */
export function scrubMessage(message: string): string {
  // Everything from the first to the last quote of each kind goes: a JSON snippet such as
  // "{"token":"..."}" has quotes inside quotes, so pairing them one by one would leak.
  for (const q of ['"', "'", '`']) {
    const a = message.indexOf(q);
    const b = message.lastIndexOf(q);
    if (a >= 0 && b > a) message = `${message.slice(0, a)}"…"${message.slice(b + 1)}`;
  }
  return message
    .replace(/\S{40}\S*/g, '…') // long tokens: base64, hashes, keys, long paths
    .replace(/[A-Za-z]:[\\/][^\s:]*|\/(?:[^\s/:]+\/)+[^\s:]*/g, '<path>') // file paths
    .slice(0, 300);
}

/** Replaces the home folder and the user name, which appear in every path. */
export function anonymize(text: string, home: string): string {
  let out = text;
  for (const h of new Set([home, home.replace(/\\/g, '/'), home.replace(/\\/g, '\\\\')])) if (h) out = out.split(h).join('~');
  let name = '';
  try {
    name = userInfo().username;
  } catch {
    // no user name available
  }
  if (name.length >= 3) out = out.replace(new RegExp(name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi'), '<user>');
  return out;
}

/** Keeps only vantgate's own frames, as "function file.ts:line". */
export function scrubStack(stack: string | undefined): string {
  if (!stack) return '';
  const frames: string[] = [];
  for (const line of stack.split('\n').slice(1)) {
    const m = /at (?:(.+?) \()?.*?[\\/](src|dist)[\\/]([\w.-]+\.(?:ts|js)):(\d+)/.exec(line.slice(0, 1000)); // a line of the message may be of any length
    if (m) frames.push(`${m[1] ?? '<anonymous>'} ${m[3]}:${m[4]}`);
  }
  return frames.slice(0, 12).join('\n');
}

export const osName = () => `${platform()} ${release()} ${arch()}`;
export const asError = (e: unknown) => (e instanceof Error ? e : new Error(String(e)));

export function fingerprint(kind: string, where: string, stack: string, message: string): string {
  // Line numbers move between versions, so the fingerprint uses function and file only; the
  // message's digits are dropped so "position 12" and "position 40" are the same bug.
  const frames = stack.replace(/:\d+/g, '');
  return createHash('sha256').update(`${kind}|${where}|${frames}|${message.replace(/\d+/g, '#')}`).digest('hex').slice(0, 16);
}

export interface BugStore {
  record(error: unknown, ctx: BugContext): void;
  list(limit?: number): BugRow[];
  /** Rows with occurrences not yet shared. */
  unsent(limit?: number): BugRow[];
  markSent(rows: Pick<BugRow, 'fingerprint' | 'version' | 'count'>[]): void;
  close(): void;
}

/**
 * Opens (creating if needed) the bug database in the state folder. node:sqlite is loaded on
 * demand so a normal run never pays for it, and so Node versions that mark it experimental
 * only print their warning when a bug is actually being recorded or read. Callers open it
 * on the first bug, not at startup.
 */
export function openBugStore(stateDir: string, version: string): BugStore {
  // Synchronous on purpose: a crash handler has to record before the process exits.
  const { DatabaseSync } = process.getBuiltinModule('node:sqlite') as typeof import('node:sqlite');
  const db = new DatabaseSync(join(stateDir, 'bugs.sqlite'));
  db.exec(SCHEMA);
  // Added after 0.1.0's first schema; older databases get the column on open.
  const columns = db.prepare('PRAGMA table_info(bugs)').all() as { name: string }[];
  if (!columns.some((c) => c.name === 'sent')) db.exec('ALTER TABLE bugs ADD COLUMN sent INTEGER NOT NULL DEFAULT 0');
  const upsert = db.prepare(`
    INSERT INTO bugs (fingerprint, version, kind, where_, method, message, stack, node, os, first_seen, last_seen)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (fingerprint, version) DO UPDATE SET count = count + 1, last_seen = excluded.last_seen`);
  const os = osName();
  return {
    record(error, ctx) {
      const e = asError(error);
      const kind = e.name || 'Error';
      const message = scrubMessage(e.message);
      const stack = scrubStack(e.stack);
      const now = new Date().toISOString();
      upsert.run(fingerprint(kind, ctx.where, stack, message), version, kind, ctx.where, ctx.method ?? null, message, stack, process.versions.node, os, now, now);
    },
    list(limit = 20) {
      return db.prepare('SELECT * FROM bugs ORDER BY last_seen DESC LIMIT ?').all(limit) as unknown as BugRow[];
    },
    unsent(limit = 50) {
      return db.prepare('SELECT * FROM bugs WHERE count > sent ORDER BY last_seen DESC LIMIT ?').all(limit) as unknown as BugRow[];
    },
    markSent(rows) {
      const mark = db.prepare('UPDATE bugs SET sent = ? WHERE fingerprint = ? AND version = ?');
      for (const r of rows) mark.run(r.count, r.fingerprint, r.version);
    },
    close: () => db.close(),
  };
}
