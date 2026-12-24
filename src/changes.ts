// File change history: before a call to a tool with `backup: true` reaches the server, the files its
// arguments name are copied into <state>/changes/<session>/, and `vantgate rollback` puts them back.
// Vantgate never deletes or changes a file on its own; only a rollback the user runs does.

import { copyFileSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmdirSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { heldBy } from './held.ts';
import { elsewhere } from './paths.ts';

/** Argument names that hold a file path in common MCP file tools. */
const PATH_KEYS = new Set(['path', 'paths', 'source', 'destination', 'src', 'dest', 'file', 'files', 'filePath', 'file_path', 'filename', 'target']);
const MAX_BYTES = 20 * 1024 * 1024;

export interface Entry {
  path: string;
  /** What was there before the first call in this session that named it. */
  before: 'file' | 'missing' | 'directory' | 'too-large' | 'elsewhere';
  /** The copy, for a file: a name inside the session folder. */
  copy?: string;
  tool: string;
  at: string;
}

export interface Manifest {
  session: string;
  server: string;
  started: string;
  entries: Entry[];
  rolledBack?: string;
}

/** Paths named in a tool's arguments (top level, strings or lists of strings). */
export function pathsIn(args: unknown): string[] {
  if (typeof args !== 'object' || args === null || Array.isArray(args)) return [];
  const out: string[] = [];
  for (const [k, v] of Object.entries(args)) {
    if (!PATH_KEYS.has(k)) continue;
    for (const p of Array.isArray(v) ? v : [v]) if (typeof p === 'string' && p) out.push(p);
  }
  return out;
}

export function openChanges(stateDir: string, server: string, cwd = process.cwd()) {
  const session = new Date().toISOString().replace(/[:.]/g, '-') + `-${process.pid}`;
  const dir = join(stateDir, 'changes', session);
  const manifest: Manifest = { session, server, started: new Date().toISOString(), entries: [] };
  const seen = new Set<string>();
  return {
    session,
    /**
     * Copies what the call may change. Throws if a copy fails, so the call is not sent unprotected.
     * Returns how many paths it noted and how many of those have no copy (a folder, a file over 20 MB, or a file on another computer).
     */
    backup(tool: string, args: unknown): { noted: number; notCopied: number } {
      const fresh = pathsIn(args)
        .map((p) => resolve(cwd, p))
        .filter((p) => !seen.has(p));
      if (!fresh.length) return { noted: 0, notCopied: 0 };
      let notCopied = 0;
      const before = manifest.entries.length;
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      for (const path of fresh) {
        const at = new Date().toISOString();
        let entry: Entry;
        seen.add(path);
        if (elsewhere(path)) entry = { path, before: 'elsewhere', tool, at };
        else if (!existsSync(path)) entry = { path, before: 'missing', tool, at };
        else {
          const st = statSync(path);
          if (!st.isDirectory() && !st.isFile()) continue; // a pipe or a device keeps nothing that could be put back
          if (st.isDirectory()) entry = { path, before: 'directory', tool, at };
          else if (st.size > MAX_BYTES) entry = { path, before: 'too-large', tool, at };
          else {
            const copy = `${manifest.entries.length}.bak`;
            copyFileSync(path, join(dir, copy));
            entry = { path, before: 'file', copy, tool, at };
          }
        }
        if (entry.before === 'directory' || entry.before === 'too-large' || entry.before === 'elsewhere') notCopied++;
        manifest.entries.push(entry);
      }
      writeFileSync(join(dir, 'manifest.json'), JSON.stringify(manifest, null, 2));
      return { noted: manifest.entries.length - before, notCopied };
    },
  };
}

export function listSessions(stateDir: string): Manifest[] {
  const root = join(stateDir, 'changes');
  if (!existsSync(root)) return [];
  return readdirSync(root)
    .filter((s) => existsSync(join(root, s, 'manifest.json')))
    .map((s) => ({ ...(JSON.parse(readFileSync(join(root, s, 'manifest.json'), 'utf8')) as Manifest), session: s }))
    .sort((a, b) => b.started.localeCompare(a.started));
}

/** What on the way to a session, or in it, an account other than root owns, can write or can swap. */
export function openToOthers(stateDir: string, session: string): string | undefined {
  const root = resolve(stateDir, 'changes');
  const dir = join(root, session);
  const open = heldBy(dir);
  if (open) return open;
  // A copy keeps the mode of its file, which matters only where others can reach it.
  const reached = [resolve(stateDir), root, dir].every((d) => statSync(d).mode & 0o011);
  for (const f of readdirSync(dir).map((n) => join(dir, n))) {
    const st = lstatSync(f);
    if (st.uid !== 0 || !st.isFile() || (reached && st.mode & 0o022)) return f;
  }
}

export interface Step {
  path: string;
  action: 'restore' | 'delete' | 'remove-folder' | 'skip';
  why: string;
}

/** What a rollback of this session would do, without doing it. */
export function planRollback(stateDir: string, m: Manifest): Step[] {
  const dir = join(stateDir, 'changes', m.session);
  return m.entries.map((e): Step => {
    if (e.before === 'elsewhere') return { path: e.path, action: 'skip', why: 'on another computer, so it was not backed up' };
    const now = existsSync(e.path) ? statSync(e.path) : undefined;
    if (e.before === 'file') {
      const old = readFileSync(join(dir, e.copy!));
      if (now?.isFile() && readFileSync(e.path).equals(old)) return { path: e.path, action: 'skip', why: 'unchanged' };
      if (now?.isDirectory()) return { path: e.path, action: 'skip', why: 'a folder is there now; restore it by hand from the backup' };
      return { path: e.path, action: 'restore', why: now ? 'changed since the backup' : 'deleted since the backup' };
    }
    if (e.before === 'missing') {
      if (!now) return { path: e.path, action: 'skip', why: 'still missing' };
      if (now.isDirectory()) return readdirSync(e.path).length ? { path: e.path, action: 'skip', why: 'a new folder that is not empty' } : { path: e.path, action: 'remove-folder', why: 'created in the session' };
      return { path: e.path, action: 'delete', why: 'created in the session' };
    }
    return { path: e.path, action: 'skip', why: e.before === 'directory' ? 'a folder; only files are backed up' : 'larger than 20 MB, so it was not backed up' };
  });
}

export function rollback(stateDir: string, m: Manifest): Step[] {
  const dir = join(stateDir, 'changes', m.session);
  const steps = planRollback(stateDir, m);
  for (const s of steps) {
    const e = m.entries.find((x) => x.path === s.path)!;
    if (s.action === 'restore') {
      mkdirSync(resolve(s.path, '..'), { recursive: true });
      copyFileSync(join(dir, e.copy!), s.path);
    } else if (s.action === 'delete') unlinkSync(s.path);
    else if (s.action === 'remove-folder') rmdirSync(s.path);
  }
  m.rolledBack = new Date().toISOString();
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify(m, null, 2));
  return steps;
}
