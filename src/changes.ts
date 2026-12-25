// File change history: before a call to a tool with `backup: true` reaches the server, the files its
// arguments name are copied into <state>/changes/<session>/, and `vantgate rollback` puts them back.
// Vantgate never deletes or changes a file on its own; only a rollback the user runs does.

import { copyFileSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmdirSync, statSync, unlinkSync, type Stats } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { heldBy } from './held.ts';
import { replaceFile } from './lock.ts';
import { elsewhere, homeDir } from './paths.ts';
import { followLinks } from './setup.ts';

/** Argument names that hold a file path in common MCP file tools: path, file_path, targetFile, new_path, source. */
const PATH_KEY = /(?:(?<!^x)paths?|(?<!pro)files?|filenames?)$|^(?:source|destination|src|dest|dst|target)$/i;
const MAX_BYTES = 20 * 1024 * 1024;

export interface Entry {
  path: string;
  /** What was there before the first call in this session that named it. */
  before: 'file' | 'missing' | 'directory' | 'too-large' | 'elsewhere';
  /** The copy, for a file: a name inside the session folder. */
  copy?: string;
  /** Where the path led at that time: through a link at its end, and without one. Not in lists written before 0.1.20. */
  led?: (string | undefined)[];
  /** Which file it was: a hard link made since leads to another. */
  file?: string;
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

/** Paths named in a tool's arguments: strings or lists of strings, also in the parts of a list, as in files: [{ path, content }], and file:// addresses under any name. */
export function pathsIn(args: unknown): string[] {
  if (typeof args !== 'object' || args === null) return [];
  const out: string[] = [];
  for (const [k, v] of Object.entries(args))
    for (const p of Array.isArray(v) ? v.flat(Infinity) : [v]) {
      // No system has a longer path: that is the text of a file under such a name.
      if (typeof p !== 'string') out.push(...pathsIn(p));
      else if (p && p.length < 32_768 && (PATH_KEY.test(k) || /^file:\/\//i.test(p))) out.push(p);
    }
  return out;
}

/** ~/x and file:///x as the path they stand for. */
function plainPath(p: string): string {
  if (/^file:\/\//i.test(p))
    try {
      return fileURLToPath(p);
    } catch {
      return p; // of another computer, or no address at all
    }
  return p.replace(/^~(?=[\\/])/, () => homeDir());
}

const fileOf = (st: Stats) => `${st.dev}:${st.ino}`;

/** The path in its real folder, not through a link at its own end. */
const placeOf = (path: string) => join(followLinks(dirname(path), false) ?? dirname(path), basename(path));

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
      const fresh = [...new Set(pathsIn(args).map((p) => resolve(cwd, plainPath(p))))].filter((p) => !seen.has(p));
      if (!fresh.length) return { noted: 0, notCopied: 0 };
      let notCopied = 0;
      const added: Entry[] = [];
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      for (const path of fresh) {
        const at = new Date().toISOString();
        let entry: Entry;
        if (elsewhere(path)) entry = { path, before: 'elsewhere', tool, at };
        else if (!existsSync(path)) entry = { path, before: 'missing', led: [placeOf(path)], tool, at };
        else {
          const st = statSync(path);
          if (!st.isDirectory() && !st.isFile()) continue; // a pipe or a device keeps nothing that could be put back
          if (st.isDirectory()) entry = { path, before: 'directory', tool, at };
          else if (st.size > MAX_BYTES) entry = { path, before: 'too-large', tool, at };
          else {
            const copy = `${manifest.entries.length + added.length}.bak`;
            copyFileSync(path, join(dir, copy));
            entry = { path, before: 'file', copy, led: [followLinks(path, false), placeOf(path)], file: fileOf(st), tool, at };
          }
        }
        if (entry.before === 'directory' || entry.before === 'too-large' || entry.before === 'elsewhere') notCopied++;
        added.push(entry);
      }
      replaceFile(join(dir, 'manifest.json'), JSON.stringify({ ...manifest, entries: [...manifest.entries, ...added] }, null, 2));
      // Only now: when a copy or the list failed, the same call tried again is backed up again.
      manifest.entries.push(...added);
      for (const path of fresh) seen.add(path);
      return { noted: added.length, notCopied };
    },
  };
}

/** The recorded sessions, newest first. `broken` is told about each whose list cannot be read. */
export function listSessions(stateDir: string, broken: (session: string) => void = () => {}): Manifest[] {
  const root = join(stateDir, 'changes');
  if (!existsSync(root)) return [];
  return readdirSync(root)
    .filter((s) => existsSync(join(root, s, 'manifest.json')))
    .flatMap((s) => {
      try {
        const m = JSON.parse(readFileSync(join(root, s, 'manifest.json'), 'utf8')) as Manifest;
        if (Array.isArray(m.entries) && m.entries.every((e) => typeof e?.path === 'string') && typeof m.started === 'string') return [{ ...m, session: s }];
      } catch {
        // half a list, from a power cut: the other sessions can still be put back
      }
      broken(s);
      return [];
    })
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
  action: 'restore' | 'delete' | 'remove-folder' | 'skip' | 'failed';
  why: string;
}

/** What a rollback of this session would do, without doing it. */
export function planRollback(stateDir: string, m: Manifest): Step[] {
  const dir = join(stateDir, 'changes', m.session);
  return m.entries.map((e): Step => {
    if (e.before === 'elsewhere') return { path: e.path, action: 'skip', why: 'on another computer, so it was not backed up' };
    // A link put there since would have the old text written, or a file deleted, somewhere else.
    const leads = e.before === 'file' ? followLinks(e.path, false) : placeOf(e.path);
    if (e.led && !e.led.includes(leads)) return { path: e.path, action: 'skip', why: `it leads to ${leads ?? 'another place'} now, through a link made since; ${e.copy ? `put it back by hand from ${join(dir, e.copy)}` : 'look at it by hand'}` };
    const now = existsSync(e.path) ? statSync(e.path) : undefined;
    if (e.before === 'file') {
      const copy = join(dir, e.copy ?? '');
      if (!e.copy || !existsSync(copy)) return { path: e.path, action: 'failed', why: 'its copy is gone' };
      const old = readFileSync(copy);
      if (now?.isFile() && readFileSync(e.path).equals(old)) return { path: e.path, action: 'skip', why: 'unchanged' };
      if (now?.isDirectory()) return { path: e.path, action: 'skip', why: 'a folder is there now; restore it by hand from the backup' };
      if (now && now.nlink > 1 && fileOf(now) !== e.file) return { path: e.path, action: 'skip', why: `it is a hard link to another file now; put it back by hand from ${copy}` };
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
    try {
      if (s.action === 'restore') {
        mkdirSync(resolve(s.path, '..'), { recursive: true });
        copyFileSync(join(dir, e.copy!), s.path);
      } else if (s.action === 'delete') unlinkSync(s.path);
      else if (s.action === 'remove-folder') rmdirSync(s.path);
    } catch (err) {
      // One file that is read-only or open must not keep the others from being put back.
      s.action = 'failed';
      s.why = (err as Error).message;
    }
  }
  if (!steps.some((s) => s.action === 'failed')) m.rolledBack = new Date().toISOString();
  replaceFile(join(dir, 'manifest.json'), JSON.stringify(m, null, 2));
  return steps;
}
