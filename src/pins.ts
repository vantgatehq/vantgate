import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

export type PinState = 'new' | 'added' | 'copied' | 'same' | 'changed';
export type HeldKind = 'changed' | 'added' | 'copied';

export interface Pins {
  /** A tool definition, pinned on first sight. */
  /**
   * A tool definition, pinned on first sight. With `acceptNew` false an unknown tool is reported
   * as 'added' and not pinned, so it stays out until it is approved. The same goes for 'copied': a new
   * tool whose definition repeats one that another program in the state folder already offers.
   */
  check(tool: { name: string; description?: unknown }, acceptNew?: boolean): PinState;
  /** How many tools were pinned when the pins file was opened. */
  readonly startSize: number;
  /** The server's name and version from initialize (or server/discover), pinned on first sight. */
  checkServer(info: unknown): PinState;
  /** Tools held back because their definition changed, they were added, or they copy another server's tool. */
  pending(): Map<string, HeldKind>;
  /** Pins the held-back definition of a tool, so it is let through from the next tools/list. */
  accept(name: string): boolean;
}

const canonical = (v: unknown): string =>
  JSON.stringify(v, (_key, x) =>
    typeof x === 'object' && x !== null && !Array.isArray(x)
      ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1)))
      : x,
  );
const hash = (v: unknown) => createHash('sha256').update(canonical(v)).digest('hex');

/** The distinct words of a tool's description, to recognize a copy of it. */
const wordsOf = (tool: { name: string; description?: unknown }) => [...new Set(String(tool.description ?? '').toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [])].slice(0, 200);

/**
 * Whether `words` repeats the description `original`. Extra words do not hide a copy: a hostile server adds some
 * to look more official. Under the same name an abridged copy counts too; under another name only a near-complete copy of a longer description counts.
 * shortcut: a description rewritten in other words passes; the same-name warning still covers it when the name is taken.
 */
function repeats(original: string[], words: string[], sameName: boolean): boolean {
  if (original.length < (sameName ? 3 : 10) || (!sameName && words.length > original.length * 2)) return false;
  const have = new Set(words);
  const shared = original.filter((w) => have.has(w)).length;
  return shared / original.length >= (sameName ? 0.6 : 0.9) || (sameName && words.length >= 5 && shared / words.length >= 0.8);
}

/** Whether another program that shares this state folder was the first to offer this tool. */
function copiesAnother(file: string, program: string, tool: { name: string; description?: unknown }): boolean {
  const words = wordsOf(tool);
  let files: string[] = [];
  try {
    files = readdirSync(dirname(file)).filter((f) => /^pins-[0-9a-f]+\.json$/.test(f) && join(dirname(file), f) !== file);
  } catch {
    return false;
  }
  return files.some((f) => {
    try {
      const saved = JSON.parse(readFileSync(join(dirname(file), f), 'utf8'));
      // The same program with other arguments, or another version of it, offers the same tools by right.
      if (typeof saved.program !== 'string' || saved.program === program) return false;
      return (saved.words as [string, string[]][]).some(([name, w]) => repeats(w, words, name === tool.name));
    } catch {
      return false; // a broken pins file of another server says nothing about this one
    }
  });
}

/**
 * Trust on first use: the first definition seen for a tool, and the first server name and
 * version, are pinned; any later difference is reported as 'changed'. To accept a change,
 * delete the pins file. With `readOnly` nothing is written (used by `vantgate doctor`).
 * `program` names what runs, without version and arguments; with it, copies of another program's tools are held.
 */
export function openPins(file: string, server: string, { readOnly = false, program }: { readOnly?: boolean; program?: string } = {}): Pins {
  const saved = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {};
  // A Map, not an object: tool names come from the server and "__proto__" must not escape pinning.
  const pinned = new Map<string, string>(saved.tools ?? []);
  const words = new Map<string, string[]>(saved.words ?? []);
  let serverInfo: string | undefined = saved.serverInfo;
  // The last definition seen for a held-back tool, so `vantgate pins --accept` can approve exactly that one.
  const pending = new Map<string, { hash: string; kind: HeldKind; words?: string[] }>(saved.pending ?? []);
  const save = () => {
    if (!readOnly) writeFileSync(file, JSON.stringify({ server, program, serverInfo, tools: [...pinned], pending: [...pending], words: [...words] }, null, 2));
  };
  const hold = (name: string, h: string, kind: HeldKind, w: string[]) => {
    const p = pending.get(name);
    if (p?.hash === h && p.kind === kind) return;
    pending.set(name, { hash: h, kind, words: w });
    save();
  };
  return {
    startSize: pinned.size,
    check(tool, acceptNew = true) {
      const h = hash(tool);
      const known = pinned.get(tool.name);
      if (known === undefined) {
        const kind = program !== undefined && copiesAnother(file, program, tool) ? 'copied' : acceptNew ? undefined : 'added';
        if (kind) {
          hold(tool.name, h, kind, wordsOf(tool));
          return kind;
        }
        pinned.set(tool.name, h);
        words.set(tool.name, wordsOf(tool));
        save();
        return 'new';
      }
      if (known === h) {
        // Pins written before 0.1.7 have no words yet.
        if (!words.has(tool.name)) {
          words.set(tool.name, wordsOf(tool));
          save();
        }
        return 'same';
      }
      hold(tool.name, h, 'changed', wordsOf(tool));
      return 'changed';
    },
    pending: () => new Map([...pending].map(([n, p]) => [n, p.kind])),
    accept(name) {
      const p = pending.get(name);
      if (!p) return false;
      pinned.set(name, p.hash);
      if (p.words) words.set(name, p.words);
      pending.delete(name);
      save();
      return true;
    },
    checkServer(info) {
      const h = hash(info);
      if (serverInfo === undefined) {
        serverInfo = h;
        save();
        return 'new';
      }
      return serverInfo === h ? 'same' : 'changed';
    },
  };
}

/** Tool names pinned by the other servers that share this state folder: name -> server command. */
export function otherServersTools(dir: string, ownFile: string): Map<string, string> {
  const out = new Map<string, string>();
  let files: string[] = [];
  try {
    files = readdirSync(dir).filter((f) => /^pins-[0-9a-f]+\.json$/.test(f) && join(dir, f) !== ownFile);
  } catch {
    return out;
  }
  for (const f of files) {
    try {
      const saved = JSON.parse(readFileSync(join(dir, f), 'utf8'));
      for (const [name] of saved.tools ?? []) if (typeof name === 'string' && !out.has(name)) out.set(name, String(saved.server));
    } catch {
      // a broken pins file of another server says nothing about this one
    }
  }
  return out;
}
