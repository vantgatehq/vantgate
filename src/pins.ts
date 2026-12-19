import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export type PinState = 'new' | 'added' | 'same' | 'changed';

export interface Pins {
  /** A tool definition, pinned on first sight. */
  /**
   * A tool definition, pinned on first sight. With `acceptNew` false an unknown tool is reported
   * as 'added' and not pinned, so it stays out until it is approved.
   */
  check(tool: { name: string }, acceptNew?: boolean): PinState;
  /** How many tools were pinned when the pins file was opened. */
  readonly startSize: number;
  /** The server's name and version from initialize (or server/discover), pinned on first sight. */
  checkServer(info: unknown): PinState;
  /** Tools held back because their definition changed or they were added: name -> 'changed' | 'added'. */
  pending(): Map<string, 'changed' | 'added'>;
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

/**
 * Trust on first use: the first definition seen for a tool, and the first server name and
 * version, are pinned; any later difference is reported as 'changed'. To accept a change,
 * delete the pins file. With `readOnly` nothing is written (used by `vantgate doctor`).
 */
export function openPins(file: string, server: string, { readOnly = false } = {}): Pins {
  const saved = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {};
  // A Map, not an object: tool names come from the server and "__proto__" must not escape pinning.
  const pinned = new Map<string, string>(saved.tools ?? []);
  let serverInfo: string | undefined = saved.serverInfo;
  // The last definition seen for a held-back tool, so `vantgate pins --accept` can approve exactly that one.
  const pending = new Map<string, { hash: string; kind: 'changed' | 'added' }>(saved.pending ?? []);
  const save = () => {
    if (!readOnly) writeFileSync(file, JSON.stringify({ server, serverInfo, tools: [...pinned], pending: [...pending] }, null, 2));
  };
  const hold = (name: string, h: string, kind: 'changed' | 'added') => {
    const p = pending.get(name);
    if (p?.hash === h && p.kind === kind) return;
    pending.set(name, { hash: h, kind });
    save();
  };
  return {
    startSize: pinned.size,
    check(tool, acceptNew = true) {
      const h = hash(tool);
      const known = pinned.get(tool.name);
      if (known === undefined) {
        if (!acceptNew) {
          hold(tool.name, h, 'added');
          return 'added';
        }
        pinned.set(tool.name, h);
        save();
        return 'new';
      }
      if (known === h) return 'same';
      hold(tool.name, h, 'changed');
      return 'changed';
    },
    pending: () => new Map([...pending].map(([n, p]) => [n, p.kind])),
    accept(name) {
      const p = pending.get(name);
      if (!p) return false;
      pinned.set(name, p.hash);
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
