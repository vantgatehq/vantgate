import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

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
  const save = () => {
    if (!readOnly) writeFileSync(file, JSON.stringify({ server, serverInfo, tools: [...pinned] }, null, 2));
  };
  return {
    startSize: pinned.size,
    check(tool, acceptNew = true) {
      const h = hash(tool);
      const known = pinned.get(tool.name);
      if (known === undefined) {
        if (!acceptNew) return 'added';
        pinned.set(tool.name, h);
        save();
        return 'new';
      }
      return known === h ? 'same' : 'changed';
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
