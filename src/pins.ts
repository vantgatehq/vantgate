import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

export interface Pins {
  check(tool: { name: string }): 'new' | 'same' | 'changed';
}

const canonical = (v: unknown): string =>
  JSON.stringify(v, (_key, x) =>
    typeof x === 'object' && x !== null && !Array.isArray(x)
      ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1)))
      : x,
  );

/**
 * Trust on first use: the first definition seen for a tool is pinned, and any later
 * difference is reported as 'changed'. To accept a change, delete the pins file.
 */
export function openPins(file: string, server: string): Pins {
  // A Map, not an object: tool names come from the server and "__proto__" must not escape pinning.
  const pinned = new Map<string, string>(existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')).tools : []);
  return {
    check(tool) {
      const hash = createHash('sha256').update(canonical(tool)).digest('hex');
      const known = pinned.get(tool.name);
      if (known === undefined) {
        pinned.set(tool.name, hash);
        writeFileSync(file, JSON.stringify({ server, tools: [...pinned] }, null, 2));
        return 'new';
      }
      return known === hash ? 'same' : 'changed';
    },
  };
}
