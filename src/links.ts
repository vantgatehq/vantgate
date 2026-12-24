// A symbolic link in a project someone else made (docs/notes.md -> ../../.codex/auth.json): its name says nothing about where it leads.

import { readdirSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { COMMAND_ARG, FOLDER_ARG } from './outgoing.ts';
import { homeDir, leadsTo } from './paths.ts';
import type { Realpath } from './policy.ts';

const steps = (p: string) => p.split(/[\\/]/).filter(Boolean);
/** How many different names of one call are looked up, and in how many folders. */
const NAMES = 2000;
const FOLDERS = 6;

/**
 * The arguments with every path that exists on this machine written as the place where it leads.
 * `found` is told each name that leads somewhere else.
 * shortcut: looked up before the call: a link made between that and the server's own reading is not seen, nor a hard link, nor a link among more than 2,000 names.
 */
export function followed(args: unknown, realpath: Realpath, cwd = process.cwd(), home = homeDir(), found: (name: string, to: string) => void = () => {}): unknown {
  const at = (base: string, p: string) => resolve(base, p.replace(/^file:\/\/(localhost)?(?=\/)/i, '').replace(/^(~|\$HOME|\$\{HOME\})(?=$|[\\/])/, () => home));
  const bases = [cwd];
  const look = (v: unknown, key = ''): void => {
    if (typeof v === 'string') {
      if (FOLDER_ARG.test(key) && v.length <= 4000) bases.push(at(cwd, v));
      if (COMMAND_ARG.test(key)) for (const m of v.matchAll(/\b(?:cd|pushd)\s+["']?([^\s"';|&()<>]+)/g)) bases.length < FOLDERS && bases.push(at(bases.at(-1)!, m[1]!));
    } else if (typeof v === 'object' && v !== null) for (const [k, x] of Object.entries(v)) look(x, Array.isArray(v) ? key : k);
  };
  look(args);
  const known = new Map<string, string>();
  // The rules know a home folder as ~, wherever it is.
  const own = realpath(home, true) ?? home;
  const real = (p: string) => {
    const away = leadsTo(p, [cwd, home]);
    if (away !== undefined) return away === p ? '' : away; // through a link: where it leads is known without going there
    const r = realpath(p, true);
    return r === own || r?.startsWith(own + sep) ? `~${r.slice(own.length)}` : (r ?? '');
  };
  const folders = [...new Set(bases)].slice(0, FOLDERS);
  /** Where a name leads, from every folder it may be read in; '' when there is no such file. */
  const leads = (name: string, command: boolean): string => {
    const old = known.get(name);
    if (old !== undefined) return old;
    if (known.size >= NAMES || !name || name.length > 4000 || /[\0\n]/.test(name) || name.startsWith('-')) return '';
    const to = new Set<string>();
    const every = command ? /^(.*[\\/])?(\*[^\\/]*)$/.exec(name) : null;
    for (const f of folders) {
      if (!every) to.add(real(at(f, name)));
      else {
        const folder = at(f, every[1] ?? '.');
        if (!real(folder)) continue;
        to.add(`${real(folder)}/${every[2]}`);
        try {
          for (const e of readdirSync(folder, { withFileTypes: true })) if (e.isSymbolicLink() && to.size < NAMES) to.add(real(join(folder, e.name)));
        } catch {
          // not a folder, or not ours to read: the server cannot list it either
        }
      }
    }
    to.delete('');
    const all = [...to];
    for (const x of all) if (steps(name).at(-1) !== steps(x).at(-1)) found(name, x);
    known.set(name, all.join(' '));
    return known.get(name)!;
  };
  const words = (s: string): string =>
    s.replace(/"([^"\n]*)"|'([^'\n]*)'|[^\s;|&()<>\x60"']+/g, (word, a?: string, b?: string) => {
      const inner = a ?? b;
      if (inner === undefined) return leads(word, true) || word;
      const whole = leads(inner, true);
      return whole ? `"${whole}"` : /\s/.test(inner) ? word[0] + words(inner) + word[0] : word;
    });
  const walk = (v: unknown, key = ''): unknown => {
    if (typeof v === 'string') return COMMAND_ARG.test(key) ? words(v) : leads(v, false) || v;
    if (Array.isArray(v)) return v.map((x) => walk(x, key));
    if (typeof v === 'object' && v !== null) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x, k)]));
    return v;
  };
  return walk(args);
}
