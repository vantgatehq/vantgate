// A symbolic link in a project someone else made (docs/notes.md -> ../../.codex/auth.json): its name says nothing about where it leads.

import { readdirSync, statSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { COMMAND_ARG, FOLDER_ARG, NAME_ARG, SEARCH_ARG } from './outgoing.ts';
import { elsewhere, homeDir, leadsTo, undotted } from './paths.ts';
import type { Realpath } from './policy.ts';

const steps = (p: string) => p.split(/[\\/]/).filter(Boolean);
const isFolder = (p: string): boolean => {
  try {
    return !elsewhere(p) && statSync(p).isDirectory(); // on another computer nothing is looked at, not even whether it is there
  } catch {
    return false;
  }
};
/** A word that the shell makes a list of files of: its folder, how they start, the rest: docs/n*, docs/{a,b}.md. The {} of xargs is not one. */
const MANY = /^(.*[\\/])?((?:[^\\/*?[{]|\{(?![^\\/{}]*(?:,|\.\.)))*)((?:[*?[]|\{[^\\/{}]*(?:,|\.\.))[^\\/]*)$/;
/** Whether such a word may stand for this link. In doubt it does. */
const mayMean = (link: string, start: string, rest: string): boolean =>
  rest.startsWith('{') ? rest.slice(1).split('}')[0]!.split(',').some((x) => link.startsWith(start + x.replace(/(?:[*?[]|\.\.).*/, ''))) : link.startsWith(start) && (start !== '' || rest.startsWith('*') || !link.startsWith('.'));
/** How many different names of one call are looked up, and in how many folders. */
const NAMES = 2000;
const FOLDERS = 20;

/**
 * The arguments with every path that exists on this machine written as the place where it leads.
 * `found` is told each name that leads somewhere else.
 * shortcut: looked up before the call: a link made between that and the server's own reading is not seen, nor a hard link, nor a link among more than 2,000 names.
 */
export function followed(args: unknown, realpath: Realpath, cwd = process.cwd(), home = homeDir(), found: (name: string, to: string) => void = () => {}, platform = process.platform): unknown {
  const at = (base: string, p: string) => resolve(base, p.replace(/^file:(?:\/\/(?:localhost(?=\/))?)?/i, '').replace(/^(?:\$PWD|\$\{PWD\}|\$\(pwd\)|\x60pwd\x60)(?=$|[\\/])/, '.').replace(/^(~|\$HOME|\$\{HOME\})(?=$|[\\/])/, () => home));
  const bases = new Set([cwd]);
  const commands: string[] = [];
  const look = (v: unknown, key = ''): void => {
    if (typeof v === 'string') {
      if (FOLDER_ARG.test(key) && v.length <= 4000) bases.add(at(cwd, v));
      if (COMMAND_ARG.test(key)) commands.push(v);
    } else if (typeof v === 'object' && v !== null) for (const [k, x] of Object.entries(v)) look(x, Array.isArray(v) ? key : k);
  };
  look(args);
  for (const start of [...bases].slice(0, 5)) {
    let now = start;
    for (const c of commands) for (const m of c.matchAll(/\b(?:cd|pushd)\s+["']?([^\s"';|&()<>]+)/g)) if (bases.size < FOLDERS) bases.add((now = at(now, m[1]!)));
  }
  const known = new Map<string, string>();
  // The rules know a home folder as ~, wherever it is.
  const own = realpath(home, true) ?? home;
  const short = (p: string) => {
    const root = [own, home].find((h) => p === h || p.startsWith(h + sep));
    return root === undefined ? p : `~${p.slice(root.length)}`;
  };
  const real = (p: string, make = true): string => {
    const bare = platform === 'win32' ? undotted(p, true) : p;
    return realOf(p, make) || (bare === p ? '' : realOf(bare, make));
  };
  const realOf = (p: string, make: boolean): string => {
    const away = leadsTo(p, [cwd, home]);
    if (away !== undefined) return away === p ? '' : away; // through a link: where it leads is known without going there
    const r = realpath(p, true);
    if (r !== undefined) return short(r);
    // A file that is to be made in a folder that is a link: build/pre-commit, where build leads to .git/hooks.
    const made = make ? realpath(p, false) : undefined;
    return made === undefined || short(made) === short(p) ? '' : short(made);
  };
  const folders = [...bases].slice(0, FOLDERS);
  const listed = new Map<string, string[]>();
  /** The links in a folder; none when it is no folder, or not ours to read: the server cannot list it either. */
  const linksIn = (folder: string): string[] => {
    if (!listed.has(folder))
      try {
        listed.set(folder, elsewhere(folder) ? [] : readdirSync(folder, { withFileTypes: true }).filter((e) => e.isSymbolicLink()).map((e) => e.name));
      } catch {
        listed.set(folder, []);
      }
    return listed.get(folder)!;
  };
  /** Where a name leads, from every folder it may be read in; '' when there is no such file. */
  const leads = (name: string, command: boolean, file = false, quoted = false): string => {
    const id = `${command} ${file} ${quoted} ${name}`; // docs/* is a list of files in a command, and only there
    const old = known.get(id);
    if (old !== undefined) return old;
    if (known.size >= NAMES || !name || name.length > 4000 || /[\0\n]/.test(name) || name.startsWith('-')) return '';
    const to = new Set<string>();
    const every = command ? (quoted ? /^(.*[\\/])?()(\*[^\\/]*)$/ : MANY).exec(name) : null;
    for (const f of folders) {
      if (!every) {
        // In a folder that a cd goes to a path whose own folder is there is one, too: cd a && cp x link/authorized_keys.
        // In a folder of another argument only the name of a file is one to be made: not a word of a command or of a search, nor that folder itself.
        to.add(real(at(f, name), f === cwd || (file && f !== at(cwd, name) && (isFolder(dirname(at(f, name))) || (isFolder(f) && !elsewhere(at(cwd, name)) && realpath(at(cwd, name), true) === undefined))) || (command && /[\\/][^\\/]/.test(name) && isFolder(dirname(at(f, name))))));
      } else {
        const folder = at(f, every[1] ?? '.');
        const there = real(folder);
        if (!there) continue;
        if (every[3]!.startsWith('*') || there !== short(folder)) to.add(`${there}/${every[2]}${every[3]}`);
        for (const e of linksIn(folder)) if (mayMean(e, every[2]!, every[3]!) && to.size < NAMES) to.add(real(join(folder, e)));
      }
    }
    to.delete('');
    const all = [...to];
    const written = new Set(folders.map((f) => short(at(f, name)).toLowerCase()));
    for (const x of all) if (!written.has(x.toLowerCase())) found(name, x);
    const end = /[^\\/][\\/]$/.test(name) ? '/' : ''; // "into this folder", which some rules go by
    known.set(id, all.map((x) => x + end).join(' '));
    return known.get(id)!;
  };
  const words = (s: string): string =>
    s.replace(/"([^"\n]*)"|'([^'\n]*)'|[^\s;|&()<>\x60"']+/g, (word, a?: string, b?: string) => {
      const inner = a ?? b;
      if (inner === undefined) return leads(word, true) || word;
      const whole = leads(inner, true, false, true);
      return whole ? `"${whole}"` : /\s/.test(inner) ? word[0] + words(inner) + word[0] : word;
    });
  const walk = (v: unknown, key = ''): unknown => {
    if (typeof v === 'string') return COMMAND_ARG.test(key) ? words(v) : leads(v, false, NAME_ARG.test(key) && !SEARCH_ARG.test(key) && !/[*?]/.test(v)) || v;
    if (Array.isArray(v)) return v.map((x) => walk(x, key));
    if (typeof v === 'object' && v !== null) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x, k)]));
    return v;
  };
  return walk(args);
}
