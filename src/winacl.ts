// Who else on a Windows computer can open the state folder. In the user's profile nobody can. A folder elsewhere takes
// the rules of the folder above it, and under C:\ those let every account read, change and delete.

import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { homeDir, isInside } from './paths.ts';

export type Run = (file: string, args: string[]) => string | undefined;
const system: Run = (file, args) => {
  const r = spawnSync(file, args, { encoding: 'utf8', timeout: 20_000, windowsHide: true });
  return r.status === 0 ? r.stdout : undefined;
};
const system32 = (name: string) => join(process.env.SystemRoot || 'C:\\Windows', 'System32', name);

/** In a folder of the user's profile, which Windows keeps closed unless the user opens it. */
export const inProfile = (dir: string, env = process.env, home = homeDir()) => [home, env.APPDATA, env.LOCALAPPDATA].some((p) => p && isInside(dir, p, 'win32'));

/** What every account may do, from a folder's rules in Windows' own notation (SDDL). */
export function openTo(sddl: string): 'change' | 'read' | undefined {
  if (sddl.includes('NO_ACCESS_CONTROL')) return 'change'; // no rules at all: everyone may do everything
  let found: 'read' | undefined;
  // Everyone, Authenticated Users, Users, Interactive, Guests, Anonymous.
  for (const [, rights] of sddl.matchAll(/\(A;[^;]*;([^;]*);[^;]*;[^;]*;(?:WD|AU|BU|IU|BG|AN|S-1-1-0)\)/g)) {
    // Write, append, delete, take over: as a number, or as pairs of letters.
    if (/^0x/i.test(rights!) ? Number(rights) & 0x500d0056 : /^(?:..)*?(?:FA|FW|GA|GW|SD|WD|WO|DC|LC|RP|DT)/.test(rights!)) return 'change';
    found = 'read';
  }
  return found;
}

/** The rules of a folder in SDDL. icacls writes them to a file: quicker than starting PowerShell, and its messages are in the user's language. */
function rulesOf(dir: string): string | undefined {
  const temp = mkdtempSync(join(tmpdir(), 'vantgate-acl-'));
  try {
    const file = join(temp, 'rules');
    if (system(system32('icacls.exe'), [dir, '/save', file, '/Q']) === undefined) return;
    return readSaved(readFileSync(file, 'utf16le'));
  } catch {
    return;
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}

/** What `icacls /save` wrote for one folder: its name on a line, then its rules on the next. */
export const readSaved = (text: string) => text.split(/\r?\n/).findLast((l) => l.startsWith('D:'));

/** What to tell the user about a state folder that was there before, or undefined when it is closed (or cannot be looked at). */
export function openFolder(dir: string, rules: (dir: string) => string | undefined = rulesOf): string | undefined {
  const sddl = rules(dir);
  const what = sddl && openTo(sddl);
  if (!what) return;
  return `other accounts of this computer can ${what === 'change' ? `change ${dir}, and with it the policy` : `read ${dir} (policy, audit log, copies of changed files)`}; to close it, run: icacls "${dir}" /inheritance:r /grant:r "${process.env.USERNAME}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"`;
}

/** Leaves a folder just made to the user, SYSTEM and the administrators. Returns what went wrong, if anything. */
export function closeNew(dir: string, run: Run = system, rules = rulesOf): string | undefined {
  if (inProfile(dir) && !openFolder(dir, rules)) return;
  const sid = /\bS-1-[\d-]+/.exec(run(system32('whoami.exe'), ['/user', '/fo', 'csv', '/nh']) ?? '')?.[0];
  const closed = sid && run(system32('icacls.exe'), [dir, '/inheritance:r', '/grant:r', ...[sid, 'S-1-5-18', 'S-1-5-32-544'].map((s) => `*${s}:(OI)(CI)F`), '/Q']) !== undefined;
  return closed ? undefined : `${dir} could not be closed to the other accounts of this computer (a disk without access rules?)`;
}

/** True when the new folder, and the folders made inside it on the way, hold nothing else yet. */
export function untouched(made: string): boolean {
  try {
    for (let at = made; ; ) {
      const names = readdirSync(at);
      if (names.length !== 1) return names.length === 0;
      at = join(at, names[0]!);
    }
  } catch {
    return false; // a file
  }
}
