// What root may do in a state folder that another account of this computer holds. That account can put a link in the place of any
// file there, and root would write wherever it leads. One check for all commands, made before the folder is used.
import { lstatSync, readdirSync, readFileSync, readlinkSync, realpathSync, statSync, type Stats } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const asRoot = () => process.getuid?.() === 0;

/** In a container of an ordinary user (rootless, bubblewrap) the files of accounts outside it, the real root's among them, all show as 65534. No account in there has them. */
const OUTSIDE = (() => {
  try {
    const maps = readFileSync('/proc/self/uid_map', 'utf8').trim().split('\n').map((l) => l.trim().split(/\s+/).map(Number));
    return maps.some(([from, , n]) => 65534 >= from! && 65534 < from! + n!) ? -1 : 65534;
  } catch {
    return -1; // no Linux
  }
})();
/** Whose file it is, when it is of an account other than root. */
const other = (st: Stats) => (st.uid === 0 || st.uid === OUTSIDE ? undefined : st.uid);

/** What on the way to `path`, or `path` itself, another account owns or can swap. What does not exist yet is not looked at. */
export function heldBy(path: string, left = 40): string | undefined {
  const above = dirname(path);
  const open = above === path ? undefined : heldBy(above, left);
  if (open) return open;
  const st = lstatSync(path, { throwIfNoEntry: false });
  if (!st) return undefined;
  if (other(st) !== undefined || !left) return path;
  if (st.isSymbolicLink()) return heldBy(resolve(realpathSync(above), readlinkSync(path)), left - 1);
  // In a folder with the sticky bit (/tmp) nobody can swap what is root's.
  if (st.isDirectory() && !(st.mode & 0o1000) && (st.mode & 0o002 || (st.mode & 0o020 && st.gid !== 0))) return path;
}

/** Whether root can change the mode of this folder without following a link of another account. True for everybody else. */
export const rootOwns = (dir: string): boolean => !asRoot() || !heldBy(resolve(dir)) || (!heldBy(dirname(resolve(dir))) && !lstatSync(dir).isSymbolicLink() && other(lstatSync(dir)) === undefined);

/** A link of another account that leads to a file of somebody else: nobody links their own files so. */
const away = (p: string) => {
  const st = lstatSync(p, { throwIfNoEntry: false });
  return Boolean(st?.isSymbolicLink()) && other(st!) !== undefined && statSync(p, { throwIfNoEntry: false })?.uid !== st!.uid;
};
/** Such a link at `path` or on the way to it, when root asks. */
export function linkedTo(path: string): string | undefined {
  if (asRoot()) for (let d = resolve(path); ; d = dirname(d)) if (away(d)) return d; else if (d === dirname(d)) return undefined;
}
/** Such a link on the way to the state folder or in it. */
function linkedAway(dir: string): string | undefined {
  const way = linkedTo(dir);
  if (way) return way;
  if (!statSync(dir, { throwIfNoEntry: false })?.isDirectory()) return undefined;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (away(p)) return p;
    // The folders that are written to: the homes of servers in the sandbox, the copies of changed files.
    if (e.isDirectory() && /^(sandbox|changes)$/.test(e.name)) for (const n of readdirSync(p)) if (away(join(p, n))) return join(p, n);
  }
}

/**
 * Why root should not do this here, or undefined. `writes`: the folders that a command of the user writes to. A proxy, which may
 * run as root in a container with a folder of the user, gives none: it is only kept from links that lead out of what the account owns.
 */
export function rootProblem(dir: string, writes: string[] = []): string | undefined {
  if (!asRoot()) return undefined;
  for (const w of writes) {
    const held = heldBy(resolve(w));
    const uid = held && other(lstatSync(held));
    if (held) return `${held} ${uid === undefined ? 'can be changed by' : 'belongs to'} another account${uid === undefined ? '' : ` (uid ${uid})`}, which could put a link there to a file of root, so root does not write there; run this as the account that the AI client runs as, without sudo`;
  }
  const link = linkedAway(resolve(dir));
  return link && `${link} is a link that another account made to a file it does not own, so root does not write there; look where it leads and delete the link`;
}
