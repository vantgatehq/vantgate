// Remembers what tools marked `private` returned, and recognizes it in the arguments of a tool that sends
// data out, on this server or another one that shares the state folder. Only fingerprints are kept: hashes of
// overlapping 32-byte pieces of the text without spaces, punctuation and case (winnowing, so any copied run of
// 48 bytes is found: about 48 letters, or 16 Korean syllables), and of numbers of nine digits or more.
// shortcut: a retold, translated or encrypted text, short facts (a name, a date) and pieces sent in separate
// calls are not recognized; `confirm: true` on the sending tool covers those.

import { createHmac, randomBytes } from 'node:crypto';
import { appendFileSync, closeSync, existsSync, fstatSync, openSync, readFileSync, readSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { views } from './detect.ts';
import { scrubMessage } from './bugs.ts';
import { createAddressMemory, createKeyMemory, type KeyMemory } from './keymemory.ts';
import { isSealedText, type Keystore, seal, systemKeystore, unseal } from './keystore.ts';
import { clear, release, take } from './lock.ts';
import { decoded } from './privacy.ts';

const PIECE = 32;
const WINDOW = 17;
export const MAX_PRINTS = 2_000_000;
const MAX_FILE = 24 * 1024 * 1024;

export interface PrivateMemory {
  /** Remembers a result. */
  add(result: unknown): void;
  /** Whether the arguments of a call carry something remembered. */
  carried(args: unknown): boolean;
}

/** Every string and number with the name it is under; the names themselves come with '' as theirs. */
export function* leaves(v: unknown, key = '-'): Generator<[string, string | number]> {
  if (typeof v === 'string' || typeof v === 'number') yield [key, v];
  else if (typeof v === 'bigint') yield [key, String(v)];
  else if (Array.isArray(v)) for (const x of v) yield* leaves(x, key);
  else if (typeof v === 'object' && v !== null)
    for (const [k, x] of Object.entries(v)) {
      yield ['', k];
      yield* leaves(x, k);
    }
}

/** Every 32-byte piece's hash, or with `winnow` only the smallest of each 17 in a row. `size` is for shorter pieces. */
export function pieces(text: string, seed: number, winnow: boolean, size = PIECE, bare = false): number[] {
  const b = Buffer.from(bare ? text : text.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ''), 'utf8'); // `bare`: the caller has done this
  const out: number[] = [];
  let h1 = 0;
  let h2 = 0;
  let p1 = 1;
  let p2 = 1;
  for (let i = 0; i < size; i++) (p1 = Math.imul(p1, 0x01000193)), (p2 = Math.imul(p2, 0x5bd1e995));
  const recent = new Float64Array(WINDOW);
  let min = -1; // index of the smallest hash in the window
  let last = -1; // the one kept last
  for (let i = 0; i < b.length; i++) {
    h1 = (Math.imul(h1, 0x01000193) + b[i]! + 1) | 0;
    h2 = (Math.imul(h2, 0x5bd1e995) + b[i]! + 1) | 0;
    if (i >= size) {
      h1 = (h1 - Math.imul(p1, b[i - size]! + 1)) | 0;
      h2 = (h2 - Math.imul(p2, b[i - size]! + 1)) | 0;
    }
    if (i < size - 1) continue;
    let x = Math.imul(h1 ^ (h1 >>> 15) ^ seed, 0x2c1b3c6d);
    x = Math.imul(x ^ (x >>> 12), 0x297a2d39);
    const print = ((x ^ (x >>> 15)) >>> 0) * 0x200000 + ((h2 ^ (h2 >>> 13)) >>> 11);
    if (!winnow) {
      out.push(print);
      continue;
    }
    const n = i - size + 1;
    recent[n % WINDOW] = print;
    if (min >= 0 && min > n - WINDOW) {
      if (print <= recent[min % WINDOW]!) min = n;
    } else {
      min = Math.max(0, n - WINDOW + 1);
      for (let j = min + 1; j <= n; j++) if (recent[j % WINDOW]! <= recent[min % WINDOW]!) min = j;
    }
    if (min !== last && (n >= WINDOW - 1 || i === b.length - 1)) out.push(recent[(last = min) % WINDOW]!);
  }
  return out;
}

const LONG_NUMBER = /(?<![\p{L}\d])\+?\d(?:[ .-]?\d){8}(?:[ .-]?\d)*(?![\p{L}\d])/gu;
// Dates (20261221...), Unix times and 123456789 are everywhere and say nothing.
const TIME = /^((19|20)\d\d(0[1-9]|1[0-2])([0-2]\d|3[01])\d*|1[5-9]\d{8}(\d{3}|\d{6})?)$/;
// +82 10-1234-5678 is 010-1234-5678: without the country's one to three digits, and with the 0.
const national = (n: string) => (n.startsWith('+') ? [1, 2, 3].map((k) => `0${n.replace(/\D/g, '').slice(k)}`).filter((x) => x.length > 8) : []);
export const numbersIn = (v: string | number) => (String(v).match(LONG_NUMBER) ?? []).flatMap((n) => [n.replace(/\D/g, ''), ...national(n)]).filter((n) => !TIME.test(n) && !'012345678901234567890'.includes(n));
// A reply has to name the message or thread it answers.
const ID_KEY = /(^|[_-])ids?$|Ids?$/;

/** The text as it is, decoded, and backwards. */
export function* forms(text: string): Generator<string> {
  yield* views(text);
  yield* decoded(text);
  if (/\\u[0-9a-f]{4}|\\x[0-9a-f]{2}/i.test(text)) yield text.replace(/\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi, (_, u, x) => String.fromCharCode(parseInt(u ?? x, 16)));
  yield [...text].reverse().join('');
}

/** Fingerprints kept in a file the proxies of one state folder share. */
export interface PrintStore {
  write(prints: number[]): void;
  read(): number[];
}

export function createPrivateMemory(key: Buffer, share?: PrintStore): PrivateMemory {
  const known = new Set<number>();
  const seed = createHmac('sha256', key).update('pieces').digest().readInt32LE(0);
  const numberPrint = (n: string) => Number(createHmac('sha256', key).update(n).digest().readBigUInt64LE(0) >> 11n);
  const learn = (prints: Iterable<number>) => {
    for (const p of prints) known.add(p);
    // The oldest go first: a Set keeps the order things were added in.
    for (const p of known) if (known.size <= MAX_PRINTS) break; else known.delete(p);
  };
  return {
    add(result) {
      const prints = new Set<number>();
      for (const [, v] of leaves(result)) {
        if (typeof v === 'string') for (const p of pieces(v, seed, true)) prints.add(p);
        for (const n of numbersIn(v)) prints.add(numberPrint(n));
      }
      const fresh = [...prints].filter((p) => !known.has(p));
      learn(fresh);
      if (fresh.length) share?.write(fresh);
    },
    carried(args) {
      if (share) learn(share.read());
      if (!known.size) return false;
      const all = [...leaves(args)];
      const strings = (names: boolean) => all.flatMap(([k, v]) => (typeof v === 'string' && (names || k !== '') ? [v] : []));
      // The pieces of a text split over several arguments are looked at together too.
      for (const t of [...strings(true), strings(false).join(' ')]) for (const v of forms(t)) if (pieces(v, seed, false).some((p) => known.has(p))) return true;
      return all.some(([k, v]) => !ID_KEY.test(k) && (typeof v === 'string' ? [...forms(v)] : [v]).some((x) => numbersIn(x).some((n) => known.has(numberPrint(n)))));
    },
  };
}

// The arguments that say which repository or project a call is about: owner and repo of GitHub, project of Azure DevOps, project_id of GitLab.
const PLACE_KEY = /^(?:owner|org|organization|repo|reposlug|repository|repositoryid|project|projectid|projectkey|workspace|cloudid)$/;
type Place = ReadonlyMap<string, string>;
/** The repository or project a call names; undefined when it names none. */
export function placeOf(args: unknown): Place | undefined {
  const place = new Map<string, string>();
  if (typeof args === 'object' && args !== null)
    for (const [k, v] of Object.entries(args)) if ((typeof v === 'string' && v) || typeof v === 'number') {
      const key = k.toLowerCase().replace(/[_-]/g, '');
      if (!PLACE_KEY.test(key)) continue;
      // repo: "acme/plans" is owner acme, repo plans.
      const [, owner, repo] = /^repo(?:sitory)?$/.test(key) ? (/^(?:https:\/\/[^/]+\/)?([^/]+)\/([^/]+?)(?:\.git)?$/.exec(String(v).toLowerCase()) ?? []) : [];
      if (owner && repo) place.set('owner', owner);
      place.set(key === 'repository' ? 'repo' : key, repo ?? String(v).toLowerCase());
    }
  return place.size ? place : undefined;
}
const apart = (a: Place, b: Place) => [...a].some(([k, v]) => b.has(k) && b.get(k) !== v);

/**
 * Remembers from which repository or project a text was read, and tells when a call puts it into another one: a text planted in an issue
 * makes the AI read a private repository and write it into a public one. What was read in both of them is no news to either.
 * shortcut: kept for this session and this server only, for the newest 300,000 pieces (some 3 MB of text); a tool that names no such place
 * (a mail, a chat, a page) is not looked at, `private: true` on the reading tool covers those.
 */
export function createPlaceMemory() {
  const known = new Map<number, Place | undefined>(); // undefined: seen in more than one
  const allowed = new Map<number, Place[]>(); // where the user let a piece go
  return {
    add(result: unknown, place: Place): void {
      for (const [, v] of leaves(result)) {
        if (typeof v !== 'string') continue;
        for (const p of pieces(v, 0, true)) {
          const before = known.get(p);
          if (!known.has(p)) known.set(p, place);
          else if (before && apart(before, place)) known.set(p, undefined);
        }
      }
      for (const p of known.keys()) if (known.size <= 300_000) break; else known.delete(p), allowed.delete(p);
    },
    carried(args: unknown, place: Place): boolean {
      if (!known.size) return false;
      for (const [k, v] of leaves(args)) {
        if (typeof v !== 'string' || k === '') continue;
        for (const t of forms(v)) for (const p of pieces(t, 0, false)) {
          const from = known.get(p);
          if (from && apart(from, place) && !allowed.get(p)?.some((a) => [...place].every(([k, v]) => a.get(k) === v))) return true;
        }
      }
      return false;
    },
    /** The user said yes to a call with this text: it may go to that place again, not to another one. */
    trust(args: unknown): void {
      const place = placeOf(args);
      if (place) for (const [, v] of leaves(args)) if (typeof v === 'string') for (const t of forms(v)) for (const p of pieces(t, 0, false)) if (known.get(p)) allowed.set(p, [...(allowed.get(p) ?? []), place]);
    },
  };
}

/**
 * The key of the shared fingerprints, kept by the system's keystore where there is one. One proxy at a time makes it:
 * the keystore holds one key per file, so of two that make it at once the later one would replace the key of the file
 * the earlier one wrote. A key that is gone is made anew, because every call needs it; the old fingerprints then match nothing.
 */
const sharedKey = (file: string, store: Keystore): Buffer => usable(file, () => {
  const open = () => {
    const key = Buffer.from(JSON.parse(unseal(file, readFileSync(file, 'utf8'), store)).key, 'base64');
    if (key.length !== 32) throw new Error('not a key');
    return key;
  };
  try {
    return open();
  } catch {
    // not made yet, being made, or its key is gone
  }
  const lock = `${file}.lock`;
  for (const start = performance.now(); !take(lock); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20)) {
    if (performance.now() - start > 60_000) throw new Error(`another program holds ${lock}`);
    clear(lock, 60_000); // each of the two questions to the keystore may take 20 seconds
  }
  try {
    try {
      return open();
    } catch (e) {
      const key = randomBytes(32);
      const plain = JSON.stringify({ key: key.toString('base64') });
      const sealed = seal(file, plain, undefined, store);
      // A keystore that does not answer now, such as a locked one, may still have the key.
      if (!sealed && existsSync(file) && isSealedText(readFileSync(file, 'utf8'))) throw e;
      writeFileSync(`${file}.tmp`, sealed ?? plain, { mode: 0o600 });
      renameSync(`${file}.tmp`, file);
      return key;
    }
  } finally {
    release(lock);
  }
});

/** An error here refuses the call or the result, so it has to say which file is the trouble. */
export class OwnFileError extends Error {}
function usable<T>(file: string, fn: () => T): T {
  for (let left = 10; ; left--)
    try {
      return fn();
    } catch (e) {
      // Windows answers EPERM or EBUSY while another program is deleting the file or has it open; that is over in a moment.
      if (left > 0 && process.platform === 'win32' && /^(EPERM|EBUSY)$/.test((e as NodeJS.ErrnoException).code ?? '')) {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
        continue;
      }
      throw new OwnFileError(`Vantgate cannot use its own file ${basename(file)} (${(e as NodeJS.ErrnoException).code ?? scrubMessage((e as Error).message)})`);
    }
}

/** The memory shared by the proxies of one state folder: what was read since `since`. */
export function openPrivateMemory(dir: string, since: number, store: Keystore = systemKeystore): PrivateMemory {
  return createPrivateMemory(sharedKey(join(dir, 'private-key.json'), store), printFile(join(dir, 'private-prints.txt'), since));
}

/** Opened when the first value is read here or by another proxy, so nothing is made for users who never do, and Windows is not asked for the key at the start, which takes a third of a second. */
function opened(file: string, make: () => KeyMemory): KeyMemory {
  let memory: KeyMemory | undefined;
  const open = () => (memory ??= make());
  return { add: (result) => open().add(result), carried: (args) => (memory || existsSync(file) ? open().carried(args) : false), trust: (value) => open().trust?.(value) };
}

/** The same for values read from key files. */
export function openKeyMemory(dir: string, since: number, store: Keystore = systemKeystore): KeyMemory {
  const file = join(dir, 'key-prints.txt');
  return opened(file, () => createKeyMemory(sharedKey(join(dir, 'private-key.json'), store), printFile(file, since)));
}

/** The same for addresses seen in tool results. */
export function openAddressMemory(dir: string, since: number, store: Keystore = systemKeystore): KeyMemory {
  const file = join(dir, 'address-prints.txt');
  return opened(file, () => createAddressMemory(sharedKey(join(dir, 'private-key.json'), store), printFile(file, since), printFile(join(dir, 'address-trusted.txt'), since)));
}

/** Exported for the tests. */
export function printFile(file: string, since: number): PrintStore {
  // Another proxy may delete the file at any moment, also between two lines here, and begin a new one.
  const stat = () => statSync(file, { throwIfNoEntry: false });
  if ((stat()?.mtimeMs ?? since) < since) rmSync(file, { force: true });
  let offset = 0;
  let which = '';
  const write = (prints: number[]) => {
    // shortcut: a full file starts over, so other servers forget what was read long ago; this one keeps it in memory.
    if ((stat()?.size ?? 0) > MAX_FILE) rmSync(file, { force: true });
    appendFileSync(file, `${Date.now()} ${prints.map((p) => p.toString(36)).join(' ')}\n`, { mode: 0o600 });
  };
  const read = () => {
    let fd: number;
    try {
      fd = openSync(file, 'r');
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') return [];
      throw e;
    }
    let b: Buffer;
    try {
      const { size, ino, birthtimeMs } = fstatSync(fd);
      if (size < offset || which !== `${ino} ${birthtimeMs}`) offset = 0;
      which = `${ino} ${birthtimeMs}`;
      if (size === offset) return [];
      b = Buffer.alloc(size - offset);
      readSync(fd, b, 0, b.length, offset);
    } finally {
      closeSync(fd);
    }
    const text = b.toString('latin1');
    const end = text.lastIndexOf('\n') + 1; // a line still being written is read next time
    offset += end;
    return text.slice(0, end).split('\n').flatMap((l) => {
      const [at, ...prints] = l.split(' ');
      return Number(at) >= since ? prints.map((p) => parseInt(p, 36)) : [];
    });
  };
  return { write: (prints) => usable(file, () => write(prints)), read: () => usable(file, read) };
}
