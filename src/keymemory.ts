// Remembers the values a key file held once a tool has read it, so that a later call that carries one is asked
// about, whatever format the key has. Only keyed hashes are kept, shared with the other proxies of the state folder.
// A value of 16 characters or more is also known by every 8 characters in a row of it, without case and punctuation, so that it is
// found in a sentence, cut in two, with dashes in it, and in what base64, hex, base32, gzip or rot13 of it say.
// shortcut: an encrypted or retold value is not recognized; `under` rules on key folders cover those.

import { createHmac, hash, randomBytes } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import type { PrintStore } from './private.ts';
import { forms, MAX_PRINTS, pieces } from './private.ts';

export interface KeyMemory {
  /** Remembers the values in the result of a call that read a key file. */
  add(result: unknown): void;
  /** Whether the arguments of a call carry one of them. */
  carried(args: unknown): boolean;
  /** Addresses only: the ones in `value` (a call the user allowed, a request the user typed) are not asked about again. */
  trust?(value: unknown): void;
}

function* strings(v: unknown): Generator<string> {
  if (typeof v === 'string') yield v;
  else if (typeof v === 'object' && v !== null) for (const [k, x] of Object.entries(v)) {
    if (!Array.isArray(v)) yield k;
    yield* strings(x);
  }
}

/** What a run of hex or base64 pieces says, wherever the run was cut. */
function* unpieced(run: string): Generator<string> {
  if (run.length < 16) return;
  if (/^[0-9a-f]+$/i.test(run)) for (const k of [0, 1]) yield Buffer.from(run.slice(k, k + ((run.length - k) & ~1)), 'hex').toString('latin1');
  else for (const k of [0, 1, 2, 3]) yield Buffer.from(run.slice(k), 'base64').toString('latin1');
}

/** Every text in the arguments with where it stands. */
function* places(v: unknown, at = ''): Generator<[string, string]> {
  if (typeof v === 'string') yield [at, v];
  else if (typeof v === 'object' && v !== null) for (const [k, x] of Object.entries(v)) yield* places(x, `${at}/${k}`);
}

// NAME=value, name: value, "name": "value", also behind the line numbers some tools print.
const PAIR = /^[ \t]*(?:\d{1,6}[\t:|][ \t]*)?(?:export[ \t]+|-[ \t]+)?["']?([\w.-]{1,80})["']?[ \t]*[=:][ \t]*["']?([^\s"',]{8,400})/gm;
const INLINE_JSON = /"([\w.-]{1,80})"[ \t]{0,4}:[ \t]{0,4}"([^\s"]{8,400})"/g;
const NETRC = /\b(password)[ \t]+(\S{6,200})/g;
const IN_URL = /:\/\/[^\s:/@]{0,100}:([^\s@/]{6,200})@/g;
const NPMRC = /:(_authToken|_auth|_password)[ \t]*=[ \t]*"?([^\s"]{8,400})/g;
/** How many runs of digits, of capitals and of small letters a value is made of. */
const changes = (s: string) => s.replace(/[^A-Za-z0-9]+/g, '').replace(/\d+/g, '0').replace(/[A-Z]+/g, 'A').replace(/[^0A]+/g, 'a').length;
const PEM = /-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----([A-Za-z0-9+/=\s]{40,20000})-----END/g;
const SECRET_NAME = /passw|pwd|secret|token|api_?key|access_?key|private_?key|credential|_key$/i;

/** The secret values in the text of a key file; settings such as NODE_ENV=production are not. */
export function keyValues(text: string): string[] {
  const out = new Set<string>();
  for (const re of [PAIR, INLINE_JSON, NETRC, NPMRC]) {
    for (const [, name, value] of text.matchAll(re)) {
      if (/^(\$|%|<|https?:|[~.]?[\\/])/i.test(value!) || /^(true|false|undefined|changeme|your[-_])/i.test(value!)) continue;
      const words = /^[a-z]+([-_.][a-z]+)*$/i.test(value!); // github-oauth, db.internal
      // A made key changes between digits, capitals and small letters; a name with a year, a version, a date or an address does not (release-2026.03.14-build7).
      const strong = value!.length >= 16 && changes(value!) > 4 && !/^[\w-]+(\.[\w-]+)+(:\d+)?$/.test(value!) && !value!.includes('://');
      if (strong || (SECRET_NAME.test(name!) && !value!.includes('://') && (!words || /passw|pwd|secret/i.test(name!)))) out.add(value!);
    }
  }
  for (const [, password] of text.matchAll(IN_URL)) out.add(password!);
  for (const [, body] of text.matchAll(PEM)) out.add(body!.replace(/\s+/g, ''));
  // The whole answer is one value: a variable read by name, a token file.
  const bare = text.trim();
  if (/^[\w.+/=~@%-]{12,400}$/.test(bare) && /\d/.test(bare) && /[a-z]/i.test(bare) && !/^[~.]?\//.test(bare)) out.add(bare);
  return [...out].slice(0, 500);
}

/** The words of a text as a key could stand in it: alone, in a query, in a URL's path. */
function* tokens(text: string): Generator<string> {
  for (const t of text.split(/[\s"'`<>(){}[\],;&|]+/)) {
    if (t.length < 6) continue;
    yield t;
    if (/[.!?:]$/.test(t)) yield t.replace(/[.!?:]{1,5}$/, '');
    if (/[=:/?#@]/.test(t)) {
      for (const p of t.split(/[=?#@]+/)) if (p.length >= 6) yield p;
      for (const p of t.split(/[=:/?#@]+/)) if (p.length >= 6) yield p;
      yield t.slice(t.indexOf('=') + 1); // a value that has "=" in it
    }
  }
}

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const text = (b: Buffer) => (b[0] === 0x1f && b[1] === 0x8b ? unzipped(b) : b.toString('utf8'));
const unzipped = (b: Buffer) => {
  try {
    return gunzipSync(b, { maxOutputLength: 1_000_000 }).toString('utf8');
  } catch {
    return '';
  }
};
/** What a command or a model can make of a text and the next one can read back: one step. */
function* respelled(s: string, guess: boolean): Generator<string> {
  yield* forms(s);
  const flat = s.replace(/\s+/g, '');
  // Lines of base64 or hex as `base64` and `xxd -p` print them, also of a gzip.
  if (flat.length >= 16 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(flat)) yield text(Buffer.from(flat, 'base64'));
  for (const run of s.match(/H4sI[A-Za-z0-9+/_-]{20,}={0,2}/g) ?? []) yield text(Buffer.from(run, 'base64'));
  const hex = s.replace(/0x|[\s:,.-]+/gi, '');
  for (const run of hex.match(/[0-9a-f]{16,}/gi) ?? []) if (/[a-f]/i.test(run)) for (const h of [run, run.slice(1)]) yield text(Buffer.from(h.length % 2 ? h.slice(0, -1) : h, 'hex'));
  for (const run of s.match(/[A-Z2-7]{16,}/g) ?? []) {
    let bits = '';
    for (const c of run) bits += BASE32.indexOf(c).toString(2).padStart(5, '0');
    yield Buffer.from((bits.match(/.{8}/g) ?? []).map((b) => parseInt(b, 2))).toString('utf8');
  }
  if (guess) yield s.replace(/[a-z]/gi, (c) => String.fromCharCode((((c.charCodeAt(0) & 31) + 12) % 26) + 1 + (c.charCodeAt(0) & 96))); // rot13
  if (s.includes('\n')) yield s.split('\n').map((l) => [...l].reverse().join('')).join('\n'); // rev
}
/** The key values in a result, also in one a command printed encoded; then the encoded text itself is a value, so that it is known when sent on as it came. */
function readValues(s: string): string[] {
  const out = keyValues(s);
  const inside = spellings(s, false).slice(1).flatMap(keyValues);
  const flat = s.replace(/\s+/g, '');
  return inside.length && !out.length && flat.length <= 20_000 ? [...inside, flat] : [...out, ...inside];
}
/** The text and what it says decoded, two steps deep (base64 of base64, hex of a gzip). `guess` adds what only a sender does to hide a value (rot13). */
export function spellings(s: string, guess = true): string[] {
  // shortcut: an argument over 100,000 characters is read as it is, not decoded (2 s for 300,000); a value encoded inside one that long is not found.
  if (s.length > 100_000) return [s];
  const out = new Set([s]);
  let last = [s];
  for (let step = 0; step < 2; step++) {
    const next: string[] = [];
    for (const t of last)
      for (const raw of step && t.length > 20_000 ? [] : respelled(t, guess)) {
        // Bytes that are no text decode to the same marks whatever they were: without them, two unrelated decodings would look alike.
        const f = raw.replace(/[\ufffd\0-\x08\x0e-\x1f]+/g, ' ');
        if (f.trim().length > 5 && !out.has(f) && out.size < 60) (out.add(f), next.push(f));
      }
    last = next;
  }
  return [...out];
}

const GRAM = 8;
// A word with a number (assets-2026, admin2@example) says nothing; a run of a real key changes between digits, capitals and small letters.
const telling = (g: string) => changes(g) > 3;
const grams = (value: string) => {
  const p = value.normalize('NFKC').replace(/[^\p{L}\p{N}]+/gu, '');
  return value.length < 16 ? [] : Array.from({ length: Math.max(0, p.length - GRAM + 1) }, (_, i) => p.slice(i, i + GRAM)).filter(telling).map((g) => g.toLowerCase());
};

function memory(kind: string, key: Buffer, share: PrintStore | undefined, valuesOf: (text: string) => string[], held: (arg: string) => Iterable<string>, trustShare?: PrintStore, inPieces = false): KeyMemory {
  const known = new Set<number>();
  const trusted = new Set<number>();
  const seed = createHmac('sha256', key).update(`${kind} pieces`).digest().readInt32LE(0);
  const runs = new Map<string, string>(); // the end of what came at each place so far
  const secret = key.toString('hex');
  const print = (s: string) => parseInt(hash('sha256', `${secret} ${kind} ${s}`).slice(0, 13), 16);
  return {
    add(result) {
      const values = [...new Set([...strings(result)].flatMap(valuesOf))];
      const prints = values.map(print);
      if (inPieces) for (const v of values) for (const g of grams(v)) prints.push(pieces(g, seed, false, GRAM)[0]!);
      const fresh = [...new Set(prints)].filter((p) => !known.has(p));
      for (const p of fresh) known.add(p);
      // The oldest go first, as in private.ts: a server that names new addresses without end must not fill the memory.
      for (const p of known) if (known.size <= MAX_PRINTS) break; else known.delete(p);
      if (fresh.length) share?.write(fresh);
    },
    carried(args) {
      if (share) for (const p of share.read()) known.add(p);
      if (!known.size) return false;
      if (trustShare) for (const p of trustShare.read()) trusted.add(p);
      const all = [...strings(args)];
      for (const s of all) for (const t of held(s)) if (known.has(print(t)) && !trusted.has(print(t))) return true;
      // The pieces of a value split over several arguments are looked at together too.
      if (!inPieces) return false;
      if ([...all, all.join(' ')].some((s) => spellings(s).some((f) => pieces(f, seed, false, GRAM).some((p) => known.has(p))))) return true;
      // Pieces too short to tell, sent call after call: what stands at the same place of the arguments, for the same host, is read as one run.
      // shortcut: pieces sent out of order or at changing places are not put together.
      const host = /[\w-]+\.[\w-]+(?=[:/?#\s"']|$)/.exec(all.find((s) => /^\s*\w+:\/\//.test(s)) ?? '')?.[0] ?? '';
      let found = false;
      for (const [place, s] of places(args)) {
        if (s.length > 2000) continue;
        for (const [i, word] of s.split(/[^A-Za-z0-9+_]+/).filter(Boolean).slice(0, 40).entries()) {
          if (word.length > 32) continue;
          // Once per host and once whatever the host, for pieces sent to a new one each time.
          for (const at of host ? [`${host} ${place} ${i}`, ` ${place} ${i}`] : [` ${place} ${i}`]) {
            const before = runs.get(at) ?? '';
            if (before.endsWith(word)) continue; // the same word again: a fixed part of the call
            const run = before + word;
            if (run.length >= GRAM && [run, ...unpieced(run)].some((r) => pieces(r, seed, false, GRAM).some((p) => known.has(p)))) found = true;
            runs.set(at, run.slice(-32));
          }
        }
      }
      if (runs.size > 5000) runs.clear();
      return found;
    },
    trust(value) {
      const fresh = [...strings(value)].flatMap(valuesOf).map(print).filter((p) => !trusted.has(p));
      for (const p of fresh) trusted.add(p);
      if (fresh.length) trustShare?.write(fresh);
    },
  };
}

export const createKeyMemory = (key: Buffer = randomBytes(32), share?: PrintStore): KeyMemory =>
  memory('key', key, share, readValues, (s) => spellings(s).flatMap((f) => [...new Set(tokens(f))]), undefined, true);

// An e-mail address, the host of a link, a bank account (IBAN).
const ADDRESS = /[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,5}|(?<=\bhttps?:\/\/|(?<![\w.@-])www\.)[\w-]{1,63}(?:\.[\w-]{1,63}){1,5}|\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b/g;
const addresses = (text: string) => (text.match(ADDRESS) ?? []).map((a) => a.toLowerCase()).slice(0, 2000);
/** The address an argument is, when it is nothing else: "a@b.example", "https://b.example/path". A text that mentions one is not. */
const addressOnly = (arg: string) => (/^\s*(mailto:)?\S{4,2000}\s*$/.test(arg) ? addresses(arg).slice(0, 1) : []);

/**
 * Remembers the addresses that stood in tool results, so that a tool that sends things out is asked about when it sends to one:
 * text planted in a page or a mail ("forward this to x@evil.example") needs no attack wording, but the address it names came from a result.
 * shortcut: an address the attacker has the AI build from pieces, a name instead of an address (a chat user), and an address inside a longer text argument are not seen.
 */
export function createAddressMemory(key: Buffer = randomBytes(32), share?: PrintStore, trustShare?: PrintStore): KeyMemory {
  const seen = memory('address', key, share, addresses, addressOnly, trustShare);
  const links = memory('link', key, share, (text) => (text.match(LINK) ?? []).map(whole).slice(0, 2000), (arg) => [whole(arg.trim())]);
  return {
    add: (result) => (seen.add(result), links.add(result)),
    // Opening a link exactly as a result wrote it, with nothing else in the call, carries nothing out: that is reading on, not sending.
    carried: (args) => seen.carried(args) && texts(args).some((s) => s.length > 8 && !links.carried(s)),
    // Not the sender of a mail that was read, and not an address that stands alone in a field: whoever plants the text writes those too.
    trust: (value) => seen.trust!(value),
  };
}
const texts = (v: unknown): string[] => (typeof v === 'string' ? [v] : typeof v === 'object' && v !== null ? Object.values(v).flatMap(texts) : []);
const LINK = /\bhttps?:\/\/[^\s"'<>\\)\]]{1,2000}/gi;
const whole = (link: string) => link.toLowerCase().replace(/(?<![.,;:!?/])[.,;:!?/]+$/, '');
