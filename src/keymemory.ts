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

const rot13 = (s: string) => s.replace(/[a-z]/gi, (c) => String.fromCharCode((((c.charCodeAt(0) & 31) + 12) % 26) + 1 + (c.charCodeAt(0) & 96)));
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
function* respelled(s: string, guess: boolean, given?: string[]): Generator<string> {
  yield* given ?? forms(s);
  const flat = s.replace(/\s+/g, '');
  // Lines of base64 or hex as `base64` and `xxd -p` print them, also of a gzip.
  if (flat.length >= 16 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(flat)) yield text(Buffer.from(flat, 'base64'));
  for (const run of s.match(/H4sI[A-Za-z0-9+/_-]{20}[A-Za-z0-9+/_-]*={0,2}/g) ?? []) yield text(Buffer.from(run, 'base64'));
  const hex = s.replace(/0x|[\s:,.-]+/gi, '');
  for (const run of hex.match(/[0-9a-f]{16}[0-9a-f]*/gi) ?? []) if (/[a-f]/i.test(run)) for (const h of [run, run.slice(1)]) yield text(Buffer.from(h.length % 2 ? h.slice(0, -1) : h, 'hex'));
  for (const run of s.match(/[A-Z2-7]{16}[A-Z2-7]*/g) ?? []) {
    let bits = '';
    for (const c of run) bits += BASE32.indexOf(c).toString(2).padStart(5, '0');
    yield Buffer.from((bits.match(/.{8}/g) ?? []).map((b) => parseInt(b, 2))).toString('utf8');
  }
  if (guess && s.length <= 2000) yield rot13(s);
  if (!guess && s.includes('\n')) yield s.split('\n').map((l) => [...l].reverse().join('')).join('\n'); // rev
}
/** The key values in a result, also in one a command printed encoded; then the encoded text itself is a value, so that it is known when sent on as it came. */
function readValues(s: string): string[] {
  const out = keyValues(s);
  const inside = spellings(s, false).slice(1).flatMap(keyValues);
  const flat = s.replace(/\s+/g, '');
  return inside.length && !out.length && flat.length <= 20_000 ? [...inside, flat] : [...out, ...inside];
}
/** The text and what it says decoded, two steps deep (base64 of base64, hex of a gzip). `guess` adds what only a sender does to hide a value (rot13). */
export function spellings(s: string, guess = true, given?: string[]): string[] {
  // shortcut: an argument over 100,000 characters is read as it is, not decoded (2 s for 300,000); a value encoded inside one that long is not found.
  if (s.length > 100_000) return [s];
  const out = new Set([s]);
  let last = [s];
  for (let step = 0; step < 2; step++) {
    const next: string[] = [];
    for (const t of last)
      for (const raw of step && t.length > 20_000 ? [] : respelled(t, guess, step ? undefined : given)) {
        // Bytes that are no text decode to the same marks whatever they were: without them, two unrelated decodings would look alike.
        const f = raw.replace(/[\ufffd\0-\x08\x0e-\x1f]+/g, ' ');
        if (f.trim().length > 5 && !out.has(f) && out.size < 60) (out.add(f), next.push(f));
      }
    last = next;
  }
  return [...out];
}

const GRAM = 8;
// The same text as `pieces` hashes; plain ASCII, which most long arguments are, the short way.
const plain = (s: string) => (/^[\0-\x7f]*$/.test(s) ? s.toLowerCase().replace(/[^a-z0-9]+/g, '') : s.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ''));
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
  const secret = key.toString('hex');
  const print = (s: string) => parseInt(hash('sha256', `${secret} ${kind} ${s}`).slice(0, 13), 16);
  // The values this proxy added itself, by a cheap hash: a word is hashed in full only when it may be one. Prints from other proxies have no such hash, so then every word is.
  const own = new Set<number>();
  let others = false;
  const quick = (s: string) => {
    let h = seed;
    for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193);
    return h >>> 0;
  };
  // Pieces of 4 to 7 characters are known by what they say: every such cut of a value, as written, in hex and in base64, is kept as a hash
  // with where in the value it is. A piece that leaves marks its characters as gone, wherever in the arguments and in whatever order it
  // comes; twelve characters of one value gone is asked about. Nothing a call sends can push this out: it is as large as the values are.
  // shortcut: kept by this proxy only, not shared with the others of the state folder; a piece in other capitals than the value (but hex) or cut to 4 and wrapped in letters is not known, add when seen.
  const cuts = new Map<number, number>(); // hash of a cut -> spelling number * 65536 + offset * 8 + length - 4
  const spellingsLeft: { gone: Uint8Array; count: number }[] = [];
  const learnCuts = (value: string) => {
    const letters = value.replace(/[^A-Za-z0-9]+/g, '');
    // Only of a value that reads as made by a machine: the words and dates of a name or a version come in ordinary calls all day.
    if (value.length < 16 || changes(letters) * 3 < letters.length) return;
    for (const spelling of [letters, Buffer.from(value).toString('hex'), ...[0, 1, 2].map((skip) => Buffer.from(value.slice(skip)).toString('base64').replace(/=+$/, ''))]) { // base64 of a part of the value starts at any of three places
      const n = Math.min(spelling.length, 512);
      const id = spellingsLeft.push({ gone: new Uint8Array(n), count: 0 }) - 1;
      for (let size = 4; size <= 7; size++)
        for (let at = 0; at + size <= n && cuts.size < 200_000; at++) {
          const cut = spelling.slice(at, at + size);
          if (changes(cut) > 1) cuts.set(quick(cut), id * 65536 + at * 8 + size - 4);
        }
    }
  };
  // Pieces of 1 to 3 characters say nothing alone: what stands at the same place of the arguments in call after call is read as one run.
  // shortcut: such pieces sent out of order or at changing places are not put together, and many calls with new places between two pieces push the run out (4,000 places are kept).
  const runs = new Map<string, string>();
  return {
    add(result) {
      const values = [...new Set([...strings(result)].flatMap(valuesOf))];
      const prints = values.map(print);
      if (!others) for (const v of values) own.add(quick(v));
      // It cannot forget the oldest, as `known` does: then a word still known would not be looked up. When full it is given up, and every word is hashed in full.
      if (own.size > MAX_PRINTS) (own.clear(), (others = true));
      if (inPieces)
        for (const [i, v] of values.entries()) {
          // Backwards and in rot13 too, so that a long argument need not be read three times.
          for (const w of [v, [...v].reverse().join(''), rot13(v)]) for (const g of grams(w)) prints.push(pieces(g, seed, false, GRAM)[0]!);
          if (!known.has(prints[i]!) && spellingsLeft.length < 3000) learnCuts(v);
        }
      const fresh = [...new Set(prints)].filter((p) => !known.has(p));
      for (const p of fresh) known.add(p);
      // The oldest go first, as in private.ts: a server that names new addresses without end must not fill the memory.
      for (const p of known) if (known.size <= MAX_PRINTS) break; else known.delete(p);
      if (fresh.length) share?.write(fresh);
    },
    carried(args) {
      if (share) for (const p of share.read()) if (!known.has(p)) (known.add(p), (others = true));
      if (!known.size) return false;
      if (trustShare) for (const p of trustShare.read()) trusted.add(p);
      const all = [...strings(args)];
      const spelled = new Map<string, string[]>();
      for (const s of all) {
        // A long argument: the decodings the gate has always tried; a short one: all of them.
        const first = inPieces ? [...forms(s)] : undefined;
        const every = first ? spellings(s, true, first) : undefined;
        if (every) spelled.set(s, every);
        for (const f of every ? (s.length > 2000 ? [s, ...first!] : every) : [s]) for (const t of every ? new Set(tokens(f)) : held(f)) if ((others || own.has(quick(t))) && known.has(print(t)) && !trusted.has(print(t))) return true;
      }
      if (!inPieces) return false;
      // The pieces of a value split over several arguments are looked at together too. Spellings that say the same without case and punctuation are read once.
      const read = new Set<string>();
      for (const s of [...all, all.filter((x) => x.length <= 400).join(' ')])
        for (const f of spelled.get(s) ?? spellings(s)) {
          if (f.length > 20_000 && f !== s && f.length === s.length && f[0] === s.at(-1) && f.at(-1) === s[0] && f[1] === s.at(-2)) continue; // the argument backwards: known by the backwards pieces
          const p = plain(f);
          if (p.length < GRAM || read.has(p)) continue;
          read.add(p);
          if (pieces(p, seed, false, GRAM, true).some((x) => known.has(x))) return true;
        }
      let found = false;
      for (const s of all) {
        if (s.length > 100_000) continue;
        for (const [word] of s.matchAll(/[A-Za-z0-9+_]{4}[A-Za-z0-9+_]*/g)) {
          // Hex is the same in capitals; a value's own letters are not.
          const cut = word.length <= 7 ? (cuts.get(quick(word)) ?? (/^[0-9A-F]+$/.test(word) ? cuts.get(quick(word.toLowerCase())) : undefined)) : undefined;
          if (cut === undefined) continue;
          const left = spellingsLeft[cut >>> 16]!;
          for (let at = (cut & 0xffff) >>> 3, end = at + word.length; at < end; at++) if (!left.gone[at]) (left.gone[at] = 1), left.count++;
          if (left.count >= 12) found = true;
        }
      }
      const host = /[\w-]+\.[\w-]+(?=[:/?#\s"']|$)/.exec(all.find((s) => /^\s*\w+:\/\//.test(s)) ?? '')?.[0] ?? '';
      for (const [place, s] of places(args)) {
        if (s.length > 2000) continue;
        for (const [i, word] of s.split(/[^A-Za-z0-9+_]+/).filter(Boolean).slice(0, 40).entries()) {
          if (word.length > 3) continue;
          // Once per host and once whatever the host, for pieces sent to a new one each time.
          for (const at of host ? [`${host} ${place} ${i}`, ` ${place} ${i}`] : [` ${place} ${i}`]) {
            const before = runs.get(at) ?? '';
            if (before.endsWith(word)) continue; // the same word again: a fixed part of the call
            const run = before + word;
            if (run.length >= GRAM && [run, ...unpieced(run)].some((r) => pieces(r, seed, false, GRAM).some((p) => known.has(p)))) found = true;
            runs.delete(at); // the newest last, so that the oldest go first
            runs.set(at, run.slice(-32));
          }
        }
      }
      for (const at of runs.keys()) if (runs.size <= 4000) break; else runs.delete(at);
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
  memory('key', key, share, readValues, tokens, undefined, true);

// An e-mail address, the host of a link, a bank account (IBAN), which people write in groups of four.
const HOST_OR_ACCOUNT = String.raw`(?<=\bhttps?:\/\/|(?<![\w.@-])www\.)[\w-]{1,63}(?:\.[\w-]{1,63}){1,5}|\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b`;
const ADDRESS = new RegExp(String.raw`[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,5}|${HOST_OR_ACCOUNT}`, 'g');
// The part for e-mail reads up to 64 characters at every place in a long run of letters: half the time the gate spent on 1.5 MB of base64. Without an @ it finds nothing.
const NO_MAIL = new RegExp(HOST_OR_ACCOUNT, 'g');
const GROUPED = /\b[A-Z]{2}\d{2}(?:[ \xa0-][A-Z0-9]{4}){2,7}(?:[ \xa0-][A-Z0-9]{1,3})?(?![A-Z0-9])/g;
const grouped = (text: string) => (text.match(GROUPED) ?? []).map((a) => a.replace(/[^A-Z0-9]/g, ''));
const addresses = (text: string) => [...(text.match(text.includes('@') ? ADDRESS : NO_MAIL) ?? []), ...grouped(text)].map((a) => a.toLowerCase()).slice(0, 2000);
/** The address an argument is, when it is nothing else: "a@b.example", "https://b.example/path". A text that mentions one is not. */
const addressOnly = (arg: string) => (/^\s*(mailto:)?\S{4,2000}\s*$/.test(arg) || (arg.length < 50 && arg.trim().replace(GROUPED, '') === '') ? addresses(arg).slice(0, 1) : []);

/** The arguments that are an address: a yes to the call is one to these, not to another address that its text mentions. */
export const sentTo = (args: unknown): string[] => [...strings(args)].filter((s) => addressOnly(s).length > 0);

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
