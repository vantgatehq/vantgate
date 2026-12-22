// Remembers the values a key file held once a tool has read it, so that a later call that carries one is asked
// about, whatever format the key has. Only keyed hashes are kept, shared with the other proxies of the state folder.
// shortcut: a value sent in pieces, in other case, encrypted or retold, or a short one in hex, is not recognized; `under` rules on key folders cover those.

import { hash, randomBytes } from 'node:crypto';
import type { PrintStore } from './private.ts';
import { forms } from './private.ts';

export interface KeyMemory {
  /** Remembers the values in the result of a call that read a key file. */
  add(result: unknown): void;
  /** Whether the arguments of a call carry one of them. */
  carried(args: unknown): boolean;
}

function* strings(v: unknown): Generator<string> {
  if (typeof v === 'string') yield v;
  else if (typeof v === 'object' && v !== null) for (const [k, x] of Object.entries(v)) {
    if (!Array.isArray(v)) yield k;
    yield* strings(x);
  }
}

// NAME=value, name: value, "name": "value", also behind the line numbers some tools print.
const PAIR = /^[ \t]*(?:\d{1,6}[\t:|][ \t]*)?(?:export[ \t]+|-[ \t]+)?["']?([\w.-]{1,80})["']?[ \t]*[=:][ \t]*["']?([^\s"',]{8,400})/gm;
const INLINE_JSON = /"([\w.-]{1,80})"[ \t]{0,4}:[ \t]{0,4}"([^\s"]{8,400})"/g;
const NETRC = /\b(password)[ \t]+(\S{6,200})/g;
const IN_URL = /:\/\/[^\s:/@]{0,100}:([^\s@/]{6,200})@/g;
const SECRET_NAME = /passw|pwd|secret|token|api_?key|access_?key|private_?key|credential|_key$/i;

/** The secret values in the text of a key file; settings such as NODE_ENV=production are not. */
export function keyValues(text: string): string[] {
  const out = new Set<string>();
  for (const re of [PAIR, INLINE_JSON, NETRC]) {
    for (const [, name, value] of text.matchAll(re)) {
      if (/^(\$|%|<|https?:|[~.]?[\\/])/i.test(value!) || /^(true|false|undefined|changeme|your[-_])/i.test(value!)) continue;
      const words = /^[a-z]+([-_.][a-z]+)*$/i.test(value!); // github-oauth, db.internal
      const strong = value!.length >= 16 && /\d/.test(value!) && /[a-z]/i.test(value!) && !/^[\w-]+(\.[\w-]+)+(:\d+)?$/.test(value!) && !value!.includes('://');
      if (strong || (SECRET_NAME.test(name!) && !value!.includes('://') && (!words || /passw|pwd|secret/i.test(name!)))) out.add(value!);
    }
  }
  for (const [, password] of text.matchAll(IN_URL)) out.add(password!);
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

export function createKeyMemory(key: Buffer = randomBytes(32), share?: PrintStore): KeyMemory {
  const known = new Set<number>();
  const secret = key.toString('hex');
  const print = (s: string) => parseInt(hash('sha256', `${secret} key ${s}`).slice(0, 13), 16);
  return {
    add(result) {
      const fresh = [...new Set([...strings(result)].flatMap(keyValues).map(print))].filter((p) => !known.has(p));
      for (const p of fresh) known.add(p);
      if (fresh.length) share?.write(fresh);
    },
    carried(args) {
      if (share) for (const p of share.read()) known.add(p);
      if (!known.size) return false;
      for (const s of strings(args)) for (const f of forms(s)) for (const t of new Set(tokens(f))) if (known.has(print(t))) return true;
      return false;
    },
  };
}
