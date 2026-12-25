// Leaves secrets out of the command or URL of a server where it is written into records: the audit log, pins, change history,
// reports, and the bug report a user posts on GitHub. A value is known by the name before it, or because it looks random.
// shortcut: a word-like secret without a telling name (a bare argument, `-p hunter2`, part of a URL's path or host) stays; pass secrets through `server.env` instead.

import { hasCredential } from './privacy.ts';

const LATIN = String.raw`key|token|secret|passw(?:or)?d|passphrase|passcode|passwort|kennwort|auth(?!or(?!i[sz]))|credential|bearer|cookie|jwt|signature|contrase[nñ]a|mot[-_ ]?de[-_ ]?passe|senha|schl(?:ü|ue?)ssel|(?<!by|com|over|sur|tres)(?:pass|pwd)$|(?<!\p{L})(?:pass|pwd|pat|sig|pin|clave|cl[ée]s?|session[-_]?id|connection[-_]?string)(?!\p{L})`;
const SECRET_NAME = new RegExp(String.raw`${LATIN}|парол|ключ|токен|секрет|비밀|암호(?!화)|패스워드|토큰|인증|パスワード|暗証|トークン|秘密|キー$|密[码碼钥鑰]|令牌|口令`, 'iu');
/** dbPass and ＴＯＫＥＮ count too. */
const isSecret = (name: string) => SECRET_NAME.test(name.normalize('NFKC').replace(/([\p{Ll}\d])(\p{Lu})/gu, '$1_$2'));

/** Letters and digits mixed as no name is, or a UUID: remote servers give out addresses with a key in the path. */
const RANDOM = /(?=[a-z]{0,15}\d)(?=\d{0,15}[a-z])[a-z\d]{16}|[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}/i;
const RANDOM_MIXED = /(?=[\w-]{0,19}\d)(?=[\w-]{0,19}[a-z])(?=[\w-]{0,19}[A-Z])[\w-]{20}/;
const random = (s: string) => RANDOM.test(s) || RANDOM_MIXED.test(s);
/** What a value may be that says which version runs. */
const VERSION_NAME = /(?:rev|revision|commit|sha\d*|ref|hash|digest|image|version|tag)$/i;

/** The name in name=value, "name": value or name: value. */
const NAME = /(?<![\p{L}\p{N}_.$-])([\p{L}\p{N}_.$-]+)(?:(?:\\?["'])?\s*=\s*|\\?["']\s*:\s*|\s*:\s+|:(?=["']))/gu;
/** Its value: in quotes, in brackets, or up to the next separator; in a command line it ends with its word. */
const VALUE = String.raw`(\\"|"|')?(?:(?<=\\")(?:[^"\\]|\\[^"])*(?:\\"|$)|(?<=[^\\]")(?:[^"\\]|\\.)*(?:"|$)|(?<=')[^']*(?:'|$)|\{[^}]*\}?|\[[^\]]*\]?|`;
const VALUE_IN_TEXT = new RegExp(`${VALUE}[^"',;&}]+)`, 'suy');
const VALUE_IN_COMMAND = new RegExp(String.raw`${VALUE}[^\s"',;&|}]+)`, 'suy');
const RANDOM_VALUE = /["']?([\w+=~.-]{16,200})(?=$|[\s"',;&|}])/y;

function hidePairs(text: string, valueAt: RegExp): string {
  let out = '';
  let done = 0;
  NAME.lastIndex = 0;
  for (let m; (m = NAME.exec(text)); ) {
    const at = NAME.lastIndex;
    RANDOM_VALUE.lastIndex = valueAt.lastIndex = at;
    if (!isSecret(m[1]!) && (VERSION_NAME.test(m[1]!) || !random(RANDOM_VALUE.exec(text)?.[1] ?? ''))) continue;
    const value = valueAt.exec(text);
    if (!value) continue;
    out += `${text.slice(done, at)}${value[1] ?? ''}[hidden]${value[1] ?? ''}`;
    done = NAME.lastIndex = valueAt.lastIndex;
  }
  return out + text.slice(done);
}

function urlWithoutSecrets(url: string): string {
  const [, scheme, host, path, query = '', fragment] = /^(\w+:\/\/)(?:[^/?#]*@)?([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/is.exec(url)!;
  // The commit in the address of a public archive is no key.
  const commit = /^(?:[\w-]+\.)?(?:github|gitlab|githubusercontent)\.com$/i.test(host!) ? /^[\da-f]{40}(?!\w)/ : /(?!)/;
  const user = url.slice(scheme!.length).startsWith(host!) ? '' : '[hidden]@';
  return scheme + user + host + path!.replace(/[^/]+/g, (part) => (random(part) && !commit.test(part) ? '[hidden]' : part.replace(/(;[^=;]*=)[^;]+/g, '$1[hidden]'))) + query.replace(/([?&])([^=&]*)(=[^&]*)?/g, (_, sep, name, value) => sep + (value ? `${name}=[hidden]` : random(name) ? '[hidden]' : name)) + (fragment ? (isSecret(fragment) || random(fragment) ? '#[hidden]' : fragment) : '');
}

/** The strings under a telling name in parsed JSON, however deep. */
function hideInJson(v: unknown, secret = false): unknown {
  if (typeof v === 'string') return secret ? '[hidden]' : withoutSecrets([v])[0];
  if (typeof v !== 'object' || v === null) return secret && typeof v === 'number' ? '[hidden]' : v;
  if (Array.isArray(v)) return secret ? v.map((x) => hideInJson(x, true)) : v.every((x) => typeof x === 'string') ? withoutSecrets(v) : v.map((x) => hideInJson(x));
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, hideInJson(x, secret || isSecret(k) || /headers?$/i.test(k))]));
}
function jsonWithoutSecrets(text: string): string | undefined {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return undefined;
  }
  try {
    const safe = JSON.stringify(hideInJson(v));
    return safe === JSON.stringify(v) ? text : safe;
  } catch {
    return '[hidden]'; // nested too deep to look through
  }
}

/** What may stand between an option and its value: also the end of a line that goes on. */
const SKIP = /^(?:--|\\\r?\n?)$/;
const HEADER_OPTION = /^(?:-H|--?[\w-]*headers?)$/i;
const SHELL_OPTION = /^(?:-[a-z]{0,6}c[a-z]{0,3}|\/[ck]|--?command|--call)$/i;

/** Where each word of a command line starts and ends. A quote that is never closed is a letter: don't. */
function shellWords(line: string): [number, number][] {
  const words: [number, number][] = [];
  const open = new Set<string>();
  let start = -1;
  for (let i = 0; i <= line.length; i++) {
    const c = line[i];
    if (c === undefined || /\s/.test(c)) {
      if (start >= 0) words.push([start, i]);
      start = -1;
      continue;
    }
    if (start < 0) start = i;
    if (c === '\\') i += i + 1 < line.length ? 1 : 0;
    else if ((c === '"' || c === "'") && !open.has(c)) {
      let end = i + 1;
      while (end < line.length && line[end] !== c) end += c === '"' && line[end] === '\\' ? 2 : 1;
      if (end < line.length) i = end;
      else open.add(c);
    }
  }
  return words;
}

/** The same rules for each word of a command line in one argument. */
function hideInWords(line: string): string {
  const words = shellWords(line);
  const bare = words.map(([from, to]) => line.slice(from, to).replace(/^(["'])(.*)\1([;&|]*)$/s, '$2$3'));
  if (bare[0] === line) return line;
  const safe = withoutSecrets(bare);
  let out = '';
  let done = 0;
  words.forEach(([from, to], n) => {
    if (safe[n] === bare[n]) return;
    out += line.slice(done, from) + safe[n];
    done = to;
  });
  return out + line.slice(done);
}

/** scheme://user:password@host, for what is no web address. */
const hideLogins = (text: string) =>
  text.replace(/[^\s"']+/g, (word) => {
    const start = /\b(?!https?:|wss?:)[a-z][a-z\d+.-]{0,30}:\/\/[^:/@]*:/i.exec(word);
    const from = start ? start.index + start[0].length : 0;
    const to = word.lastIndexOf('@');
    return start && to > from ? `${word.slice(0, from)}[hidden]${word.slice(to)}` : word;
  });

/**
 * The value of an option, variable, header or setting whose name says it is a secret, a key in a published format (a URL with a
 * password is one), the values of a URL's query and what looks random are left out; the names stay.
 */
export function withoutSecrets(args: string[]): string[] {
  return args.map((a, i) => {
    if (/^(?:https?|wss?):\/\/\S+$/i.test(a)) return hasCredential(a) ? '[hidden]' : urlWithoutSecrets(a);
    if (SKIP.test(a)) return a;
    let b = i - 1;
    while (b > 0 && SKIP.test(args[b]!)) b--;
    const before = args[b] ?? '';
    const named = /^(-{0,2}[^=\s"'{:]+)=/.exec(a) ?? /^((?:--?|\/)[^=\s"'{:/]+):(?![\\/])/.exec(a) ?? /^([\p{L}_-]+):(?=[^\s\\/])/u.exec(a);
    // image:tag and volume:/path have the third form too: only a name that is nothing but a secret's counts there.
    if (named && isSecret(named[1]!) && (a[named[1]!.length] === '=' || /^[-/]/.test(a) || /^(?:api[-_]?key|token|secret|\P{ASCII}+|passw(?:or)?d)$/iu.test(named[1]!)) && !(/\s/.test(a) && SHELL_OPTION.test(before))) return `${a.slice(0, named[1]!.length + 1)}[hidden]`;
    const header = /^((?:-H|--?[\w-]*headers?=)["']?[\w-]+:)|^--?[\w-]*headers?=/i.exec(a);
    if (header) return `${header[1] ?? header[0]}[hidden]`;
    // --headers NAME VALUE, --header "NAME: VALUE"
    if (HEADER_OPTION.test(before) && !/^--?[a-z]/i.test(a)) return /^[\w-]{1,40}$/.test(a) && !random(a) && /^[^-]/.test(args[i + 1] ?? '') ? a : `${/^[\w-]+(?=[:=])/.exec(a)?.[0] ?? ''}:[hidden]`.replace(/^:/, '');
    if (HEADER_OPTION.test(args[b - 1] ?? '') && /^[\w-]{1,40}$/.test(before)) return '[hidden]';
    if ((/^--?[^=\s]+$/.test(before) || /^\/(?:api[-_]?key|token|secret|passw(?:or)?d)$/i.test(before)) && isSecret(before) && (!a.startsWith('-') || random(a)) && !(/pwd$/i.test(before) && /^(?:[~.]*[\\/]|[a-z]:\\)/i.test(a))) return '[hidden]'; // --pwd /home/me is a folder
    if (/^(?:-u|--(?:proxy-)?user)$/.test(before) && /^[^:\s]+:(?!\d+$)./.test(a) && !/(?:docker|podman|nerdctl)(?:\.exe)?$/i.test(args[0]!)) return a.replace(/:.*/s, ':[hidden]');
    if (/\s/.test(a) && SHELL_OPTION.test(before)) return hidePairs(hideInWords(a), VALUE_IN_COMMAND);
    if (hasCredential(a) || (/^-{0,2}\w[\w-]*$/.test(a) && random(a))) return '[hidden]';
    // root:password@tcp(host:3306)/db
    const login = /^([^\s:/@]+:)(?!\/\/)[^\s@]+(@(?!sha\d)(?:\w+\(|[\w.-]+:\d).*)$/s.exec(a);
    if (login) return `${login[1]}[hidden]${login[2]}`;
    const json = /^\s*[[{"]/.test(a) ? jsonWithoutSecrets(a) : undefined;
    if (json !== undefined) return json;
    const text = hidePairs(hideLogins(a.replace(/\b(?:https?|wss?):\/\/[^\s"'`<>\\]+/gi, urlWithoutSecrets)), VALUE_IN_TEXT);
    // --stdio "npx server --api-key ...", ssh host "..."
    return /\s/.test(text) && /(?:^|\s)-{1,2}\p{L}/u.test(text) ? hideInWords(text) : text;
  });
}

/**
 * The server text of an old record, for output that may leave this computer: versions before 0.1.21 left some keys in it. Where
 * one argument ends and the next begins is lost there, so with a key goes all that follows it up to the next option.
 */
export function oldWithoutSecrets(text: string): string {
  const safe = withoutSecrets(hidePairs(text, VALUE_IN_COMMAND).split(' ')).join(' ');
  return safe === text ? text : safe.replace(/\[hidden\](?: (?!-)\S*)+/g, '[hidden]');
}
