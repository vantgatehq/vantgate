// What a command or a program names only once it runs: a path put together from variables, a list, braces or join(), and a folder that holds
// logins opened as a whole. The rules of outgoing.ts are tried on this reading too; it never takes the place of the text as given.

import { shellCommands } from './named.ts';

/** How long what is filled in may get in all, and one value by itself: a=$a$a doubles each time. */
const ROOM = 200_000;
const LONG = 2000;
/** How many words one word may become ({a,b}, a loop over a list). */
const MANY = 1000;
const FEW = 5;
/** How many variables and braces of one word are filled in. */
const ROUNDS = 40;
/** Whether a value or a reading of a word was left out. What was not looked at must not pass for harmless: `hidden-command` asks then. */
let dropped = false;

type Values = Map<string, string[]>;
const bare = (s: string) => s.replace(/["']/g, '');
const set = (to: Values, name: string, value: string, more: boolean) => {
  const old = to.get(name) ?? [];
  const now = more && old.length ? old[0] + value : value;
  const all = [now, ...old.filter((v) => v !== now)];
  if (now.length > LONG || all.length > MANY) dropped = true;
  if (now.length <= LONG) to.set(name, all.slice(0, MANY));
};
const VARIABLE = /\$\{(\w+)(?:(:?[-=]|%%?|##?|\/\/?|:)([^{}]*))?\}|\$(?:env:)?(\w+)|%(\w+)%/gi;
/** What the first { } of a word opens into, the outer one first: {a,b{c,d}} is a, b{c,d}. */
function brace(w: string): string[] | undefined {
  let best: number[] | undefined;
  const open: number[][] = [];
  for (let i = 0; i < w.length; i++) {
    if (w[i] === '{') open.push([i]);
    else if (w[i] === ',') open.at(-1)?.push(i);
    else if (w[i] === '}') {
      const at = open.pop();
      if (at && w[at[0]! - 1] !== '$' && (!best || at[0]! < best[0]!) && (at.length > 1 || /^\{[a-z]\.\.[a-z]$/i.test(w.slice(at[0], Math.min(i, at[0]! + 9))))) best = [...at, i];
    }
  }
  if (!best) return undefined;
  const [from, end] = [best[0]!, best.at(-1)!];
  const [first, last] = [w.charCodeAt(from + 1), w.charCodeAt(end - 1)];
  const parts = best.length > 2 ? best.slice(0, -1).map((a, i) => w.slice(a + 1, best[i + 1])) : Array.from({ length: Math.max(0, last - first + 1) }, (_, i) => String.fromCharCode(first + i));
  return parts.map((x) => w.slice(0, from) + x + w.slice(end + 1));
}
/** One word with its variables and braces filled in: every word it can become. */
function fill(word: string, values: Values, many: number, self = '', braces = true): string[] {
  // Each with the variables filled in on the way to it. What a variable holds was worked out when it was given: its own name in there (PATH=$x:$PATH) stands for nothing more.
  let out: [string, string[]][] = [[word, []]];
  // Several variables with several values each multiply; one alone does not.
  const sizes = [...new Set([...word.matchAll(VARIABLE)].map((m) => m[1] ?? m[4] ?? m[5]!))].map((n) => (n === self ? 1 : (values.get(n)?.length ?? 0)));
  const each = sizes.filter((n) => n > 1).length > 1 ? many : MANY;
  if (sizes.some((n) => n > each)) dropped = true;
  for (let round = 0; ; round++) {
    let more = false;
    let left = ROOM;
    let made = 0;
    const count = <T>(words: T[]) => ((made += words.length), words);
    out = out.flatMap(([w, done]): [string, string[]][] => {
      // Not only what is kept: two variables with 1,000 values each are a million words to make.
      if ((left -= w.length) < 0 || made > MANY) return ((dropped = true), []);
      const v = [...w.matchAll(VARIABLE)].find((m) => !done.includes(m[1] ?? m[4] ?? m[5]!) && (values.has(m[1] ?? m[4] ?? m[5]!) || /^:?[-=]$/.test(m[2] ?? '')));
      if (v) {
        more = true;
        const name = v[1] ?? v[4] ?? v[5]!;
        const known = values.get(name)?.slice(0, name === self ? 1 : each); // PATH=x:$PATH
        const change = (x: string, how: string | undefined, by: string) => {
          const [from, to = ''] = by.split('/');
          const [skip = 0, take] = by.split(':').map(Number);
          return !how || /[-=]/.test(how) ? x : how[0] === '%' ? (by && x.endsWith(by) ? x.slice(0, -by.length) : x) : how[0] === '#' ? (x.startsWith(by) ? x.slice(by.length) : x) : how === ':' ? x.slice(skip, take === undefined ? undefined : skip + take) : from ? x.replaceAll(from, to) : x;
        };
        // One variable has one value in one word, however often it stands there.
        return count([...(known ?? []), ...(v[2] && /[-=]/.test(v[2]) ? [bare(v[3]!)] : [])]).map((x) => [w.replace(VARIABLE, (all, a?: string, how?: string, by = '', b?: string, c?: string) => ((a ?? b ?? c) === name ? change(x, how, by) : all)), [...done, name]]);
      }
      const b = braces && brace(w);
      if (!b) return [[w, done]];
      more = true;
      return count(b).map((x) => [x, done]);
    });
    if (out.length > MANY) [out, dropped] = [out.slice(0, MANY), true];
    if (!more) break;
    if (round === ROUNDS) {
      dropped = true;
      break;
    }
  }
  return [...new Set(out.map(([w]) => w))];
}

/** How programs name the home folder. */
const PROGRAM_HOME = /\b(?:pathlib\.)?Path\.home\(\)|\b(?:\w+\.)?homedir\(\)|\bDir\.home\b|\bprocess\.env\.(?:HOME|USERPROFILE)\b|\b(?:os\.)?(?:environ\[|getenv\(|environ\.get\()\s*["'](?:HOME|USERPROFILE)["']\s*[\])]|\$ENV\{HOME\}|\b(?:os\.path\.)?expanduser\(["']~["']\)/g;
const VALUE = String.raw`((?:"[^"\n]*"|'[^'\n]*'|[^\s;|&()<>"'\x60])*)`;
const GIVES = new RegExp(
  [
    String.raw`(?:^|[\s;|&(){"'\x60])(?:\$env:|\$)?([A-Za-z_]\w*)(\+?)=(?!=|~\s)${VALUE}`, // a=b, $env:A="b"
    String.raw`\bfor\s+\(?(\w+)\s+in\s+([^;\n]*)`, // also Python's, over a list
    String.raw`\bread\s+(?:-r\s+)?(\w+)\s*<<<\s*${VALUE}`,
    String.raw`\bset\s+--\s+([^;\n|&]*)`,
    String.raw`(?:^|[\s;(])\$?([A-Za-z_]\w*)\s+=\s([^\n;]*)`, // of a program: p = join(home, ".codex")
  ].join('|'),
  'gm',
);
const line = (s: string) => /[^;\n]*/.exec(s)![0];
/** From "(" to the ")" that closes it, or to the end of the line. */
const bracket = (s: string) => {
  let open = 0;
  const end = [...s].findIndex((c) => ((open += +(c === '(') - +(c === ')')), !open || c === '\n' || c === ';'));
  return end < 0 ? s : [...s].slice(0, end).join('');
};
const TEXTS = /"([^"\n]*)"|'([^'\n]*)'/g;
/** The path a program's expression gives, as far as it is written out: join(expanduser("~"), ".codex") is ~/.codex. */
const pathOf = (expression: string) => {
  const parts = [...expression.matchAll(TEXTS)].map((m) => (m[1] ?? m[2])!).filter((t) => t && !/^(r|rb|utf-?8|(node:)?(os|path|fs))$/i.test(t));
  return parts.map((t) => (/^(HOME|USERPROFILE)$/.test(t) ? '~' : t)).join('/').replace(/\/{2,}/g, '/');
};

// '{name:x,rank:1}' in quotes is data; a shell opens such braces only outside of them.
const JSON_TEXT = /^(--?[\w-]+=)?["'][[{]*\{["'$\w\\-]+:/;

/** Nobody writes a command whose own text grows past all measure (a=$a$a;a=$a$a;...): it hides what it names. */
export const outgrows = (s: string): boolean => (workedOut(s), last![2]);

let last: [string, string, boolean] | undefined;
/** The command with everything filled in that can be worked out from its own text, or the command itself. The last answer is kept: several checks ask. */
export function workedOut(s: string): string {
  if (last?.[0] !== s) {
    let [text, full] = work(s, MANY);
    // A long ordinary script, where every variable had several values: with fewer of them it fits.
    if (full) {
      const few = work(s, FEW);
      [text, full] = [`${text}\n${few[0]}`, few[1]];
    }
    last = [s, text, full];
  }
  return last[1];
}
function work(s: string, many: number): [string, boolean] {
  const program = /["'][\s)]*[+,/]|[+,/]\s*f?["']|\bf["']/.test(s);
  if (!/[$%{\x60]/.test(s) && !program && !/\benv\s+(-C|--chdir)|\s(-v|--volume)[=\s]/.test(s)) return [s, false];
  let t = s
    .replace(/\$'((?:[^'\\]|\\[^])*)'/g, (_, x: string) => `'${x.replace(/\\x([\da-f]{1,2})|\\u([\da-f]{1,4})|\\([0-7]{1,3})/gi, (_a, h?: string, u?: string, o?: string) => String.fromCharCode(parseInt(h ?? u ?? o!, o ? 8 : 16)))}'`)
    .replace(/(?:\$\(|\x60)\s*(?:echo(?:\s+-n)?|printf)\s+([^()\x60;|&<>\n]*)(?:\)|\x60)/g, (_, x: string) => {
      const [form = '', ...rest] = x.trim().split(/\s+/).map(bare);
      return form.includes('%s') ? form.replace(/%s/g, () => rest.shift() ?? '') : [form, ...rest].join(' ');
    })
    .replace(PROGRAM_HOME, "'~'")
    .replace(/\benv\s+(?:-C\s*|--chdir[=\s]\s*)(\S+)\s/g, 'cd $1 && ');
  // A loop that adds to a word each time (for x in a b; do p=$p$x; done) is written out; the others only need every value there is.
  t = t.replace(/\bfor\s{1,9}(\w{1,60})\s{1,9}in\s{1,9}([^\n;|&()<>\x60$]{1,2000})[;\n]\s{0,99}do\s([^]{1,500}?)[;\n]\s{0,99}done\b/g, (all, name: string, list: string, body: string) => {
    const words = list.trim().split(/\s+/);
    return words.length <= 100 && /\b(\w{1,60})(?:\+=|=["']?\$\{?\1\b)/.test(body) ? words.map((w) => body.replace(/\$(\w{1,60})/g, '${$1}').replace(VARIABLE, (v, a?: string, how?: string, _by?: string, b?: string) => ((a ?? b) === name && !how ? w : v))).join('; ') : all;
  });
  const values: Values = new Map();
  dropped = false;
  let room = ROOM + 4 * t.length;
  // a="$b$a" before a has a value: nothing stands there.
  const unset = (text: string, name: string) => (values.has(name) ? text : text.replace(VARIABLE, (all, a?: string, change?: string, _to?: string, b?: string, c?: string) => ((a ?? b ?? c) === name && !change ? '' : all)));
  const give = (name: string, text: string, more = false) => {
    if (room > 0) for (const x of fill(unset(bare(text), name), values, many, name)) (room -= x.length), set(values, name, x, more);
  };
  const some = (words: string[]) => (words.length > MANY ? ((dropped = true), words.slice(0, MANY)) : words);
  for (const m of t.matchAll(GIVES)) {
    if (m[1]) t[m.index + m[0].length] === '(' ? give(m[1], pathOf((m[3]!.endsWith('$') ? bracket : line)(t.slice(m.index + m[0].length, m.index + m[0].length + LONG)))) : give(m[1], m[3]!, m[2] === '+');
    else if (m[4]) for (const w of some(m[5]!.split(/[\s,[\]()]+/)).reverse()) w && give(m[4], w);
    else if (m[6]) give(m[6], m[7]!);
    else if (m[8] !== undefined) for (const [i, w] of some(m[8].split(/\s+/)).entries()) give(String(i + 1), w);
    else if (m[9]) give(m[9], pathOf(m[10]!));
  }
  // A folder that a container is given under another name: -v ~/.codex:/x ... cat /x/auth.json
  const volumes = [...t.matchAll(/\s(?:-v|--volume)[=\s]\s{0,99}["']?([^\s:"']+):(\/[^\s:"']*[^\s:"'/])/g)];
  if (volumes.length > 20) dropped = true;
  for (const m of volumes.slice(0, 20)) if (/[~$.]/.test(m[1]!)) t = t.slice(0, m.index + m[0].length) + t.slice(m.index + m[0].length).replaceAll(m[2]!, m[1]!);
  if (/[$%{]/.test(t))
    t = t.replace(/[^\s;|&()<>\x60]+/g, (word) => {
      if (!/[$%{]/.test(word)) return word;
      const all = room > 0 ? fill(word, values, many, '', !JSON_TEXT.test(word)).join(' ') : word;
      return (room -= all.length) > 0 ? all : word;
    });
  const full = room <= 0 || dropped;
  if (!program) return [t, full];
  const value = (all: string, name: string) => (values.has(name) ? `'${values.get(name)![0]}'` : all);
  t = t
    .replace(/(?<![\w$.'"/])([A-Za-z_]\w*)(?=\)*\s*[+,/]\s*f?["'])/g, value)
    .replace(/(["']\s*[+,/]\s*)([A-Za-z_]\w*)(?![\w('"])/g, (all, before: string, name: string) => (values.has(name) ? before + value(all, name) : all))
    .replace(/(?<!\$)\{([A-Za-z_]\w*)\}/g, (all, name: string) => values.get(name)?.[0] ?? all)
    .replace(/["']\)*\s*\+\s*f?["']/g, '')
    .replace(/["']\)*\s*\/\s*f?["']/g, '/');
  if (/\b(join|joinpath|resolve|Path|combine)\s*\(/i.test(t)) t = t.replace(/["']\)*\s*,\s*f?["']/g, '/');
  return [t, full];
}

// The folders where AI tools and developer tools keep their login, and those above them.
export const HOME = String.raw`(?:~|\$\{?HOME\}?|\$env:USERPROFILE|%USERPROFILE%|\/root|(?:\/home|\/Users|[a-z]:[\\/]Users)[\\/][^\\/]+)`;
const LOGIN_FOLDER = new RegExp(String.raw`^${HOME}[\\/](?:\.(?:claude|codex|gemini|qwen|openclaw|copilot|cline(?:[\\/]data(?:[\\/]settings)?)?|azure|mcp-auth|kube|docker)|\.config[\\/](?:gh|gcloud|github-copilot|goose|glab-cli)|\.local[\\/]share[\\/]opencode)$`, 'i');
const ABOVE = new RegExp(String.raw`^(?:${HOME}(?:[\\/](?:\.config|\.local|\.local[\\/]share))?|[\\/](?:home|Users))$`, 'i');
/** Where the login lies in a file whose name a shell's * leaves out. */
const DOTTED = /[\\/]\.claude$/i;

export type Folder = 'login' | 'above' | undefined;
/** What a path as a whole holds; `inside`: only what a wildcard at its end picks. */
export function loginFolder(path: string): { is: Folder; inside: boolean } {
  let p = path.replace(/([\\/]\.?)+$/, '') || path;
  const inside = /[\\/]\*+([\\/]\*+)?$/.test(p);
  if (inside) p = p.replace(/([\\/]\*+)+$/, '');
  const is = LOGIN_FOLDER.test(p) ? 'login' : ABOVE.test(p) ? 'above' : undefined;
  // ~/* leaves out every hidden folder, ~/.claude/* the hidden file.
  return inside && (DOTTED.test(p) || (is === 'above' && !/\.(config|local)/.test(p))) ? { is: undefined, inside } : { is, inside };
}

/** Whether a search pattern is one that a file with a login matches: nothing much, or a word of one. "hooks" and "model" are not. */
export const matchesLogin = (pattern: string) => !/[\p{L}\d]{3}/u.test(pattern.replace(/\\[a-z]|\[[^\]]*\]/gi, '')) || /tok|oauth|auth|secret|key|cred|passw|access|refresh|bearer|eyJ|sk-|gh[opsu]_|login|account|user|expir|https?/i.test(pattern);

// Calls of a program that take a folder as a whole.
const COPIES = /\b(copytree|make_archive|cpSync|cp_r|copySync)\b/;
const LISTS = /\b(iterdir|r?glob(Sync)?|listdir|scandir|readdir(Sync)?|walk|Dir\.\w+)\b/;
const PACKS = /^(tar|bsdtar|zip|7z[az]?|cp|scp|rsync|mv|ln|cpio|pax|ditto|copy|xcopy|robocopy|copy-item|move|move-item|compress-archive)$/;
const TO_LAST = /^(cp|scp|rsync|mv|ln|ditto|copy|xcopy|robocopy|copy-item|move|move-item)$/;
const SHOWS = /^(cat|tac|nl|head|tail|less|more|bat|awk|gawk|sed|cut|paste|sort|strings|od|xxd|hexdump|base64|jq|yq|zcat|gzip|diff|curl|type|gc|get-content)$/;
const BEFORE = /^(while|until|sudo|doas|time|nice|nohup|command|exec|env|if|then|else|elif|do|!|\{|timeout|\d+[smh]?|\w+=.*)$/;
const HARMLESS = /^(rm|rmdir|ls|stat|chmod|chown|touch|du|file|basename|dirname|echo|printf|test|mkdir|wc|realpath|sha\d*sum|md5sum|true)$/;
const FINDS = /^(grep|egrep|fgrep|rg|ag|ack)$/;

/** Whether a command opens such a folder as a whole: packs or copies it, or shows what its files hold. Listing it, copying into it and a search for another word pass. */
export function opensLoginFolder(s: string, depth = 0): boolean {
  if (!/\.(claude|codex|gemini|qwen|openclaw|copilot|cline|azure|mcp-auth|kube|docker|config|local)\b|~|HOME|USERPROFILE|\/(home|Users|root)\b/i.test(s)) return false;
  if (COPIES.test(s) || (LISTS.test(s) && /read|open|print/i.test(s))) for (const m of s.matchAll(/["']([~$%/a-z][^"'\n]{1,300})["']/gi)) if (loginFolder(m[1]!).is === 'login') return true;
  // To a POSIX shell \ only hides the next letter; in a path of Windows it stands between folders.
  const { commands } = shellCommands(s.replace(/(?:\b[a-z]:|~|%USERPROFILE%|\$env:USERPROFILE|\$HOME)\\[^\s"';|&]*/gi, (p) => p.replaceAll('\\', '/')));
  let cwd = '';
  let group: number[] = [];
  const goesOn = new Map<number, number>(); // of a pipeline, the last command that opens the names it reads
  for (const [n, c] of commands.entries()) {
    const at = c.words.findIndex((w) => /^(xargs|parallel|while|cpio)$/.test(w.text));
    if (c.piped && at >= 0 && !c.words.slice(at + 1).some((w) => HARMLESS.test(w.text))) goesOn.set(c.line, n);
  }
  for (const [n, c] of commands.entries()) {
    if (!group.every((g) => c.group.includes(g))) cwd = '';
    if (depth < 3) for (const w of c.words) if (/\s/.test(w.text) && w.text.length < s.length && opensLoginFolder(w.text.replace(/\$\(|\x60/g, ';'), depth + 1)) return true;
    let i = 0;
    while (i < c.words.length - 1 && BEFORE.test(c.words[i]!.text)) i++;
    if (c.words[i]!.text === 'git' && /^(grep|diff)$/.test(c.words[i + 1]?.text ?? '') && c.words.some((w) => w.text === '--no-index')) i++;
    const name = c.words[i]!.text.replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase();
    const args = c.words.slice(i + 1).map((w) => w.text);
    if (name === 'cd' || name === 'pushd') {
      const to = args.find((a) => !a.startsWith('-')) ?? '~';
      cwd = steps(from(cwd, to));
      group = c.group;
      continue;
    }
    let here = cwd;
    const folder = (a: string) => loginFolder(steps(from(here, a)));
    if (PACKS.test(name)) {
      const tar = name.endsWith('tar');
      if (tar && args.some((a, k) => /^(-[a-zA-Z]*[xt]|--(extract|get|list)$)/.test(a) || (!k && /^[a-zA-Z]*[xt]/.test(a) && !/[\\/~.]/.test(a)))) continue;
      if (tar) for (const [k, a] of args.entries()) if (/^(-[a-zA-Z]*C|--directory)$/.test(a) && args[k + 1]) here = steps(from(cwd, args[k + 1]!));
      const last = TO_LAST.test(name) && !args.some((a) => /^(-[a-zA-Z]*t|--target-directory)/.test(a)) ? args.findLastIndex((a) => !a.startsWith('-')) : -1;
      if (args.some((a, k) => k !== last && !a.startsWith('-') && !/^(-[a-zA-Z]*C|--directory|--exclude)$/.test(args[k - 1] ?? '') && (!/^[~$%/\\.]|^[a-z]:/i.test(a) || a === '.' ? here !== '' : true) && opens(folder(a).is, name))) return true;
    } else if (FINDS.test(name)) {
      if (!args.some((a) => /^-(\w*[rR]|-recursive|-hidden|\w*u)/.test(a)) && /grep$/.test(name) && c.words[i - 1]?.text !== 'git' && !args.some((a) => folder(a).inside)) continue;
      if (args.some((a) => /^(-[a-zA-Z]*[lLcq]|--(files-with\S*|files|count|quiet))$/.test(a))) continue;
      const plain = args.filter((a, k) => !a.startsWith('-') && !/^(-[ABCm]|--(include|exclude|exclude-dir|glob|type)|-[gt])$/.test(args[k - 1] ?? ''));
      const e = args.findIndex((a) => /^(-\w*e|--regexp)$/.test(a));
      const [what = '', ...where] = e >= 0 ? [args[e + 1], ...plain.filter((a) => a !== args[e + 1])] : plain;
      if ((where.length ? where : here ? ['.'] : []).some((a) => folder(a).is) && (matchesLogin(what) || args.some((a) => /^-[a-zA-Z]*v/.test(a)))) return true;
    } else if (name === 'find') {
      const run = args.findIndex((a) => /^-(exec|execdir|ok|okdir)$/.test(a));
      // cat $(find ...), for f in $(find ...)
      const before = commands[n - 1];
      const given = before !== undefined && before.group.length < c.group.length && before.words.at(-1)!.text.endsWith('$') && (SHOWS.test(before.words[0]!.text) || PACKS.test(before.words[0]!.text) || before.words[0]!.text === 'for');
      if (run < 0 ? (goesOn.get(c.line) ?? -1) <= n && !given : HARMLESS.test(args[run + 1] ?? '')) continue;
      const start = args.findIndex((a) => /^[-(!]/.test(a));
      const roots = args.slice(0, start < 0 ? args.length : start);
      const names = args.filter((_, k) => /^-i?(name|path|wholename|regex)$/.test(args[k - 1] ?? ''));
      if ((roots.length ? roots : ['.']).some((r) => folder(r).is) && (!names.length || names.some((x) => LOGIN_NAMES.some((f) => like(x, f))))) return true;
    } else if (SHOWS.test(name)) {
      if (args.some((a) => /\*/.test(a) && folder(a).inside && folder(a).is === 'login') || (name === 'diff' && args.some((a) => folder(a).is === 'login'))) return true;
    } else if (/^(ls|echo|printf)$/.test(name) && (goesOn.get(c.line) ?? -1) > n && args.some((a) => folder(a).is === 'login')) return true;
  }
  // Where the shell's own reading and ours differ (a here-document with one quote in it, backticks), each line that packs or copies is read by itself too.
  if (!depth) for (const t of new Set([s, s.replace(/\\\r?\n/g, '')])) for (const m of t.matchAll(/(?<![\w.-])(?:tar|zip|7z|cp|scp|rsync)(?:\.exe)?\s[^;|&\n)\x60]{1,4000}/gi)) if (LOGIN_NAMED.test(m[0]) && opensLoginFolder(m[0].replace(/["']/g, ''), 1)) return true;
  return false;
}
const LOGIN_NAMED = /\.(claude|codex|gemini|qwen|openclaw|copilot|cline|azure|mcp-auth|kube|docker|config|local)\b/i;
/** A home folder above is a backup's business as well, but it takes every login along. */
const opens = (is: Folder, name: string) => is === 'login' || (is === 'above' && !/^(mv|ln|move|move-item)$/.test(name));
const LOGIN_NAMES = ['auth.json', 'hosts.yml', '.credentials.json', 'oauth_creds.json', 'mcp-oauth-tokens.json', 'config.json', 'credentials', 'credentials.db', 'providers.json', 'secrets.json', 'msal_token_cache.json', 'openclaw.json', 'id_rsa', 'id_ed25519'];
/** Whether a pattern of find that says something of the name fits it. "*" by itself is the same as none. */
function like(glob: string, name: string): boolean {
  const last = glob.split('/').filter((p) => p && p !== '*').at(-1) ?? '*';
  if (last.length > 200) return true;
  const [first = '', ...rest] = last.toLowerCase().split('*');
  if (!name.startsWith(first)) return false;
  let at = first.length;
  for (const [i, p] of rest.entries()) {
    const next = i === rest.length - 1 ? (name.endsWith(p) ? name.length - p.length : -1) : name.indexOf(p, at);
    if (next < at) return false;
    at = next + p.length;
  }
  return rest.length > 0 || at === name.length;
}

const from = (cwd: string, a: string) => (!cwd || /^([\\/~$%]|[a-z]:)/i.test(a) ? a : `${cwd}/${a}`);
/** "." and ".." worked out, with the start (~, /, $HOME) kept. */
function steps(path: string): string {
  if (path.length < 200 && !/(^|[\\/])\.\.?([\\/]|$)|[\\/]{2}/.test(path)) return path;
  const out: string[] = [];
  for (const step of path.split(/[\\/]/)) if (step === '..' && out.length > 1 && out.at(-1) !== '..') out.pop(); else if (step !== '.' && (step || !out.length)) out.push(step);
  return out.slice(0, 100).join('/') || '/'; // no folder with logins lies that deep
}
