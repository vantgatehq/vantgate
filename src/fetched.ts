// Whether a command runs something as it comes from the network, before anyone could read it: curl … | sh, bash <(curl …), sh -c "$(curl …)",
// curl -o x … && sh x, irm … | iex, npx github:a/b, npm install github:a/b. Tells the addresses, for the question.
// Read as the shell splits it, so that the same words in a commit message, an echo or a file that is only written do not count.
// shortcut: not seen are a file fetched by one command and run by a later one, and a cloned, copied (scp) or unpacked project whose own scripts
// are run, until people ask for them: they are everyday work, unlike the ones above and an install from an address. Nor what a shell reads
// from a variable that "read" or "mapfile" filled, or from a file number that "exec 3<" opened: a command that wants to hide will always find a way.

import { EMPTY, shellCommands } from './named.ts';
import { takesOrders } from './orders.ts';

type Command = ReturnType<typeof shellCommands>['commands'][number];

export const SHELL = /^(?:(?:r?ba|z|k|mk|da|a|fi|c|tc)?sh|pwsh|powershell|cmd|\$\{?(?:SHELL|BASH|0)\}?)$/i;
export const PROGRAM = /^(?:python[\d.]*w?|pypy3?|node|nodejs|bun|deno|perl|ruby|php[\d.]*|lua|osascript)$/i;
const FETCH = /^(?:curl|wget2?|aria2c|https?|xh|curlie|fetch|lynx|nc|ncat|netcat|iwr|irm|invoke-webrequest|invoke-restmethod|certutil|bitsadmin|start-bitstransfer)$/i;
const FETCHES = /\b(?:iwr|irm|curl|wget|invoke-(?:webrequest|restmethod)|Download(?:String|Data))\b/i;
const AS_CODE = /^(?:eval|iex|invoke-expression)$/i;
// What may stand in front of the program.
const BEFORE = /^(?:sudo|doas|env|time|nohup|nice|ionice|setsid|stdbuf|exec|command|builtin|coproc|busybox|g?timeout|caffeinate|unbuffer|if|elif|while|until|then|else|do|!|\{|&|call|start)$/;
const STDIN = /^(?:-|\/dev\/stdin|\/dev\/fd\/0|\/proc\/self\/fd\/0)$/;
/** What shows a file as it is, on its way to a shell. */
export const SHOWS = /^(?:cat|type|gc|get-content|gunzip|zcat|xz|xzcat|bzcat|zstd|tr|sed|head|tail|base64|envsubst)$/i;
const TAKES_VALUE = {
  shell: /^(?:[-+]\w{0,5}[oO]|--(?:rcfile|init-file)|-(?:ep|ex\w*|w\w*))$/i,
  python: /^-[WXQ]$/,
  other: /^(?:-[rdIC]|--(?:require|import|loader))$/,
};
// Hand on a command line, or the text they read, to a shell that is one of their arguments.
const CARRIES = /^(?:find|ssh|docker|podman|kubectl|oc|su|runuser|wsl|chroot|nsenter|lxc|xargs|parallel|watch|script|tmux|screen)$/;
const TAKES_LINE = /^(?:ssh|su|runuser|wsl|parallel|watch|script|tmux|screen)$/;
const OPENS = /^(?:\{|while|until|for|if)$/;
const CLOSES = /^(?:\}|done|fi|esac)$/;
const WINDOWS = /\b(?:iwr|irm|invoke-\w+|powershell|pwsh|cmd|certutil|bitsadmin|new-object)\b|\.(?:exe|ps1|bat|cmd)\b|\b[a-z]:\\/i;
const THIS_COMPUTER = /^(?:localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0|host\.docker\.internal)$/;
const ELSEWHERE = /^(?:-\w*x|--(?:proxy(?:1\.0)?|preproxy|socks\w*(?:-hostname)?|resolve|connect-to|config|(?:abstract-)?unix-socket|doh-url|dns-servers|execute|input-file|base)(?:=.*)?|-K)$/;
const ELSEWHERE_WGET = /^-\w*[eiB]$/;
const SET_ELSEWHERE = /\b(?:(?:https?|all)_proxy|CURL_HOME|CURL_CA_BUNDLE|WGETRC)=|\b(?:curl|wget)\s?\(\)|\balias\s{1,9}(?:curl|wget)=|(?:^|[\s;&|(])\.{1,2}\/(?:curl|wget)\s/i;
/** Code that asks the network for something and runs a text as code. */
const CODE_FETCHES = /\burlopen\b|\brequests\.get\b|\bhttpx\.|\bfetch\s*\(|\bhttps?['")]*\.get\b|LWP\b|open-uri\b|\b(?:file_get_contents\(|include|require|import)\s*\(?\s*["']https?:/i;
// What stands in quotes in such code is handed to a shell.
const CODE_CALLS_SHELL = /\b(?:subprocess|child_process|system|popen|execSync|shell_exec)\b/;
const CODE_RUNS = /\b(?:exec|eval|execSync|Function|runInThisContext|instance_eval|system|popen|check_call|check_output)\s*\(|\bthen\(\s*eval\b|\beval\s+(?:get|URI|`)|\b(?:include|require)(?:_once)?\s*\(?\s*["']https?:|\bimport\s*\(?\s*["']https?:/;
// Runs a package by its name, or by an address.
const RUNNER = /^(?:npx|bunx|pnpx|uvx|(?:npm|pnpm|yarn|bun)\s+(?:exec|x|dlx|create|init)|uv\s+(?:run|tool\s+run)|pipx\s+run|deno\s+(?:run|x|serve))(?=\s|$)/;
/** What gives out something from another computer, by its first words. */
const GIVES = /^(?:gh (?:api|gist|release)|aws s3 cp \S+ -|(?:gsutil|gcloud storage) cat|git archive .*--remote\S*|ssh|socat|openssl s_client|dig|host|nslookup|ftp)(?= |$)/;
const REMOTE = /^(?:(?:github|gitlab|bitbucket|gist):|git[+@:]|https?:|ssh:)\S/i;
const SHORT_REMOTE = /^[\w-][\w.-]*\/[\w.-]+(?:#\S*)?$/;

// An install runs the scripts of the package, and from an address there is no registry that tells its age or that it is malware.
const INSTALL = /^(?:(?:npm|pnpm|yarn|bun)\s+(?:global\s+|workspace\s+\S+\s+)?(?:i|ins?|inst|insta|instal|install|isnt|isnta|isntal|isntall|add|it|install-test|ln|link)|(?:python[\d.]*|py)\s+-m\s+pip\s+install|(?:pip[\d.]*|pipx|pipenv)\s+install|pipx\s+inject|(?:poetry|pdm)\s+add|uv\s+(?:add|(?:pip|tool)\s+install))(?=\s|$)/;
const VALUE_OF_INSTALL = /^(?:-[icft]|--(?:index-url|extra-index-url|default-index|index|find-links|constraint|target|prefix|proxy|trusted-host|registry|cache|cwd|dir|python|workspace|filter|tag))$/;
const VALUE_OF_RUNNER = /^--(?:python|index|index-url|default-index|cache|registry|userconfig|cwd|dir|prefix)$/;
const base = (path: string) => path.slice(-1000).split(/[\\/]/).filter(Boolean).at(-1) ?? '';
export const nameOf = (word: string) => base(word).replace(/\.(?:exe|cmd)$/i, '');

/** From the program on: without sudo -u me, env A=b or if before it. */
export function start(words: readonly string[]): number {
  let before = '';
  for (let i = 0; i < words.length; i++) {
    const w = words[i]!;
    if (BEFORE.test(nameOf(w))) before = w;
    else if (before && /^(?:-[ugnkhCa]|--chdir)$/.test(w)) i++; // its value is the next word
    else if (EMPTY.test(w) && !SHELL.test(w) && /^[^-]/.test(words[i + 1] ?? '')) continue; // $V curl …: nothing may stand in it
    else if (!/^\w+\+?=/.test(w) && !(before && /^[-\d]/.test(w)) && !(/^start$/i.test(before) && /^\/\w+$/.test(w))) return i;
  }
  return words.length;
}

/** What an interpreter with these arguments runs: what it reads, the code that comes next, or a file. */
export function runsWhat(name: string, args: readonly string[]): { stdin?: true; code?: string; file?: string } {
  const shell = SHELL.test(name);
  const python = /^py/i.test(name);
  const code = shell ? (/^cmd$/i.test(name) ? /^\/[ckr]$/i : /^p/i.test(name) ? /^-(?:c|com\w*)$/i : /^-\w*c$/) : python ? /^-\w*[cm]$/ : /^php/i.test(name) ? /^-[rBRF]$/ : /^(?:-\w*[eE]|-pe?|--eval|--print|eval)$/;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (STDIN.test(a) || (shell && /^-\w*s$/.test(a) && !/^(?:pwsh|powershell)$/i.test(name))) return { stdin: true };
    if (code.test(a)) return args[i + 1] !== undefined && STDIN.test(args[i + 1]!) ? { stdin: true } : /m$/.test(a) && !shell ? {} : { code: args.slice(i + 1, /^(?:cmd|pwsh|powershell)$/i.test(name) ? undefined : i + 2).join(' ') };
    if (/^powershell$/i.test(name) && /\s/.test(a)) return { code: args.slice(i).join(' ') };
    if (/^-f(?:ile)?$/i.test(a) && /^(?:pwsh|powershell)$/i.test(name)) return { file: args[i + 1] ?? '' };
    if (TAKES_VALUE[shell ? 'shell' : python ? 'python' : 'other'].test(a)) i++;
    else if (!/^[-+]/.test(a) && !(/^(?:bun|deno)$/i.test(name) && a === 'run') && a !== '$') return { file: a };
  }
  return { stdin: true };
}

/** What a program that fetches is given as an address, as it is written. */
function givenTo(words: readonly string[]): string[] {
  const plain = words.slice(1).filter((w, i) => (!/^-/.test(words[i]!) || /^(?:-[fsSLkgvq]+|--url)$/.test(words[i]!)) && /^(?!-)[\w-]+(?:\.[\w-]+)*(?::\d+)?(?:[/?]\S*)?$/.test(w) && /[.:]|^localhost/.test(w));
  const urls = words.flatMap((w) => /^(?:--\w[\w-]*=)?["'(]*(https?:\/\/[^\s"'`)]+)/i.exec(w)?.[1] ?? []);
  return /^(?:curl|wget2?)$/.test(nameOf(words[0] ?? '')) ? [...urls, ...plain] : urls.length ? urls : plain.slice(0, 1);
}

/** The addresses a program that fetches is given, with a space between them and '' for what cannot be read here; undefined when they are all of this computer. */
function addressOf(words: readonly string[]): string | undefined {
  const given = givenTo(words);
  const elsewhere = words.some((w) => ELSEWHERE.test(w) || (/^wget/.test(nameOf(words[0]!)) && ELSEWHERE_WGET.test(w)));
  const all = new Set<string>(given.length ? [] : ['']);
  // shortcut: the first 20, so that a list of thousands takes no time; the rest count as one that cannot be read.
  for (const g of given.slice(0, 20)) {
    const url = /^https?:/i.test(g) ? g : `http://${g}`;
    const u = !/[$`]/.test(g) && URL.canParse(url) ? new URL(url) : undefined;
    if (!u) all.add('');
    else if (elsewhere || !THIS_COMPUTER.test(u.hostname)) all.add(`${u.host}${u.pathname}${u.search}`);
  }
  // Next to an address: $URL, or what another command gives.
  if (elsewhere || given.length > 20 || words.some((w, i) => i > 0 && !/^-/.test(words[i - 1]!) && /^["']?(?:\$[\w{(]|`)/.test(w))) all.add('');
  return all.size ? [...all].join(' ') : undefined;
}

/** The files a program that fetches writes, by the last part of their names; none when what it gets goes on to the next program. */
export function savedAs(name: string, words: readonly string[]): string[] {
  const asThere = () => givenTo(words).map((u) => base(u.split(/[?#]/, 1)[0]!)); // named as on the server
  const wget = /^wget/i.test(name);
  const files: string[] = [];
  let named = false; // once, however often -O stands there
  for (let i = 1; i < words.length; i++) {
    const w = words[i]!;
    const [, attached] = /^--?(?:output(?:-document)?|o|out|outfile|destination)=(.+)$/i.exec(w) ?? [];
    const next = wget ? /^(?:-\w*O|--output-document)$/.test(w) : /^(?:-[a-zA-Z]*o|--output|--out|-outf\w*|-destination)$/i.test(w) && !/^-\w*O$/.test(w);
    const to = attached ?? (next ? (words[++i] ?? '-') : wget ? /^-\w*?O(.+)$/.exec(w)?.[1] : undefined);
    if (to !== undefined && (STDIN.test(to) || to === '/dev/stdout')) return [];
    if (to !== undefined) files.push(base(to));
    else if (!wget && /^(?:-[a-zA-NP-Z]*O[a-zA-Z]*|--remote-name(?:-all)?)$/.test(w)) named = true;
  }
  if (named) files.push(...asThere());
  if (files.length) return files;
  if (/^(?:certutil|bitsadmin)$/i.test(name)) return [base(words.at(-1)!)];
  return wget || /^aria2c$/i.test(name) ? asThere() : [];
}

/** Without the text of <<EOF, unless a shell reads it. What it is written to is kept by name: that file may be run further on. */
export function withoutTexts(s: string, written: Map<string, string>): string {
  if (!s.includes('<<')) return s;
  let out = '';
  let at = 0;
  const HERE = /(?<!<)<<-?[ \t]{0,5}(["']?)([\w.-]{1,60})\1(?!<)/g;
  // shortcut: the first 200 such texts; what follows stays in and is read as commands.
  for (let n = 0; n < 200; n++) {
    HERE.lastIndex = at;
    const m = HERE.exec(s);
    const end = m ? s.indexOf('\n', HERE.lastIndex) : -1;
    if (!m || end < 0) break;
    const last = new RegExp(String.raw`\n[ \t]*${m[2]!.replaceAll('.', '\\.')}[ \t]*(?=\n|$|\))`, 'g');
    last.lastIndex = end;
    const close = last.exec(s);
    const body = s.slice(end + 1, close?.index ?? s.length);
    const line = s.slice(s.lastIndexOf('\n', m.index) + 1, end);
    const to = /(?:>\s{0,5}|\btee\s+(?:-a\s+)?)["']?([^\s"'<>|;&]+)/.exec(line)?.[1];
    out += s.slice(at, m.index) + s.slice(HERE.lastIndex, end);
    if (/(?:^|[\s|;&(/])(?:(?:ba|z|k|da)?sh|ssh|pwsh|powershell)(?=\s|$)/.test(line)) out += `\n${body}`;
    else if (to) written.set(base(to), body);
    else if (((CODE_FETCHES.test(body) && CODE_RUNS.test(body)) || (CODE_CALLS_SHELL.test(body) && FETCHES.test(body))) && /\b(?:python[\d.]*|node|perl|ruby|php)\b/.test(line)) out += `\n${line.match(/\b(?:python|node|perl|ruby|php)/)![0]} -c '${body.replaceAll("'", '"')}'`;
    at = close ? last.lastIndex : s.length;
  }
  return out + s.slice(at);
}

/** Files of one name in two folders, or a file written twice: it can be from either. */
const keep = (saved: Map<string, string>, file: string, from: string) => {
  const had = saved.get(file);
  if (had === undefined || !had.split(' ').includes(from)) saved.set(file, had === undefined ? from : `${had} ${from}`.slice(0, 5000));
};

/** The addresses that a command runs something from unseen ('' for one that cannot be read), or undefined when it does not. */
export function fetchedFrom(command: string, saved: Map<string, string> = new Map(), depth = 0): string[] | undefined {
  if (depth > 4) return undefined;
  // There a backslash stands between folders, and the shell takes nothing away.
  const windows = command.includes('\\') && WINDOWS.test(command) ? found(command.replaceAll('\\', '/'), new Map(saved), depth) : undefined;
  return found(command, saved, depth) ?? windows;
}
function found(command: string, saved: Map<string, string>, depth: number): string[] | undefined {
  const written = new Map<string, string>();
  // What cat reads from a connection of the shell is a download like any other.
  const s = withoutTexts(command, written).replace(/\bcat\s{0,5}<\s{0,5}\/dev\/(?:tcp|udp)\/([\w.:-]{1,200})\/(\d{1,5})/g, 'curl http://$1:$2');
  const from = new Set<string>();
  // f() { curl …; } and alias c=curl: a name for something that fetches.
  const makes = new Map<string, string>();
  for (const m of s.matchAll(/\b([\w-]{1,60})\s{0,5}\(\)\s{0,20}\{[^}|]{0,500}?\b((?:curl|wget)\s[^;|}\n]{0,2000})|\balias\s{1,5}([\w-]{1,60})=["']?(?:curl|wget)\b/g)) makes.set((m[1] ?? m[3])!, m[2] ? (addressOf(m[2].split(/\s+/)) ?? '') : '');
  const { commands } = shellCommands(s);
  const intoFile = (at: number) => />\s*$/.test(s.slice(Math.max(0, at - 4), at));
  const list = commands.map((c) => {
    const words = c.words.filter((w) => !intoFile(w.start)).map((w) => w.text);
    const at = start(words);
    return { c, words: words.slice(at), name: nameOf(words[at] ?? '').replace(/^[`(&]+/, ''), before: s.slice(Math.max(0, c.words[0]!.start - 12), c.words[0]!.start) };
  });
  const deeper = (a: Command, b: Command) => a.group.length > b.group.length && (!b.group.length || a.group[b.group.length - 1] === b.group.at(-1)); // each ( has a number of its own
  /** What the program itself gets from the network and passes on. */
  const gets = (k: number): string | undefined => {
    const { words, name } = list[k]!;
    if (GIVES.test(words.slice(0, 40).join(' '))) return addressOf(words);
    if (name === 'xargs' && words.some((w) => /^(?:curl|wget)$/.test(nameOf(w)))) return addressOf(words);
    if (FETCH.test(name)) {
      // curl shows each address that no -o is given for.
      const files = savedAs(name, words).length;
      return !files || (name === 'curl' && givenTo(words).length > files) ? addressOf(words) : undefined;
    }
    if (SHOWS.test(name)) for (const w of words.slice(1)) if (saved.has(base(w))) return saved.get(base(w));
    if (makes.has(name)) return makes.get(name);
    // echo "$(curl …)" | sh
    return words.slice(1).map(inside).find((a) => a !== undefined);
  };
  const inside = (word: string) => {
    const m = /(?:\$\(|`)\s*(?:[^)`|]{0,300}\|\s*)?((?:curl|wget|irm|iwr)\s[^)`]*)/i.exec(word);
    return m ? addressOf(m[1]!.split(/\s+/)) : undefined;
  };
  const within = (k: number) => {
    const found: string[] = [];
    for (let j = k + 1; j < list.length && deeper(list[j]!.c, list[k]!.c); j++) {
      const a = gets(j);
      if (a !== undefined) found.push(a);
    }
    return found;
  };
  const add = (all: Iterable<string> | undefined) => {
    for (const a of all ?? []) from.add(a);
  };
  /** What a program of another language runs: a text from the network, a file fetched here, or a shell command in quotes. */
  const runsCode = (code: string, all?: string, ticks = false) => {
    // shortcut: fetching and running in one language is looked for in a one-liner only; a long script does both apart too often.
    if (all && CODE_FETCHES.test(all) && CODE_RUNS.test(code)) return void from.add(addressOf(code.match(/https?:\/\/[^\s"'`)\\]+/gi) ?? []) ?? '');
    code = code.slice(0, 20_000);
    const read = /\b(?:exec|eval)\w*\s*\(\s*(?:compile\s*\(\s*)?open\s*\(\s*["']([^"']+)/.exec(code)?.[1];
    if (read && saved.has(base(read))) from.add(saved.get(base(read))!);
    if (!CODE_CALLS_SHELL.test(code)) code = ticks ? (code.match(/`[^`]*`/g) ?? []).join('\n') : '';
    // Also ['sh', 'x.sh'] as one line. A file alone, as in open('data.zip'), is not run.
    for (const [text, name] of [[code, FETCHES], [code.replace(/["']\s*,\s*["']/g, ' '), saved.size ? /[\s/]/ : undefined]] as const)
      if (name) for (const m of text.matchAll(/"([^"]*)"|'([^']*)'|`([^`]*)`/g)) if (name.test(m[0])) add(fetchedFrom((m[1] ?? m[2] ?? m[3])!, saved, depth + 1));
  };
  /** Runs a file by its name: one that was fetched, or a text written in this command. That text is read as commands only when a shell runs it: as such, Python's ZipFile('data.zip') would run data.zip. */
  const runsFile = (path: string, by = '') => {
    const f = base(path);
    if (saved.has(f)) from.add(saved.get(f)!);
    else if (written.has(f) && !/^#!\S*(?:\/|env )\w*sh\b/.test(written.get(f)!.trimStart()) && (PROGRAM.test(by) || (!by && /\.(?:py|[cm]?[jt]s|rb|pl|php)$/i.test(f)))) runsCode(written.get(f)!, undefined, /^(?:ruby|perl|php)/.test(by) || /\.(?:rb|pl|php)$/i.test(f));
    else if (written.has(f)) add(fetchedFrom(written.get(f)!, saved, depth + 1));
    else if (/^\/dev\/tcp\//.test(path)) from.add(path.slice(9));
  };
  for (const m of s.matchAll(/DownloadFile\(\s{0,9}["']?(https?:[^\s"',]{1,2000})["']?\s{0,9},\s{0,9}["']?([^"',)]{1,500})/gi)) keep(saved, base(m[2]!), addressOf([m[1]!]) ?? '');
  let fetches: boolean | undefined; // looked for once, not for every iex
  let piped: string[] = [];
  let said = ''; // what an echo hands on
  const earlier: string[] = [];
  // What a ( … ), a { … } or a loop reads, for every command in it.
  const groups = new Map<number, string[]>();
  const blocks: string[][] = [];
  for (let k = 0; k < list.length; k++) {
    const { c, words, name, before } = list[k]!;
    // What the commands before it in the pipeline get, also ( … ) | sh.
    const first = c.words[0]!.text;
    if (!c.piped) [piped, said] = [[], ''];
    else if (list[k - 1] && (list[k - 1]!.c.line !== c.line || CLOSES.test(list[k - 1]!.c.words[0]!.text))) piped = [...earlier];
    if (c.piped && piped.length && /\(\s*$/.test(before)) groups.set(c.group.at(-1)!, piped);
    if (OPENS.test(first)) blocks.push(c.piped ? [...piped] : (blocks.at(-1) ?? []));
    else if (CLOSES.test(first)) blocks.pop();
    const handed = />\(\s*$/.test(before) ? earlier : c.piped ? piped : (blocks.at(-1) ?? groups.get(c.group.at(-1)!) ?? []);
    const args = words.slice(1);
    const text = args.join(' ');

    const reads = (shell: boolean) => {
      add(handed);
      if (shell && c.piped && said) add(fetchedFrom(said, saved, depth + 1));
    };

    // ssh host bash -s, docker exec -i x sh, su -c …: the shell is one of the arguments.
    // sudo su -, sudo -i
    const login = (/^(?:su|runuser)$/.test(name) && !args.some((w) => /^-\w*c|^--command/.test(w))) || (!words.length && /^(?:sudo|doas)$/.test(first) && c.words.some((w) => /^-[is]$/.test(w.text))) || /^"?\$\((?:which|command -v|type -p) \S*sh\)|^\$\{(?:SHELL|BASH):?-/.test(words[0] ?? '') || (words[0] === '$' && SHELL.test(nameOf(list[k + 1]?.words.at(-1) ?? '')));
    if (login) reads(true);
    const flat = SHELL.test(name) || PROGRAM.test(name) ? words : CARRIES.test(name) ? words.flatMap((w, i) => (i && /^(?:sudo )?\S*sh -s\b/.test(w) ? w.split(/\s+/) : [w])) : [];
    const p = flat.findIndex((w, i) => (SHELL.test(nameOf(w)) || PROGRAM.test(nameOf(w))) && (i > 0 || flat === words));
    if (p >= 0) {
      const own = nameOf(flat[p]!);
      const what = runsWhat(own, flat.slice(p + 1));
      const next = list[k + 1];
      const opened = next && deeper(next.c, c) ? /([<$]?)\(\s*$/.exec(next.before)?.[1] : undefined;
      if (what.stdin) reads(SHELL.test(own));
      if (what.stdin && opened) add(within(k));
      if (what.code !== undefined) {
        if (handed.length && /\bstdin\b|\$\(\s*(?:cat\b|<)|\$input|^\s*\$\{?\w+\}?\s*$/.test(what.code) && (SHELL.test(own) || CODE_RUNS.test(what.code))) add(handed);
        if (opened === '$' && /^\$?$/.test(what.code)) add(within(k));
        if (SHELL.test(own)) add(fetchedFrom(what.code, saved, depth + 1));
        else if (/^\s*(?:\$\(|`)/.test(what.code)) add(fetchedFrom(what.code, saved, depth + 1));
        else runsCode(what.code, flat.join(' '));
      }
      if (what.code !== undefined && /^\S{0,3}$/.test(what.code) && name === 'xargs') add(handed);
      if (what.file) runsFile(what.file, own);
      const fed = what.file && inside(what.file); // bash <<< "$(curl …)"
      if (fed !== undefined && fed !== '') from.add(fed);
    } else if (name === 'parallel' && !args.some((w) => /\s/.test(w))) reads(true);
    else if (TAKES_LINE.test(name)) for (const w of args) add(/\s/.test(w) ? fetchedFrom(w, saved, depth + 1) : undefined);
    else if (/^(?:at|batch)$/.test(name) || (/^[gmn]?awk$/.test(name) && /\bsystem\(/.test(text))) reads(true);
    else if (/^g?make$/.test(name) && /(?:^|\s)-f\s*(?:-|\/dev\/stdin)?(?=\s|$)/.test(text)) add([...handed, ...within(k)]);
    else if (/^(?:%|foreach|foreach-object)$/i.test(name) && /\b(?:iex|invoke-expression)\b/i.test(text)) add(handed);
    else if (AS_CODE.test(name)) {
      // iex is also Elixir's shell: iex -S mix.
      if (name !== 'eval' && /(?:^|\s)-S\b/.test(text)) continue;
      add(handed);
      add(within(k));
      add(fetchedFrom(text, saved, depth + 1));
      if (name !== 'eval' && !from.size && (fetches ??= FETCHES.test(s))) from.add(addressOf(s.match(/https?:\/\/[^\s"'`)]+/gi) ?? []) ?? '');
    } else if (name === 'source' || name === '.') {
      if (STDIN.test(args[0] ?? '')) add([...handed, ...args.flatMap((w) => inside(w) ?? [])]);
      else if (args[0]) runsFile(args[0], 'sh');
      else add(within(k));
    } else if (words.length === 1 && words[0] === '$') add(within(k)); // $(curl …): what comes back is the command
    else if (/^`(?:curl|wget)$/.test(words[0] ?? '')) from.add(addressOf(words.map((w) => w.replaceAll('`', ''))) ?? '');
    else if (/^(?:mshta|regsvr32|rundll32|msiexec)$/i.test(name) && /https?:/i.test(text)) from.add(addressOf(text.match(/https?:\S+/gi)!) ?? '');
    else if (/^(?:dpkg|rpm|apt|apt-get|dnf|yum|zypper|installer)$/.test(name) && /(?:^|\s)(?:-\w{0,9}[iUF]\w{0,9}|(?:--)?install|localinstall|-pkg)(?=\s)/.test(text)) {
      for (const w of args) if (/^https?:/i.test(w)) add([addressOf([w])].flatMap((a) => a ?? []));
        else runsFile(w);
    } else if (/^(?:start-process|saps|ii|invoke-item|open|xdg-open|msiexec)$/i.test(name)) args.forEach((w) => /\.(?:png|jpe?g|gif|webp|bmp|heic|pdf|txt|csv|md|mp[34]|wav)$/i.test(w) || runsFile(w)); // a picture is shown, not run
    else if (words[0] && (saved.has(base(words[0])) || (written.has(base(words[0])) && /[\\/]/.test(words[0])))) runsFile(words[0]);

    // pnpm --package=x dlx y
    const verb = /^p?npm$|^yarn$/.test(name) ? args.findIndex((w) => !/^-/.test(w)) : 0;
    const lead = verb > 0 ? args.slice(0, verb) : [];
    const runner = RUNNER.exec([name, ...args.slice(verb, verb + 2)].join(' '))?.[0];
    if (runner) {
      const rest = [...lead, ...args.slice(lead.length + runner.split(/\s+/).length - 1)];
      if (rest.slice(0, 2).includes('-') && /^(?:uv|deno|bun|npx)/.test(runner) && (rest[0] === '-' || PROGRAM.test(rest[0]!) || /^(?:tsx|ts-node)$/.test(rest[0]!))) add(handed);
      const line = /^np/.test(runner) ? rest.findIndex((w) => /^(?:-c|--call)$/.test(w)) : -1;
      if (line >= 0) add(fetchedFrom(rest[line + 1] ?? '', saved, depth + 1));
      const js = /^(?:np|bunx|pnpx|pnpm|yarn|bun)/.test(runner) && !/create|init/.test(runner);
      let named = false;
      for (let i = 0; i < rest.length && !named; i++) {
        if (VALUE_OF_RUNNER.test(rest[i]!)) {
          i++;
          continue;
        }
        const [, value] = /^--?(?:p|package|from|spec|with)(?:=(.*))?$/.exec(rest[i]!) ?? [rest[i], /^-/.test(rest[i]!) ? undefined : rest[i]];
        const of = /^-/.test(rest[i]!) && value === undefined && /^--?(?:p|package|from|spec|with)$/.test(rest[i]!) ? rest[++i] : value;
        if (!/^-/.test(rest[i]!) && value === rest[i]) named = true;
        const spec = of?.replace(/^(?!git@)[\w.-]+(?:\[[\w,-]*\])?\s*@\s*(?=git|http)/, '');
        if (spec && (REMOTE.test(spec) || (js && SHORT_REMOTE.test(spec)))) {
          const a = /^(?:git\+)?https?:/i.test(spec) ? addressOf([spec.replace(/^git\+/i, '')]) : spec;
          if (a !== undefined) from.add(a);
        }
      }
    }

    // Without the options before the verb: npm --silent install x
    const plain = args.filter((w, i) => (!/^-/.test(w) && !/^(?:-[CF]|--(?:prefix|cwd|dir|filter|workspace|registry|cache|userconfig))$/.test(args[i - 1] ?? '') && !(name === 'npm' && args[i - 1] === '-w')) || args[i + 1] === 'pip');
    const js = /^(?:npm|pnpm|yarn|bun)$/.test(name);
    if (INSTALL.test([name, ...plain.slice(0, 4)].join(' ')))
      for (const [i, w] of args.entries()) {
        const before = args[i - 1] ?? '';
        if (js && /^-\w$/.test(before) ? /^-[CF]$/.test(before) || (name === 'npm' && before === '-w') : VALUE_OF_INSTALL.test(before) || before === 'workspace') continue;
        // name @ git+https://… of pip, name@github:a/b of npm
        const spec = w.replace(/^(?!git@)(?:@[\w.-]+\/)?[\w.-]+(?:\[[\w,-]*\])?\s*@\s*(?=git|http|bitbucket|gist)/, '').replace(/^-\w*e|^--editable=|^-r(?=http)|^--requirement=/, '');
        const at = w === '@' ? undefined : spec;
        if (!at || !(REMOTE.test(at) || (js && SHORT_REMOTE.test(at)))) continue;
        const a = /^(?:git\+)?https?:/i.test(at) ? addressOf([at.replace(/^git\+/i, '')]) : at;
        if (a !== undefined) from.add(a);
      }

    const got = gets(k);
    if (got !== undefined) for (const l of [piped, earlier]) if (l.length < 20 && !l.includes(got)) l.push(got);
    if (/^(?:echo|printf|write-output)$/i.test(name)) said = text.replaceAll('\\n', '\n');
    // Kept in a file: by an option, by > and by tee.
    if (said) for (const w of c.words) if (intoFile(w.start)) written.set(base(w.text), said);
    if (FETCH.test(name)) {
      const files = savedAs(name, words);
      const a = files.length ? addressOf(words) : undefined;
      if (a !== undefined) for (const f of files) if (f) keep(saved, f, a);
    }
    if (got !== undefined || (c.piped && piped.length)) {
      for (const w of c.words) if (intoFile(w.start)) keep(saved, base(w.text), got ?? piped[0]!);
      if (/^(?:tee|sponge|dd)$/.test(name)) for (const w of args) if (!/^-|^if=/.test(w)) keep(saved, base(w.replace(/^of=/, '')), piped[0]!);
    }
    if (/^(?:mv|cp|install|move|copy|ln|move-item|copy-item|rename-item|ren)$/i.test(name) && args.length > 1) {
      const [f, to] = [base(args.filter((w) => !/^-/.test(w)).at(-2) ?? ''), base(args.at(-1)!)];
      if (saved.has(f)) keep(saved, to, saved.get(f)!);
    }
  }
  // A shell that takes its orders from another computer: bash -i >& /dev/tcp/…, nc -e /bin/sh.
  const orders = /(?:^|[\s;|&(/"'])(?:ba|z|k|da)?sh(?:\s{1,5}-\w{1,9}){0,5}\s{0,5}\d?(?:>&|&>|<|>)\s{0,5}\/dev\/(?:tcp|udp)\/([\w.:-]+\/\d+)/.exec(s) ?? /(?:^|[\s;|&(])(?:nc|ncat|netcat)\s(?:[^\n;|]{0,200}\s)?(?:-\w*[ec]|--(?:sh-)?exec)\s+\S*(?:sh|cmd|powershell)(?:\.exe)?["']?(?=\s|$)/.exec(s);
  const by = orders ? (orders[1] ?? '') : takesOrders(s);
  if (by !== undefined) from.add(by);
  if (/\[scriptblock\]::create\(/i.test(s) && /[&.]\s*\(\s*\[scriptblock\]|\.invoke|invoke-command|-scriptblock/i.test(s) && FETCHES.test(s)) from.add(addressOf(s.match(/https?:\/\/[^\s"'`)]+/gi) ?? []) ?? '');
  // The answer comes from elsewhere than the address says, or from a program that only has that name.
  if (from.size && SET_ELSEWHERE.test(s)) from.add('');
  return from.size ? [...new Set([...from].flatMap((a) => a.split(' ')))] : undefined;
}
