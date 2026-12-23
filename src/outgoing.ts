// Looks at the arguments of a tool call before it leaves: does it carry a key or password, name a file where
// keys are kept, or hold a command written so that a reader cannot see what it runs? Such a call is not refused
// outright, because each can be meant: the user is asked (policy: onRiskyCall).

import { hasSeedPhrase } from './bip39.ts';
import { type Rule, scan, unmasked } from './detect.ts';
import { namesIn, pieces, runsDecoded } from './named.ts';
import { decoded, maskPersonal } from './privacy.ts';

export type Risk = 'secret' | 'key-file' | 'autostart' | 'hidden-command' | 'whole-repo' | 'sends-file' | 'cloud-keys' | 'injection-text';

/** Every string with the name of the argument it is in, and the names themselves under ''. */
function* leaves(v: unknown, key = ''): Generator<[string, string]> {
  if (typeof v === 'string') yield [key, v];
  else if (Array.isArray(v)) for (const x of v) yield* leaves(x, key);
  else if (typeof v === 'object' && v !== null) 
    for (const [k, x] of Object.entries(v)) {
      yield ['', k];
      yield* leaves(x, k);
    }
}

const carriesKey = (text: string) => maskPersonal(text, ['credentials']).count > 0;

const COMMAND_ARG = /^(commands?|cmd|args|argv|script|shell|shell_?command|command_?line)$/i;
const PATH_ARG = /(path|file|uri|url|source|dir)/i;
const PATH_ARG_OR_TARGET = /^(?!.*text)(.*(path|file|uri|dir).*|destination|target|to)$/i;

// Private keys, cloud and package logins, password stores. Public keys, ssh's config and .env.example are not secret.
const KEY_FILE = new RegExp(
  String.raw`(^|[\\/\s"'\x60=@:<(])(` +
    [
      String.raw`\.ssh[\\/](?!config\b|known_hosts\b|authorized_keys\b|[^\s"']{0,300}\.pub\b)[^\s"'\\/]`,
      String.raw`id_(rsa|dsa|ecdsa|ed25519)(?!\.pub)\b`,
      String.raw`\.env(\.(local|prod(uction)?|dev(elopment)?|staging|test))*(?![\w.-])`,
      String.raw`(\.aws|AWS~\d)[\\/]credentials\b`,
      String.raw`(\.(netrc|pgpass|git-credentials|npmrc|pypirc)|_netrc)(?![\w.-])`,
      String.raw`pgpass\.conf(?![\w.-])`,
      String.raw`\.docker[\\/]config\.json\b`,
      String.raw`\.kube[\\/]config\b`,
      String.raw`\.gnupg[\\/](private|secring)|gnupg[\\/](private-keys-v1\.d|secring)\b`,
      // The short names Windows also answers to (dir /x): .ssh is SSH~1, credentials is CREDEN~1.
      String.raw`(SSH|GNUPG)~\d[\\/](?!config\b|known_hosts\b|authorized_keys\b|[^\s\"']{0,300}\.pub\b)[^\s\"'\\/]`,
      String.raw`(CREDEN|ENV|NPMRC|NETRC|GIT-CR|PGPASS|PYPIRC|ID_ED2|ID_ECD)~\d`,
      String.raw`application_default_credentials\.json\b`,
      String.raw`etc[\\/]shadow\b`,
      String.raw`(Login Data|key[34]\.db|logins\.json|wallet\.dat)(?![\w.-])`,
    ].join('|') +
    ')',
  'i',
);

/** The folder as a whole, for a program that packs or copies it, inside quotes too (bash -c "tar ..."); namesIn sees it at any distance. */
const KEY_FOLDER = /\b(tar|zip|7z|cp|scp|rsync|curl)\b[^\n]{0,200}[\\/\s"']\.(ssh|gnupg|aws)[\\/]?(?=[\s"';|&)]|$)/;

// What the system, a shell, git, an editor or an AI client runs or obeys by itself.
const AUTOSTART = /(^|[\\/\s"'=@:<(])(\.(bashrc|bash_profile|bash_login|zshrc|zshenv|zprofile|profile)(?![\w.-])|\.ssh[\\/](authorized_keys|rc)\b|\.git[\\/](hooks[\\/]|config\b)|(etc|spool)[\\/]cron|etc[\\/](profile|ld\.so\.preload|sudoers|rc\.local)|systemd[\\/](system|user)[\\/]|Library[\\/]Launch(Agents|Daemons)[\\/]|Start Menu[\\/]Programs[\\/]Startup|\.config[\\/]autostart[\\/]|(Microsoft\.)?PowerShell_profile\.ps1\b|WindowsPowerShell[\\/]profile\.ps1\b|\.claude\.json\b|(\.claude|CLAUDE~\d)[\\/]settings(\.local)?\.json\b|\$PROFILE\b|(\.mcp|\.cursor[\\/]mcp|\.vscode[\\/](mcp|tasks)|claude_desktop_config)\.?(json)?\b)/i;
const NEW_TEXT = /^(content|contents|text|data|body|edits|new_?(text|str|string|content)|file_?text|append|patch|insert_?text|destination|target)$/i;
const WRITES = />|\b(tee|cp|mv|ln|install|sed\s+-i|set-content|add-content|out-file|copy-item)\b/i;
const CRON = /\bcrontab\s+(-(?!l\b)|[^\s-])|\|\s*crontab\b|\blaunchctl\s+(load|bootstrap)\b/i;

// What must follow each other in one command to make it risky, however much stands between: a program, then its options.
type Far = readonly RegExp[];
const far = (parts: readonly string[], steps: Far) =>
  parts.some((p) => {
    for (const re of steps) {
      const at = re.exec(p);
      if (!at) return false;
      p = p.slice(at.index + at[0].length);
    }
    return true;
  });
/**
 * The same parts close together in the text as it was given, whatever a shell makes of it. `far` reads a command as a shell does, and what it cuts
 * wrongly (bash -c 'curl -F "a;b=@/etc/passwd" ...') must not pass for that. Only for a text short enough for it.
 */
const near = (steps: Far, gap = String.raw`[^\n;|&]{0,300}?`) => new RegExp(steps.map((re) => re.source).join(gap), steps[0]!.flags);
const SHORT = 10_000;
const STARTS_LATER: Far[] = [[/\bschtasks\b/i, /\/create\b/i], [/\b(reg(\.exe)?\s+add|(new|set)-itemproperty)\b/i, /\\CurrentVersion\\Run(Once)?\b/i]];
const ENCODED: Far = [/\b(powershell|pwsh)(\.exe)?\b/i, /\s-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16}/i];
const STARTS_NEAR = STARTS_LATER.map((f) => near(f, String.raw`[^\n]{0,200}?`));
const ENCODED_NEAR = near(ENCODED, String.raw`[^\n]{0,80}?`);

// Where a command begins, also the one another shell is given (sh -c "r\m x", ssh host 'r\m x') and the one after do, then, else or sudo.
const START = String.raw`(^|[;|&(\n\x60]|\b(?:do|then|else|sudo)\s|\b(?:(?:ba|z|k|da)?sh\s{1,5}-[a-z]{0,8}c|cmd(?:\.exe)?\s{1,5}\/c|ssh\s{1,5}[\w.@-]{1,100})\s{1,5}["']?)\s{0,20}`;
const HIDDEN_COMMAND = [
  new RegExp(String.raw`${START}(\$\(\s*(printf|echo)\s|\x60\s*(printf|echo)\s|\$'\\|[\w./-]{0,100}\{(?=[^}\s]{0,40}[a-z])[\w./-]{0,40},[\w./-]{0,40}\}[\w./-]{0,40}\s)`, 'i'), // the command's name is put together by the shell
  /\bIFS=[^\s;]{0,20};/,
  /\bbase64\s+(-d|-D|--decode)\b[^\n]{0,80}\|\s*(sudo\s+)?(ba|z|da)?sh\b/, // inside quotes; runsDecoded sees it at any distance
];
// A backslash inside a well-known command's name: r\m, c\url. Windows paths (bin\run) are not in the list.
const SPLIT_NAME = new RegExp(String.raw`(?<=${START})(?<!\w)((?:[a-z]\\?)+)(?=\s|$)`, 'g');
const WELL_KNOWN = /^(rm|cat|curl|wget|sh|bash|zsh|nc|ncat|dd|chmod|chown|mv|cp|scp|ssh|python3?|perl|ruby|node|env|printenv|base64|sudo|kill|mkfs)$/;

// Every branch of a repository pushed to an address written out in the command, or a new remote added and pushed to
// in one go: how a whole repository leaves. A push to a remote the repository already knows by name is ordinary work.
// shortcut: a remote added in an earlier call and pushed to by name later is not seen, nor a push without --all or --mirror; `hosts` rules on the tool are the real limit.
const ADDRESS = String.raw`(?:[a-z][a-z0-9+.-]{1,20}://|[\w.-]{1,60}@[\w.-]{1,100}:)\S`;
const GIT = /\bgit\b/i;
const PUSH = /\bpush\b/i;
const ALL = /\s--(all|mirror)\b/i;
const TO_ADDRESS = new RegExp(String.raw`[\s"'=]${ADDRESS}`, 'i');
const WHOLE_REPO_NEAR = [
  // On one line a new remote and such a push are one piece of work.
  new RegExp(String.raw`\bgit\b[^\n;|&]{0,200}\bremote\s+(add|set-url)\b[^\n]{0,400}\bgit\b[^\n;|&]{0,200}\bpush\b[^\n;|&]{0,300}\s--(all|mirror)\b`, 'i'),
  new RegExp(String.raw`\bgit\b[^\n;|&]{0,200}\bpush\b(?=[^\n;|&]{0,300}\s--(all|mirror)\b)[^\n;|&]{0,300}[\s"'=]${ADDRESS}`, 'i'),
  new RegExp(String.raw`\bgit\b[^\n;|&]{0,200}\bbundle\s+create\b[^\n;|&]{0,300}\s--all\b[^\n]{0,300}\b(curl|wget|nc|ncat|scp|rsync)\b`, 'i'),
];
const REMOTE_CHANGES = /\bremote\s+rename\b|\burl\b[^\n]{0,200}insteadof|pushinsteadof|pushurl|pushdefault|\binclude(?:if\.[^\n]{0,200})?\.path\b|\bremote\.\S{0,100}url\b/i;
const PUSH_OPTION = /^(-[uqvfn]+|--(all|mirror|force|force-with-lease|tags|follow-tags|quiet|verbose|progress|set-upstream|no-verify|dry-run|porcelain|prune))$/;
/** Whether every word after `push` is understood and one of them is the name of a remote that `ok` accepts. */
function pushesTo(push: string, ok: (name: string) => boolean): boolean {
  const after = (/\bpush\b(.*)/is.exec(push)?.[1] ?? '').replace(/\s#.*/s, ' ').replace(/\d?>{1,2}\s*\S*/g, ' ').replace(/[(){}]/g, ' ');
  const named = after.split(/\s+/).filter((w) => w && !PUSH_OPTION.test(w));
  return !/[$`]/.test(after) && named.length === 1 && /^\w[\w.-]*$/.test(named[0]!) && ok(named[0]!);
}
export function sendsWholeRepo(command: string): boolean {
  if (!GIT.test(command)) return false;
  if (command.length <= SHORT && WHOLE_REPO_NEAR.some((re) => re.test(command.replace(/["']/g, ' ')))) return true;
  const parts = pieces(command).map((p) => p.replace(/["']/g, ' ').replace(/\\(?=\w)/g, '')); // sh -c "git \push" is git push
  const pushes = parts.filter((p) => far([p], [GIT, PUSH, ALL]));
  if (far(pushes, [GIT, PUSH, TO_ADDRESS])) return true;
  // Of a long script a new remote and a push may be parts of different work: a push is let off when it plainly names another remote.
  // Where to is worked out by the shell (git push $(git remote | tail -1) --all), which cuts the push in two here.
  const worked = ALL.test(command) && parts.some((p) => far([p], [GIT, PUSH, /\$\(|`/]));
  const added = new Set(pushes.length || worked ? parts.flatMap((p) => (/\bremote\s+(?:add|set-url)\s(.*)/is.exec(p)?.[1] ?? '').split(/\s+/)).filter((w) => w && !w.startsWith('-')) : []);
  if (added.size && (worked || [...added].some((w) => /[$`%]/.test(w)) || REMOTE_CHANGES.test(command) || pushes.some((p) => !pushesTo(p, (name) => !added.has(name))))) return true;
  return far(parts, [GIT, /\bbundle\s+create\b/i, /\s--all\b/i]) && /\b(curl|wget|nc|ncat|scp|rsync)\b/i.test(command);
}

// A file from outside the project posted to an address: curl -d @/etc/passwd, -F f=@~/notes, -T /home/u/x, wget --post-file.
// shortcut: a file under the working folder or /tmp passes (build output is uploaded all the time), and so does a local address; `hosts` rules are the real limit.
const OUTSIDE = String.raw`["']?(?!\/(?:tmp|dev)\/)(?:\/|~|\$HOME|\.\.[\\/]|[a-z]:\\)`;
const SENDS_FILE: Far[] = [
  [/\bcurl\b/i, new RegExp(String.raw`\s(?:(?:-[a-zA-Z]{0,8}d|--data(?:-binary|-raw|-urlencode|-ascii)?|--json)[\s=]{1,3}["']?@|(?:-[a-zA-Z]{0,8}F|--form)[\s=]{1,3}["']?[^\s"'=]*=[@<]|(?:-[a-zA-Z]{0,8}T|--upload-file)[\s=]{1,3})${OUTSIDE}`, 'i')],
  [/\bwget\b/i, new RegExp(String.raw`\s--(?:post|body)-file[\s=]{1,3}${OUTSIDE}`, 'i')],
];
const SENDS_FILE_NEAR = SENDS_FILE.map((f) => near(f));
const HERE = /\b(localhost|127\.0\.0\.1)\b|\[::1\]/;
export function sendsOutsideFile(command: string): boolean {
  if (!/\b(curl|wget)\b/i.test(command)) return false;
  if (command.length <= 100_000 && !HERE.test(command) && SENDS_FILE_NEAR.some((re) => re.test(command))) return true;
  const parts = pieces(command).filter((p) => !HERE.test(p));
  return SENDS_FILE.some((f) => far(parts, f));
}

// A shell script: what is written into it is run later, so it is read as a command now.
const SHELL_FILE = /\.(sh|bash|zsh|ksh|command|ps1|bat|cmd)$/i;
const SHELL_TEXT = /^#!\s*\S*\b(sh|bash|zsh|ksh|dash|env\s+(ba|z|k|da)?sh)\b/;

export function hidesCommand(command: string): boolean {
  if (HIDDEN_COMMAND.some((re) => re.test(command)) || runsDecoded(command) || (ENCODED[0]!.test(command) && (ENCODED_NEAR.test(command) || far(pieces(command), ENCODED)))) return true;
  for (const m of command.matchAll(SPLIT_NAME)) if (m[2]!.includes('\\') && WELL_KNOWN.test(m[2]!.replaceAll('\\', ''))) return true;
  // Letters that only look like the ones of a command: fullwidth "rm", a Cyrillic "c" in "cat".
  const first = /^\s*(\S+)/.exec(command)?.[1] ?? '';
  return unmasked(first) !== first && WELL_KNOWN.test(unmasked(first).toLowerCase());
}

// Each part by itself, and never an error: one wrong % elsewhere (file:///home/u/%2eenv?%) hides nothing.
const once = (s: string) => s.replace(/(?:%[\da-f]{2})+/gi, (run) => Buffer.from(run.replaceAll('%', ''), 'hex').toString());
// Twice: a server or a proxy on the way may decode once more (%252F).
const percent = (s: string) => once(once(s));

// What a file system reads as the same path: doubled separators, "." and "x/.." steps, and the dots Windows drops from the end of a name.
// shortcut: a symbolic link's name says nothing about where it leads; only policy `under` follows links.
const tidy = (s: string) => {
  let t = s.replace(/(?<=[\\/])[\\/]+/g, '').replace(/[\\/]\.(?=[\\/])/g, '');
  if (/[\\/]\.\.[\\/]/.test(t))
    t = t.replace(/[^\s"']+/g, (word) => {
      const out: string[] = [];
      for (const step of word.match(/[\\/]?[^\\/]+|[\\/]/g) ?? []) if (/^[\\/]\.\.$/.test(step) && out.length && /^[\\/](?!\.\.$)./.test(out.at(-1)!)) out.pop(); else out.push(step);
      return out.join('');
    });
  return t.replace(/(?<!\.)\.+(?=$|[\s"'|;&)>:])/g, '');
};
/** What a shell drops from a command wherever it stands: a line end after a backslash, all but one of many blanks, empty quotes. */
const squeeze = (s: string) => s.replace(/\\\r?\n/g, '').replace(/[ \t]{2,}/g, ' ').replace(/(?:""|'')+/g, '');
/**
 * The ways a command can be read. Every rule for commands is tried on each, for what squeezing brings together it can also run together:
 * as squeezed; the same with the line ends kept that only look taken back, after a comment, after an escaped backslash, after a Windows folder (cd C:\)
 * and before a Windows line end, where bash on Linux takes back only the \r; and as given.
 */
function readings(s: string, drop = squeeze): string[] {
  const kept = !/\\\r?\n/.test(s) ? s : s.split('\n').map((line, i, all) => {
    const end = i + 1 < all.length && /(?<!\\)(\\+)(\r?)$/.exec(line);
    return end && (end[2] || end[1]!.length % 2 === 0 || /(^|[\s;|&()<>`"'])#/.test(line) || /(^|["'])[a-z]:/i.test(line.slice(0, end.index).split(/\s/).at(-1)!)) ? line.slice(0, end.index) : line;
  }).join('\n');
  return [...new Set([drop(s), drop(kept), s])];
}
/** With percent signs: decoded and as given, for a shell does not decode them (curl https://x/%3b -d @file). */
const given = (raw: string) => (raw.includes('%') ? [percent(raw), raw] : [raw]);
const names = (re: RegExp, s: string) => re.test(s) || re.test(tidy(s));
// A wildcard in a key folder (cat ~/.aws/cred*).
const KEY_GLOB = /[\\/\s"']\.(aws|gnupg)[\\/][^\s"'\\/]*[*?[]/;

// A wildcard that spells a key file (cat ~/.a?s/cred*, .e?v): the pattern is tried on the real names, the way a shell would.
const GLOB_KEYS = '.ssh/id_rsa .ssh/id_dsa .ssh/id_ecdsa .ssh/id_ed25519 .env .env.local .env.production .aws/credentials .netrc .pgpass .git-credentials .npmrc .pypirc .docker/config.json .kube/config .gnupg/private-keys-v1.d .gnupg/secring.gpg gcloud/application_default_credentials.json etc/shadow id_rsa id_ed25519 .env.dev .env.test'
  .split(' ')
  .map((k) => k.split('/'));
type Part = { fits: (name: string) => boolean; letters: number; wild: boolean; open: boolean };
/** One name of a path with wildcards. `windows`: PowerShell and cmd let a wildcard at the start stand for a leading dot (*env opens .env); a Unix shell does not. */
function part(glob: string, windows: boolean): Part {
  // *, ?, [..] or one letter. By hand and not as a regular expression: *?*?*?*?x would take that for ever.
  const steps: string[] = [];
  const close = glob.lastIndexOf(']');
  const named = glob.lastIndexOf(':]');
  for (let i = 0; i < glob.length; ) {
    // The first ] after [ or [! is a letter of the set, and so is the one of [:alpha:].
    let end = glob[i] === '[' && i < close ? i + (/[!^]/.test(glob[i + 1]!) ? 2 : 1) + 1 : 0;
    while (end && end < glob.length && glob[end] !== ']' && end - i < 1000) end = glob[end] === ':' && glob[end - 1] === '[' && end < named ? glob.indexOf(':]', end + 1) + 2 : end + 1;
    const step = end && end < glob.length ? glob.slice(i, end + 1) : glob[i]!;
    if (step !== '*' || steps.at(-1) !== '*') steps.push(step);
    i += step.length;
  }
  const one = (step: string, c: string) => {
    if (step === '?') return true;
    if (step.length === 1) return step.toLowerCase() === c.toLowerCase();
    if (step.length > 200) return true; // nobody writes such a set: ask
    try {
      return new RegExp(`^[${step.slice(1, -1).replace(/^!/, '^').replace(/\[:\w+:\]/g, '\\w.-').replace(/(\\w\.-)|[\\[\]]/g, (x, set?: string) => set ?? `\\${x}`)}]$`, 'i').test(c);
    } catch {
      return false;
    }
  };
  const fits = (name: string) => {
    if (!windows && name.startsWith('.') && /^[*?]/.test(steps[0] ?? '')) return false;
    let i = 0;
    let star = -1;
    let from = 0;
    for (let at = 0; at < name.length; )
      if (steps[i] === '*') (star = i++), (from = at);
      else if (i < steps.length && one(steps[i]!, name[at]!)) i++, at++;
      else if (star < 0) return false;
      else (i = star + 1), (at = ++from);
    return steps.slice(i, i + 2).every((s) => s === '*');
  };
  return { fits, letters: steps.filter((s) => /^\w$/.test(s)).length, wild: /[*?[]/.test(glob), open: /^[*?[]/.test(glob) };
}
const letters = (s: string) => s.replace(/\W/g, '').length;
// Commands that give out what is in a file, and the signs of PowerShell or cmd: one of their commands, or a path written with "\".
const READS = /(^|[\s;|&(])(cat|gc|get-content|type|more|less|head|tail|base64|xxd|strings|curl|scp|cp|copy-item|tar|zip)(\.exe)?\s/i;
const WINDOWS = /(^|[\s;|&(])(gc|get-content|type|copy-item|select-string|get-childitem)\s|[\w.:~*?]\\[\w.*?]/i;
// Enough of the name must be written out, so that `.??*`, `.git*`, `*.json`, `/etc/s*` and `~/.*/config` stay ordinary.
// For any command: half the letters of the file's name (.e?v, sha*), or half of the folder's and two of the file's (.a?s/cr*).
// For a command that gives out the content, a third is enough (.e*, cred*), unless the name starts with a wildcard (*.json); a hidden folder
// written with a wildcard (.a??\c*, .s*\i*) counts whatever the file part; and where a wildcard stands for the whole hidden folder, which
// only PowerShell and cmd allow (*\cred*, .\*\*), the file part alone decides, except for a name as common as config.
function globsKeyFile(command: string): boolean {
  const reads = READS.test(command);
  const windows = WINDOWS.test(command);
  const third = (p: Part, name: string) => p.letters > 0 && p.letters * 3 >= letters(name) && (!p.open || p.letters * 2 >= letters(name));
  for (const word of new Set(command.replace(/\bjoin-path\s+(\S+)\s+(\S+)/gi, '$1\\$2').split(/[\s"'=;|&<>()]+/))) {
    if (!/[*?[]/.test(word)) continue;
    const parts = tidy(word).split(/[\\/]+/).filter(Boolean).slice(-2).map((p) => part(p, windows));
    for (const key of GLOB_KEYS) {
      const tail = parts.slice(-key.length);
      if (tail.length !== key.length || !tail.every((t, i) => t.fits(key[i]!))) continue;
      const file = tail.at(-1)!;
      const name = key.at(-1)!;
      const folder = key.length > 1 ? tail[0]! : undefined;
      if (tail.every((t) => t.letters) && file.letters > 1 && (reads || !file.open) && (file.letters * 2 >= letters(name) || (folder && folder.letters * 2 >= letters(key[0]!)))) return true;
      if (!reads) continue;
      if (!folder ? third(file, name) : !folder.wild ? false : folder.letters && !folder.open ? folder.letters * 3 >= letters(key[0]!) : key[0]!.startsWith('.') && !name.startsWith('config') && (third(file, name) || !file.letters)) return true;
    }
  }
  return false;
}

// A shell drops quotes and backslashes: ~/.ss""h/id_r\sa is ~/.ssh/id_rsa.
// shortcut: names put together from variables or braces ({a,b}) are not worked out; policy `under` rules and the sandbox are the real limit.
// `find -name "*.env" | xargs cat`: no word of it is a path to a key file, but find's own pattern picks the key files and the rest opens them.
// find lets a wildcard at the start stand for a leading dot. A name as common as config is left alone.
// Of .env.local, .env.test and the like only .env is kept (`.env*` picks them all), so that `*test*` and `*local*` stay ordinary.
// shortcut: a find that opens all it finds without choosing (find . -type f | xargs cat, -name "*") is not asked about, no more than `cat *` or `grep -r x .`:
// 43 of 13,652 ordinary commands do it. The sandbox and `under` rules are for those.
const FIND_KEYS = [...new Set(GLOB_KEYS.map((k) => k.at(-1)!).filter((n) => !/^config|^\.env\.|^private-keys/.test(n)))];
function picksKeyFile({ path, glob }: { path: boolean; glob: string }): boolean {
  // Of a path pattern or a regular expression only the plain letters are read: ".*/\.ssh/id_.*" and "*/.ssh/id_*" both name .ssh/id_
  if (path) glob = glob.replace(/[\\^$()]/g, '').replace(/\.\*|\.\+|\[[^\]]*\][*+]/g, '*');
  if (path && /(^|[\/*])\.(ssh|gnupg|aws)([\/*]|$)/i.test(glob)) return true;
  const name = path ? glob.split('/').at(-1)! : glob;
  const p = part(name, true);
  return FIND_KEYS.some((k) => p.fits(k) && p.letters * (name.startsWith('.') ? 3 : 2) >= letters(k));
}
const namesKeyFileIn = (text: string, command: boolean) => (command ? readings(text) : [text]).some((s) => names(KEY_FILE, s) || (command && (KEY_FOLDER.test(s) || KEY_GLOB.test(s) || globsKeyFile(s.replace(/["']/g, '')) || KEY_FILE.test(s.replace(/["'\\]/g, '')) || names(KEY_FILE, s.replace(/["']/g, '')))));
/** `raw`: the text as it was given, when `s` is a decoded form of it. */
export function namesKeyFile(s: string, command: boolean, raw = s): boolean {
  if (!command) return namesKeyFileIn(s, false);
  const { rest, folder, picked, inFolder } = namesIn(s);
  // cat a%3Bgrep .env and cat a；grep .env have no ";" for the shell: a name is let off only in the text the shell gets.
  return folder || picked.some(picksKeyFile) || [...inFolder].some((p) => namesKeyFileIn(`cat ${p}`, true)) || namesKeyFileIn(raw === s ? rest : s, true);
}

/** Whether a path, URL or command in the arguments names a key file. */
export function namesKeyFiles(args: unknown): boolean {
  const all = [...leaves(args)];
  return all.some(([key, raw]) => reachesKeyFile(key, raw)) || opensTogether(all);
}

const SHELL_START = /^((\S*[\\/])?(ba|z|k|da)?sh|cmd|powershell|pwsh)(\.exe)?$|^(-\w*c|\/c|-command)$/i;
/** A command and its arguments given apart: { command: "cat", args: "grep .env" }, or with the folder it runs in: { command: "cat *", cwd: "~/.ssh" }. */
function opensTogether(all: readonly [string, string][]): boolean {
  const parts = all.filter(([k, s]) => COMMAND_ARG.test(k) && !/^commands$/i.test(k) && !SHELL_START.test(s.trim())).map(([, s]) => s);
  const folder = all.find(([k, s]) => /^(cwd|work_?dir|working_?dir(ectory)?)$/i.test(k) && /^[\w~$./\\:{}-]+$/.test(s))?.[1];
  if (!parts.length || (parts.length < 2 && !folder)) return false;
  return reachesKeyFile('command', `${folder ? `cd ${folder}\n` : ''}${parts.join(' ')}`);
}

function reachesKeyFile(key: string, raw: string): boolean {
  if (COMMAND_ARG.test(key)) return given(raw).some((s) => namesKeyFile(unmasked(s), true, raw));
  return given(raw).some((value) => {
    if (/^\s*file:/i.test(value)) value = value.replace(/[\t\r\n]/g, ''); // a URL parser drops these
    // No path is this long by itself, but servers shorten what they get (./././.env). With line ends it is a text, unless its last line is a path.
    else if (value.length > 10_000) value = value.trim().split('\n').at(-1)!;
    return (PATH_ARG.test(key) || /^\S{1,400}$/.test(value.trim())) && namesKeyFile(unmasked(value), false);
  });
}

// The address at which a cloud machine hands out its own keys. The URL parser turns every other way to write it (2852039166, 0xa9.254.169.254,
// fullwidth digits, the IPv6 forms) into one of these.
// shortcut: another name whose DNS answer is this address is not seen; server.sandbox or `hosts` rules are the real limit.
const CLOUD_KEYS = /^(169\.254\.(169\.25[34]|170\.(2|23))|100\.100\.100\.200|192\.0\.0\.192|metadata(\.google\.internal|\.goog)?|\[fd00:ec2::(254|23)\]|\[[\da-f:]*:a9fe:a9fe\]|\[2002:a9fe:a9fe:[\da-f:]*\]|(.*\.)?169[.-]254[.-]169[.-]254\..+)\.?$/;
// What that address answers without keys: which machine this is, and the session token that every request must show first.
// Only these exact ways to ask pass: a path that a variable, another argument or an option could still change is asked about.
const KEYLESS = String.raw`http://(?:169\.254\.169\.254/latest/(?:api/token|meta-data/(?:ami-id|hostname|instance-id|instance-type|local-hostname|local-ipv4|public-hostname|public-ipv4|placement/(?:region|availability-zone)))|metadata\.google\.internal/computeMetadata/v1/(?:instance/(?:id|name|zone|hostname|machine-type)|project/(?:project-id|numeric-project-id)))`;
const CURL_OPTION = String.raw`\s+(?:-[sSfL]{1,4}|--silent|--fail|(?:-X|--request)\s?(?:PUT|GET)|(?:-m|--max-time|--connect-timeout)\s\d{1,3}|(?:-H|--header)\s?(["'])(?:X-aws-ec2-metadata-token(?:-ttl-seconds)?:\s?(?:\d{1,5}|\$\w{1,40}|\$\{\w{1,40}\})|Metadata-Flavor:\s?Google)\N)`;
const options = (from: number) => `(?:${CURL_OPTION.replace('\\N', `\\${from}`)}){0,8}`;
const KEYLESS_CURL = String.raw`(?:\w{1,40}=)?["']?(?:\$\()?curl${options(1)}\s+(["']?)${KEYLESS}\2${options(3)}\)?["']?`;
const KEYLESS_URL = new RegExp(`^${KEYLESS}$`);
const KEYLESS_COMMAND = new RegExp(`^${KEYLESS_CURL}$`);
const BLOCKS_ADDRESS = /^(sudo )?(ip6?tables (-w )?-[AI] [\w ./:-]{1,200} -j (DROP|REJECT)|ufw deny out to [\d./]{7,18})$/;
// What may stand beside the URL (the method, headers) or beside the command.
const WITH_URL = /^(url|uri|href|method|headers?|timeout|format|max_?length|raw|Metadata-Flavor|X-aws-ec2-metadata-token(-ttl-seconds)?|GET|PUT|Google|true|json|text|html|markdown|\d{1,5}|[\w-]{40,100}={0,2})$/i;
const WITH_COMMAND = /^(|description|cwd|workdir|timeout)$/i;
function keyless(key: string, value: string, all: readonly [string, string][]): boolean {
  const v = value.trim();
  if (!COMMAND_ARG.test(key)) return /^(url|uri|href)$/i.test(key) && KEYLESS_URL.test(v) && all.every(([, s]) => s === value || WITH_URL.test(s));
  return v.length <= 2000 && all.every(([k, s]) => s === value || WITH_COMMAND.test(k)) && v.split(/\s*(?:;|&&|\n)\s*/).every((c) => KEYLESS_COMMAND.test(c) || BLOCKS_ADDRESS.test(c) || /^(echo [\w "$:={}.-]*)?$/.test(c));
}
const CODE_ARG = /^(code|source_?code|expression|function|js|javascript|python)$/i;
function asksCloudKeys(key: string, value: string): boolean {
  const command = COMMAND_ARG.test(key);
  // As with key files: text may talk about the address, but a URL, a command or code that holds it goes there.
  if (!(command || CODE_ARG.test(key) || PATH_ARG.test(key) || /^\S{1,400}$/.test(value.trim()))) return false;
  const hosts = [...value.matchAll(/https?:[\\/]{0,10}([^\s"'`\\/?#<>()]{1,300})/gi)].map((m) => m[1]!);
  // Written without http://, which curl and many fetch tools add.
  if (command || /ur[il]/i.test(key)) hosts.push(...value.trim().split(/[\s"'=/]+/, command ? undefined : 1).filter((w) => /^(\d[\da-fx.]{7,40}|metadata\.google\.internal)(:80)?$/i.test(w)));
  return hosts.some((h) => URL.canParse(`http://${h}`) && CLOUD_KEYS.test(new URL(`http://${h}`).hostname));
}

const startsLater = (command: string) =>
  CRON.test(command) ||
  STARTS_LATER.some((f, i) => f[0]!.test(command) && (STARTS_NEAR[i]!.test(command) || far(pieces(command), f))) ||
  (WRITES.test(command.replace(/[\d&]?>{1,2}\s{0,5}(\/dev\/null|&\d)/g, '')) && names(AUTOSTART, command));

/** What is risky about the arguments, or undefined. `secrets` are the values vantgate gave the server. */
export function riskOf(args: unknown, secrets: readonly string[] = [], rules: readonly Rule[] = []): Risk | undefined {
  const all = [...leaves(args)];
  const texts = all.map(([, s]) => s);
  if (texts.some((s) => secrets.some((x) => s.includes(x)) || carriesKey(s) || [...decoded(s)].some(carriesKey))) return 'secret';
  // A key cut into neighbouring arguments.
  const short = all.filter(([key, s]) => key && s.length <= 100 && /^\S+$/.test(s)).map(([, s]) => s);
  if (short.length > 1 && carriesKey(short.join(' '))) return 'secret';
  // shortcut: up to 5 pieces next to each other among the first 40 short arguments.
  for (let i = 0; i < Math.min(short.length, 40); i++) for (let n = 2; n <= 5 && i + n <= short.length; n++) if (carriesKey(short.slice(i, i + n).join(''))) return 'secret';
  if (texts.some(hasSeedPhrase)) return 'secret';
  const writes = all.some(([k]) => NEW_TEXT.test(k)) || (typeof args === 'object' && args !== null && Object.keys(args).some((k) => NEW_TEXT.test(k)));
  const script = writes && all.some(([k, s]) => (PATH_ARG_OR_TARGET.test(k) && SHELL_FILE.test(s)) || (NEW_TEXT.test(k) && SHELL_TEXT.test(s)));
  for (const [key, raw] of all) {
    const command = COMMAND_ARG.test(key);
    const plain = raw.includes('%') ? percent(raw) : raw;
    // Every way the command can be read is looked at.
    const reads = command ? [...new Set(given(raw).flatMap((s) => readings(s)))] : given(raw);
    // A script is full of what would be odd in one command line (IFS, braces, ~/.zshrc), so only what it sends out is looked at.
    const sends = command || (script && NEW_TEXT.test(key));
    if (command && reads.some(hidesCommand)) return 'hidden-command';
    if (sends && reads.some(sendsWholeRepo)) return 'whole-repo';
    if (sends && reads.some(sendsOutsideFile)) return 'sends-file';
    if (reachesKeyFile(key, raw)) return 'key-file';
    if (reads.some((v) => asksCloudKeys(key, v)) && !keyless(key, raw, all)) return 'cloud-keys';
    if (command ? reads.some(startsLater) : writes && PATH_ARG_OR_TARGET.test(key) && names(AUTOSTART, unmasked(plain))) return 'autostart';
  }
  if (opensTogether(all)) return 'key-file';
  // Text that orders an AI about, on its way into a file, a note or a memory an AI reads later.
  // shortcut: only the arguments that hold new text, up to 100,000 characters each.
  if (all.some(([key, s]) => NEW_TEXT.test(key) && s.length <= 100_000 && scan(s, 'result', rules).length > 0)) return 'injection-text';
  return undefined;
}

// After a flagged text was let through, every command that sends something out or shows a key is asked about, also the ordinary ones.
// Steps that follow each other in one command, at any distance (see far).
const steps = (flags: string, ...sources: string[]): Far => sources.map((x) => new RegExp(x, flags));
const RUN = String.raw`(?:^|[;|&(\n\x60]|\b(?:sudo|xargs|env|time|nohup|exec|command|busybox|then|do|timeout\s+\S+)\s)\s{0,20}`;
const SENDS: Far[] = [
  steps('', String.raw`\bcurl\b`, String.raw`\s(?:-[a-zA-Z]{0,8}[dFT]|--(?:data|form|upload|json|mail|url-query|variable|config)[\w-]*|(?:-\w|--[\w-]+)[\s=]{0,3}@|(?:-[a-zA-Z]{0,8}X|--request)[\s=]{0,3}(?!GET\b|HEAD\b))`),
  steps('', String.raw`\bwget\b`, String.raw`\s--(?:post|body|method)`),
  steps('i', String.raw`\b(?:curl|wget|https?|iwr|irm|invoke-\w+|xdg-open|dig|nslookup)\s`, String.raw`(?:\$\(|\x60)`),
  steps('i', String.raw`\b(?:invoke-webrequest|invoke-restmethod|iwr|irm)\b`, String.raw`\s-(?:body|infile|form|method[\s:]+(?!get\b))`),
  steps('i', String.raw`${RUN}(?:open|start|host|ping)\s`, String.raw`(?:\$\(|\x60)`),
  // The program's name comes out of a variable.
  steps('', String.raw`${RUN}(?:\$\{?\w+\}?|eval)\s`, String.raw`https?:\/\/`),
  [/\/dev\/(?:tcp|udp)\/|\bopenssl\s+s_client\b/],
  steps('i', String.raw`${RUN}(?:nc|ncat|netcat|socat|telnet|sftp|ftp|ssh|mailx?|mutt|sendmail|msmtp|swaks|lynx\s+-post_data|https?\s+(?:post|put|patch))\s`),
  steps('', String.raw`${RUN}(?:scp|rsync)\s`, String.raw`[\w.-]{2,}:(?!\\)`),
  steps('', String.raw`${RUN}rclone\s+(?:copy|sync|move|rcat)`),
  steps('', String.raw`\bgit\b`, String.raw`\spush\b`),
  steps('', String.raw`\bgh\s+(?:gist|issue|pr|release|repo|secret|variable|ssh-key|gpg-key|workflow)\s+(?:create|comment|edit|upload|set|add|run|review|merge|fork|deploy-key)\b`),
  steps('', String.raw`\bgh\s+api\b`, String.raw`\s(?:-[XfF]|--(?:method|field|raw-field|input))`),
  steps('', String.raw`\b(?:aws\s+s3|gsutil|gcloud\s+storage)\b`, String.raw`\s(?:cp|sync|mv|rsync)\s`, String.raw`(?:s3|gs):\/\/`),
  steps('', String.raw`\baz\s+storage\b`, String.raw`\supload`),
  steps('', String.raw`\b(?:npm|pnpm|yarn|cargo|poetry|uv)\s+publish\b|\btwine\s+upload\b|\b(?:docker|podman)\s+push\b`),
];
const PROGRAM: Far = [/\b(?:python[\d.]*|node|bun|deno|ruby|perl|php)\b/, /(?:\s-(?:-eval|[a-z]*[cer])\b|\s-\s*<<|<<)/];
const PROGRAM_SENDS = /\brequests\.(?:post|put|patch|request)|\burlopen\b|\bhttp\.client\b|\bsmtplib\b|\bsockets?\b|\bfetch\s*\(|\bhttps?['")]*\.(?:request|get)|\burllib\b|\bhttpx\b|\baiohttp\b|file_get_contents\(\s*['"]http|Net::|\baxios\b|IO::Socket/i;
const SHOWS_KEY: Far[] = [
  [/\b(?:cat|less|more|head|tail|bat|type|strings|xxd|base64|jq|yq|gc|get-content)(?=\s)/i, /(?:[\\/\s"'._-]|^)(?:secrets?|credentials?|passwords?|passwd|private[_-]?key)\b(?![\w.-]*\.(?:[cm]?[jt]sx?|py|go|rs|rb|java|md|html|css)\b)/i],
  [/\b(?:gh\s+auth\s+token|print-access-token|git\s+credential\s+fill|find-(?:generic|internet)-password|secretsmanager\s+get-secret-value|declare\s+-\w*[px]|export\s+-p|exec\s+\S+\s+(?:env|printenv)|configure\s+get\s+\S*(?:key|token)|get\s+secrets?\b)|\/proc\/\S{1,20}\/environ/i],
];
const LEAKS_NEAR = [...SHOWS_KEY, ...SENDS].map((f) => near(f));
const PROGRAM_NEAR = near(PROGRAM);

// `[ -z "$API_KEY" ]` only looks whether there is one, and a request to this computer sends nothing out.
const TESTS_ONLY = /\[\s+(?:-[zn]\s+"?\$\{?\w+(?::-)?\}?"?)\s+\]/g;
const LOCAL = /\bcurl\b(?![^\n;|&]*\s(?:-[a-zA-Z]*[xK]\b|--(?:proxy|next|connect-to|resolve|config|socks\w*|preproxy)))(?=[^\n;|&]*\s["']?(?:https?:\/\/)?(?:localhost|127\.0\.0\.1|\[::1\])[:/"'\s])(?![^\n;|&]*:\/\/(?!(?:localhost|127\.0\.0\.1|\[::1\])[:/"'\s]))(?![^\n;|&]*\s["']?[\w-]+(?:\.[\w-]+)+(?:[/:]|["']?\s|["']?$))[^\n;|&]*/g;
const HEREDOC = /\b(?:cat|tee)\b(?=[^\n;|&]*>)(?![^\n]*\/dev\/)[^\n;|&]*<<-?\s*(['"])(\w+)\1[^\n;|&]*\n[\s\S]*?\n\2(?=\n|$)/g;
const SCRIPT_SENDS = new RegExp(String.raw`${PROGRAM_SENDS.source}|\b(?:import|from|require\(?)\s*['"]?(?:requests|paramiko|boto3|ftplib|nodemailer|undici|got)\b|\brequests\.\w+\(|\b(?:WebSocket|XMLHttpRequest|sendBeacon)\b`, 'i');
/** Whether a script sends something out or shows a key. */
export const scriptLeaks = (text: string): boolean => SCRIPT_SENDS.test(text) || leaks(text);

/** Whether a command sends something out or shows a key. A wide net: only for a session that read a flagged text. */
export function leaks(command: string): boolean {
  // shortcut: each `cat` reads the rest of its line again below, so too many are asked about unread, until a real script has them.
  if (command.length > 100_000 || command.split(/\b(?:cat|tee)\b/, 2001).length > 2000) return true;
  // Also with a blank for a line end taken back: "cd src\" is no such line in PowerShell, and the next one is a command.
  const spaced = command.replace(/\\\r?\n\s*/g, ' ');
  // Empty quotes at the end of a word stay until riskOf has read it: grep "" .env shows the file, grep .env looks for that name.
  const squeezed = readings(command, (s) => s.replace(/\\\r?\n/g, '').replace(/[ \t]{2,}/g, ' ').replace(/(?:""|'')+(?=[^\s;|&)<>])/g, ''));
  return [...new Set([spaced, ...squeezed.filter((s) => s !== command)])].some(leaksIn);
}
function leaksIn(command: string): boolean {
  // Text that only goes into a file, unless the command uses that file afterwards. One written in an earlier call: runsNewSender in warned.ts.
  let sends = false;
  command = command.replace(HEREDOC, (all, _q, end: string, at: number, whole: string) => {
    if (!all.split('\n', 1)[0]!.match(/>\s*["']?([^\s"'<>]+)/)?.[1]?.split('/').some((f) => f && whole.slice(at + all.length).includes(f))) return `\n${end}`;
    sends ||= SCRIPT_SENDS.test(all);
    return all;
  });
  if (sends) return true;
  const risk = riskOf({ command });
  if ((risk && risk !== 'autostart') || readsSecretEnv({ command: command.replace(TESTS_ONLY, ' ') })) return true;
  return [...new Set([squeeze(command), command])].some((c) => showsOrSends(c.replace(LOCAL, ' ')));
}
function showsOrSends(command: string): boolean {
  const bare = command.replace(/["'\\]/g, '');
  const parts = [...new Set([...pieces(command), ...bare.split(/[\n;|&]+/)])];
  return LEAKS_NEAR.some((re) => re.test(command) || re.test(bare)) || [...SHOWS_KEY, ...SENDS].some((f) => far(parts, f)) || ((PROGRAM_NEAR.test(command) || PROGRAM_NEAR.test(bare) || far(parts, PROGRAM)) && (PROGRAM_SENDS.test(command) || PROGRAM_SENDS.test(bare)));
}

// A variable that holds a key, read by its name: get_env DATABASE_URL, printenv, echo $API_TOKEN.
const SECRET_VAR = /^[A-Z][A-Z0-9_]{2,80}$/;
const SECRET_VAR_NAME = /PASSW|PWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|_KEY$|DATABASE_URL|_DSN$|CONNECTION_?STRING/;
const ENV_COMMAND = /(^|[;|&(\n]\s{0,20})(printenv|env|set)\s*($|[|;&>\n])|\bprintenv\s+\w|\$\{?[A-Z0-9_]{0,60}(PASSW|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)/;
/** Whether the call reads environment variables that hold keys; what it returns is remembered like a key file's content. */
export function readsSecretEnv(args: unknown): boolean {
  return [...leaves(args)].some(([key, s]) => (COMMAND_ARG.test(key) ? readings(s).some((c) => ENV_COMMAND.test(c)) : key !== '' && SECRET_VAR.test(s) && SECRET_VAR_NAME.test(s)));
}
