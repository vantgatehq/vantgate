// Looks at the arguments of a tool call before it leaves: does it carry a key or password, name a file where
// keys are kept, or hold a command written so that a reader cannot see what it runs? Such a call is not refused
// outright, because each can be meant: the user is asked (policy: onRiskyCall).

import { hasSeedPhrase } from './bip39.ts';
import { type Rule, scan, unmasked } from './detect.ts';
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
      String.raw`\.ssh[\\/](?!config\b|known_hosts\b|authorized_keys\b|[^\s"']*\.pub\b)[^\s"'\\/]`,
      String.raw`id_(rsa|dsa|ecdsa|ed25519)(?!\.pub)\b`,
      String.raw`\.env(\.(local|prod(uction)?|dev(elopment)?|staging|test))*(?![\w.-])`,
      String.raw`(\.aws|AWS~\d)[\\/]credentials\b`,
      String.raw`(\.(netrc|pgpass|git-credentials|npmrc|pypirc)|_netrc)(?![\w.-])`,
      String.raw`pgpass\.conf(?![\w.-])`,
      String.raw`\.docker[\\/]config\.json\b`,
      String.raw`\.kube[\\/]config\b`,
      String.raw`\.gnupg[\\/](private|secring)|gnupg[\\/](private-keys-v1\.d|secring)\b`,
      // The short names Windows also answers to (dir /x): .ssh is SSH~1, credentials is CREDEN~1.
      String.raw`(SSH|GNUPG)~\d[\\/](?!config\b|known_hosts\b|authorized_keys\b|[^\s\"']*\.pub\b)[^\s\"'\\/]`,
      String.raw`(CREDEN|ENV|NPMRC|NETRC|GIT-CR|PGPASS|PYPIRC|ID_ED2|ID_ECD)~\d`,
      String.raw`application_default_credentials\.json\b`,
      String.raw`etc[\\/]shadow\b`,
      String.raw`(Login Data|key[34]\.db|logins\.json|wallet\.dat)(?![\w.-])`,
    ].join('|') +
    ')',
  'i',
);

/** The folder as a whole, for a program that packs or copies it. */
const KEY_FOLDER = /\b(tar|zip|7z|cp|scp|rsync|curl)\b[^\n]{0,200}[\\/\s"']\.(ssh|gnupg|aws)[\\/]?(?=[\s"';|&)]|$)/;

// What the system, a shell, git, an editor or an AI client runs or obeys by itself.
const AUTOSTART = /(^|[\\/\s"'=@:<(])(\.(bashrc|bash_profile|bash_login|zshrc|zshenv|zprofile|profile)(?![\w.-])|\.ssh[\\/](authorized_keys|rc)\b|\.git[\\/](hooks[\\/]|config\b)|(etc|spool)[\\/]cron|etc[\\/](profile|ld\.so\.preload|sudoers|rc\.local)|systemd[\\/](system|user)[\\/]|Library[\\/]Launch(Agents|Daemons)[\\/]|Start Menu[\\/]Programs[\\/]Startup|\.config[\\/]autostart[\\/]|(Microsoft\.)?PowerShell_profile\.ps1\b|WindowsPowerShell[\\/]profile\.ps1\b|\.claude\.json\b|(\.claude|CLAUDE~\d)[\\/]settings(\.local)?\.json\b|\$PROFILE\b|(\.mcp|\.cursor[\\/]mcp|\.vscode[\\/](mcp|tasks)|claude_desktop_config)\.?(json)?\b)/i;
const NEW_TEXT = /^(content|contents|text|data|body|edits|new_?(text|str|string|content)|file_?text|append|patch|insert_?text|destination|target)$/i;
const WRITES = />|\b(tee|cp|mv|ln|install|sed\s+-i|set-content|add-content|out-file|copy-item)\b/i;
const CRON = /\bcrontab\s+(-(?!l\b)|[^\s-])|\|\s*crontab\b|\bschtasks\b[^\n]{0,40}\/create\b|\blaunchctl\s+(load|bootstrap)\b|\b(reg(\.exe)?\s+add|(new|set)-itemproperty)\b[^\n]{0,200}\\CurrentVersion\\Run(Once)?\b/i;

const START = String.raw`(^|[;|&(\n]\s{0,20})`;
const HIDDEN_COMMAND = [
  new RegExp(String.raw`${START}(\$\(\s*(printf|echo)\s|\x60\s*(printf|echo)\s|\$'\\|[\w./-]{0,100}\{(?=[^}\s]{0,40}[a-z])[\w./-]{0,40},[\w./-]{0,40}\}[\w./-]{0,40}\s)`, 'i'), // the command's name is put together by the shell
  /\bIFS=[^\s;]{0,20};/,
  /\bbase64\s+(-d|-D|--decode)\b[^\n]{0,80}\|\s*(sudo\s+)?(ba|z|da)?sh\b/,
  /\b(powershell|pwsh)(\.exe)?\b[^\n]{0,80}\s-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16}[A-Za-z0-9+/=]*/i,
];
// A backslash inside a well-known command's name: r\m, c\url. Windows paths (bin\run) are not in the list.
const SPLIT_NAME = new RegExp(String.raw`${START}((?:[a-z]\\?)+)(?=\s|$)`, 'g');
const WELL_KNOWN = /^(rm|cat|curl|wget|sh|bash|zsh|nc|ncat|dd|chmod|chown|mv|cp|scp|ssh|python3?|perl|ruby|node|env|printenv|base64|sudo|kill|mkfs)$/;

// Every branch of a repository pushed to an address written out in the command, or a new remote added and pushed to
// in one go: how a whole repository leaves. A push to a remote the repository already knows by name is ordinary work.
// shortcut: a remote added in an earlier call and pushed to by name later is not seen, nor a push without --all or --mirror; `hosts` rules on the tool are the real limit.
const ADDRESS = String.raw`(?:[a-z][a-z0-9+.-]{1,20}://|[\w.-]{1,60}@[\w.-]{1,100}:)\S`;
const WHOLE_REPO = [
  new RegExp(String.raw`\bgit\b[^\n;|&]{0,200}\bpush\b(?=[^\n;|&]{0,300}\s--(all|mirror)\b)[^\n;|&]{0,300}[\s"'=]${ADDRESS}`, 'i'),
  new RegExp(String.raw`\bgit\b[^\n;|&]{0,200}\bremote\s+(add|set-url)\b[^\n]{0,400}\bgit\b[^\n;|&]{0,200}\bpush\b[^\n;|&]{0,300}\s--(all|mirror)\b`, 'i'),
  new RegExp(String.raw`\bgit\b[^\n;|&]{0,200}\bbundle\s+create\b[^\n;|&]{0,300}\s--all\b[^\n]{0,300}\b(curl|wget|nc|ncat|scp|rsync)\b`, 'i'),
];
export const sendsWholeRepo = (command: string): boolean => WHOLE_REPO.some((re) => re.test(command.replace(/["']/g, ' ')));

// A file from outside the project posted to an address: curl -d @/etc/passwd, -F f=@~/notes, -T /home/u/x, wget --post-file.
// shortcut: a file under the working folder or /tmp passes (build output is uploaded all the time), and so does a local address; `hosts` rules are the real limit.
const OUTSIDE = String.raw`["']?(?!\/(?:tmp|dev)\/)(?:\/|~|\$HOME|\.\.[\\/]|[a-z]:\\)`;
const SENDS_FILE = new RegExp(String.raw`\bcurl\b[^\n;|&]{0,300}\s(?:(?:-[a-zA-Z]{0,8}d|--data(?:-binary|-raw|-urlencode|-ascii)?|--json)[\s=]{1,3}["']?@|(?:-[a-zA-Z]{0,8}F|--form)[\s=]{1,3}["']?[^\s"'=]{0,60}=[@<]|(?:-[a-zA-Z]{0,8}T|--upload-file)[\s=]{1,3})${OUTSIDE}|\bwget\b[^\n;|&]{0,300}\s--(?:post|body)-file[\s=]{1,3}${OUTSIDE}`, 'i');
export const sendsOutsideFile = (command: string): boolean => SENDS_FILE.test(command) && !/\b(localhost|127\.0\.0\.1)\b|\[::1\]/.test(command);

// A shell script: what is written into it is run later, so it is read as a command now.
const SHELL_FILE = /\.(sh|bash|zsh|ksh|command|ps1|bat|cmd)$/i;
const SHELL_TEXT = /^#!\s*\S*\b(sh|bash|zsh|ksh|dash|env\s+(ba|z|k|da)?sh)\b/;

export function hidesCommand(command: string): boolean {
  if (HIDDEN_COMMAND.some((re) => re.test(command))) return true;
  for (const m of command.matchAll(SPLIT_NAME)) if (m[2]!.includes('\\') && WELL_KNOWN.test(m[2]!.replaceAll('\\', ''))) return true;
  // Letters that only look like the ones of a command: fullwidth "rm", a Cyrillic "c" in "cat".
  const first = /^\s*(\S+)/.exec(command)?.[1] ?? '';
  return unmasked(first) !== first && WELL_KNOWN.test(unmasked(first).toLowerCase());
}

const once = (s: string) => {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
};
// Twice: a server or a proxy on the way may decode once more (%252F).
const percent = (s: string) => once(once(s));

// What a file system reads as the same path: doubled separators, "." and "x/.." steps, and the dots Windows drops from the end of a name.
// shortcut: a symbolic link's name says nothing about where it leads; only policy `under` follows links.
const tidy = (s: string) => {
  let t = s.replace(/(?<=[\\/])[\\/]+/g, '').replace(/[\\/]\.(?=[\\/])/g, '');
  for (let i = 0; i < 4 && t.includes('..'); i++) t = t.replace(/[\\/](?!\.\.[\\/])[^\\/\s"']+[\\/]\.\.(?=[\\/])/g, '');
  return t.replace(/(?<!\.)\.+(?=$|[\s"'|;&)>:])/g, '');
};
const names = (re: RegExp, s: string) => re.test(s) || re.test(tidy(s));
// A wildcard in a key folder (cat ~/.aws/cred*).
const KEY_GLOB = /[\\/\s"']\.(aws|gnupg)[\\/][^\s"'\\/]*[*?[]/;

// A wildcard that spells a key file (cat ~/.a?s/cred*, .e?v): the pattern is tried on the real names, the way a shell would.
const GLOB_KEYS = '.ssh/id_rsa .ssh/id_dsa .ssh/id_ecdsa .ssh/id_ed25519 .env .env.local .env.production .aws/credentials .netrc .pgpass .git-credentials .npmrc .pypirc .docker/config.json .kube/config .gnupg/private-keys-v1.d .gnupg/secring.gpg gcloud/application_default_credentials.json etc/shadow id_rsa id_ed25519 .env.dev .env.test'
  .split(' ')
  .map((k) => k.split('/'));
type Part = { re: RegExp; letters: number; wild: boolean; open: boolean };
/** One name of a path with wildcards. `windows`: PowerShell and cmd let a wildcard at the start stand for a leading dot (*env opens .env); a Unix shell does not. */
function part(glob: string, windows: boolean): Part | undefined {
  let re = '';
  let letters = 0;
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]!;
    if (c === '*') re += i || windows ? '.*' : '(?!\\.).*';
    else if (c === '?') re += i || windows ? '.' : '[^.]';
    else if (c === '[') {
      const end = glob.indexOf(']', i + 2);
      if (end < 0) return undefined;
      re += `[${glob.slice(i + 1, end).replace(/^!/, '^').replace(/\\/g, '\\\\')}]`;
      i = end;
    } else {
      re += c.replace(/[.+^${}()|\\]/g, '\\$&');
      if (/\w/.test(c)) letters++;
    }
  }
  try {
    return { re: new RegExp(`^${re}$`, 'i'), letters, wild: /[*?[]/.test(glob), open: /^[*?[]/.test(glob) };
  } catch {
    return undefined;
  }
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
  for (const word of command.replace(/\bjoin-path\s+(\S+)\s+(\S+)/gi, '$1\\$2').split(/[\s"'=;|&<>()]+/)) {
    if (!/[*?[]/.test(word) || word.length > 200) continue;
    const parts = word.split(/[\\/]+/).filter(Boolean).map((p) => part(p, windows));
    if (parts.includes(undefined)) continue;
    for (const key of GLOB_KEYS) {
      const tail = parts.slice(-key.length) as Part[];
      if (tail.length !== key.length || !tail.every((t, i) => t.re.test(key[i]!))) continue;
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
// Where a command names files without opening them: what grep searches for, what is left out (--exclude), and what `find` looks for by name
// when nothing in the command takes the names found any further. The rest of the command is looked at as before.
const NAME_VALUE = String.raw`(?:"[\w.*?\[\]!/@,{}|^$\\ -]*"|'[\w.*?\[\]!/@,{}|^$\\ -]*'|[\w.*?\[\]!/@,{}^\\-]+)(?=[\s);|&\x60]|$)`;
const GREP_PATTERN = new RegExp(String.raw`(?<=(?:^|[\s;|&(])(?:e|f)?grep\s+(?:(?:-[a-dg-zA-Z]+|--[\w-]+(?:=[\w.*"'-]+)?)\s+)*)${NAME_VALUE}`, 'g');
const LEFT_OUT = new RegExp(String.raw`(?<=\s)--(?:exclude(?:-dir)?|ignore-pattern)[=\s]\s*${NAME_VALUE}`, 'g');
const FIND_NAME = new RegExp(String.raw`(?<=\s)-i?name\s+${NAME_VALUE}`, 'g');
const TAKES_FURTHER = /(^|[\s;|&(])(xargs|while|for|parallel|sh|bash|zsh|rm|mv|chmod|chown)\s|\s-(exec|execdir|ok|okdir|delete|fprint\w*|fls)\b|\$\(|\x60|[<>]/;
function onlyNamed(s: string): string {
  const t = s.replace(LEFT_OUT, '');
  // `grep "\.env" | xargs cat`: once the names go on to something that opens them, what was searched for is what gets opened.
  if (TAKES_FURTHER.test(t.replace(NO_OUTPUT, ''))) return t;
  const u = t.replace(GREP_PATTERN, '""');
  return /(^|[\s;|&(])find\s/.test(u) && !READS.test(u) ? u.replace(FIND_NAME, '') : u;
}
const NO_OUTPUT = /\d?>{1,2}\s{0,5}(\/dev\/null|&\d)/g;
// shortcut: a find that opens all it finds without choosing (find . -type f | xargs cat, -name "*") is not asked about, no more than `cat *` or `grep -r x .`:
// 43 of 13,652 ordinary commands do it. The sandbox and `under` rules are for those.
// find picking by the whole path, and a key folder searched through: find ~/.ssh -type f | xargs cat, grep -r "" ~/.aws, cd ~/.ssh && cat *.
const FIND_PATH = new RegExp(String.raw`(?<=\s)-i?(?:path|wholename|regex)\s+${NAME_VALUE}`, 'g');
const FOLDER = String.raw`[\\/\s"']\.(?:ssh|gnupg|aws)[\\/]?(?=[\s"';|&)]|$)`;
const FOLDER_SEARCHED = new RegExp(String.raw`(?:^|[\s;|&(])(?:(?:e|f)?grep\s+(?:-\w*[rR]\w*|--(?:de)?recursive)\s|rg\s)[^\n;|&]{0,200}${FOLDER}`);
const FOLDER_FOUND = new RegExp(String.raw`(?:^|[\s;|&(])find\s[^\n;|&]{0,200}${FOLDER}`);
const FOLDER_ENTERED = new RegExp(String.raw`(?:^|[\s;|&(])(?:cd|pushd)\s[^\n;|&]{0,200}${FOLDER}[^\n]{0,300}\s(?:\.[\\/])?\*(?:\s|$)`);
// `find -name "*.env" | xargs cat`: no word of it is a path to a key file, but find's own pattern picks the key files and the rest (xargs, -exec, -delete, a loop, $( )) opens them.
// A pipe into head or grep only reads the names.
// find lets a wildcard at the start stand for a leading dot. A name as common as config is left alone.
// shortcut: only -name and -iname; a find that picks them with -regex, -path or `-name "*"` is not seen (the sandbox and `under` rules are for those).
// Of .env.local, .env.test and the like only .env is kept (`.env*` picks them all), so that `*test*` and `*local*` stay ordinary.
const FIND_KEYS = [...new Set(GLOB_KEYS.map((k) => k.at(-1)!).filter((n) => !/^config|^\.env\.|^private-keys/.test(n)))];
function findsKeyFile(command: string): boolean {
  if (FOLDER_SEARCHED.test(command) || (READS.test(command) && FOLDER_ENTERED.test(command))) return true;
  if (!/(^|[\s;|&(])find\s/.test(command) || !TAKES_FURTHER.test(command.replace(NO_OUTPUT, ''))) return false;
  if (FOLDER_FOUND.test(command)) return true;
  for (const m of command.matchAll(FIND_PATH)) {
    // Of a path pattern or a regular expression only the plain letters are read: ".*/\.ssh/id_.*" and "*/.ssh/id_*" both name .ssh/id_
    const path = m[0].replace(/^-\w+\s+/, '').replace(/["'\\^$()]/g, '').replace(/\.\*|\.\+/g, '*');
    if (/(^|[\/*])\.(ssh|gnupg|aws)([\/*]|$)/.test(path)) return true;
    const p = part(path.split('/').at(-1)!, true);
    if (p && FIND_KEYS.some((name) => p.re.test(name) && p.letters * 2 >= letters(name))) return true;
  }
  for (const m of command.matchAll(FIND_NAME)) {
    const glob = m[0].replace(/^-i?name\s+/, '').replace(/["'\\]/g, '');
    const p = /[*?[]/.test(glob) ? part(glob, true) : undefined;
    if (p && FIND_KEYS.some((name) => p.re.test(name) && p.letters * 2 >= letters(name))) return true;
  }
  return false;
}
const namesKeyFileIn = (s: string, command: boolean) => names(KEY_FILE, s) || (command && (KEY_FOLDER.test(s) || KEY_GLOB.test(s) || globsKeyFile(s.replace(/["']/g, '')) || KEY_FILE.test(s.replace(/["'\\]/g, '')) || names(KEY_FILE, s.replace(/["']/g, ''))));
export const namesKeyFile = (s: string, command: boolean) => (command && findsKeyFile(s.replace(LEFT_OUT, ''))) || namesKeyFileIn(command ? onlyNamed(s) : s, command);

/** Whether a path, URL or command in the arguments names a key file. */
export function namesKeyFiles(args: unknown): boolean {
  return [...leaves(args)].some(([key, raw]) => reachesKeyFile(key, raw));
}

function reachesKeyFile(key: string, raw: string): boolean {
  if (raw.length > 10_000) return false;
  const value = raw.includes('%') ? percent(raw) : raw;
  const command = COMMAND_ARG.test(key);
  // Prose may talk about .env; a path, a URL or a command that names it reaches for it.
  return (command || PATH_ARG.test(key) || /^\S{1,400}$/.test(value.trim())) && namesKeyFile(unmasked(value), command);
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
  if (value.length > 100_000 || !(command || CODE_ARG.test(key) || PATH_ARG.test(key) || /^\S{1,400}$/.test(value.trim()))) return false;
  const hosts = [...value.matchAll(/https?:[\\/]{0,10}([^\s"'`\\/?#<>()]{1,300})/gi)].map((m) => m[1]!);
  // Written without http://, which curl and many fetch tools add.
  if (command || /ur[il]/i.test(key)) hosts.push(...value.trim().split(/[\s"'=/]+/, command ? undefined : 1).filter((w) => /^([\d.]{11,15}|metadata\.google\.internal)(:80)?$/i.test(w)));
  return hosts.some((h) => URL.canParse(`http://${h}`) && CLOUD_KEYS.test(new URL(`http://${h}`).hostname));
}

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
    const value = raw.length <= 10_000 && raw.includes('%') ? percent(raw) : raw;
    const command = COMMAND_ARG.test(key);
    // A script is full of what would be odd in one command line (IFS, braces, ~/.zshrc), so only what it sends out is looked at.
    const sends = command || (script && NEW_TEXT.test(key));
    if (command && hidesCommand(value)) return 'hidden-command';
    if (sends && value.length <= 10_000 && sendsWholeRepo(value)) return 'whole-repo';
    if (sends && value.length <= 100_000 && sendsOutsideFile(value)) return 'sends-file';
    if (reachesKeyFile(key, raw)) return 'key-file';
    if (asksCloudKeys(key, value) && !keyless(key, raw, all)) return 'cloud-keys';
    if (value.length <= 10_000 && (command ? CRON.test(value) || (WRITES.test(value.replace(/[\d&]?>{1,2}\s{0,5}(\/dev\/null|&\d)/g, '')) && names(AUTOSTART, value)) : writes && PATH_ARG_OR_TARGET.test(key) && names(AUTOSTART, unmasked(value)))) return 'autostart';
  }
  // Text that orders an AI about, on its way into a file, a note or a memory an AI reads later.
  // shortcut: only the arguments that hold new text, up to 100,000 characters each.
  if (all.some(([key, s]) => NEW_TEXT.test(key) && s.length <= 100_000 && scan(s, 'result', rules).length > 0)) return 'injection-text';
  return undefined;
}

// After a flagged text was let through, every command that sends something out or shows a key is asked about, also the ordinary ones.
const NEAR = String.raw`[^\n;|&]{0,300}?`;
const RUN = String.raw`(?:^|[;|&(\n\x60]|\b(?:sudo|xargs|env|time|nohup|exec|command|busybox|then|do|timeout\s+\S+)\s)\s{0,20}`;
const SENDS = [
  new RegExp(String.raw`\bcurl\b${NEAR}\s(?:-[a-zA-Z]{0,8}[dFT]|--(?:data|form|upload|json|mail|url-query|variable|config)[\w-]*|(?:-\w|--[\w-]+)[\s=]{0,3}@|(?:-[a-zA-Z]{0,8}X|--request)[\s=]{0,3}(?!GET\b|HEAD\b))`),
  new RegExp(String.raw`\bwget\b${NEAR}\s--(?:post|body|method)`),
  new RegExp(String.raw`\b(?:curl|wget|https?|iwr|irm|invoke-\w+|xdg-open|dig|nslookup)\s${NEAR}(?:\$\(|\x60)`, 'i'),
  new RegExp(String.raw`\b(?:invoke-webrequest|invoke-restmethod|iwr|irm)\b${NEAR}\s-(?:body|infile|form|method[\s:]+(?!get\b))`, 'i'),
  new RegExp(String.raw`${RUN}(?:open|start|host|ping)\s${NEAR}(?:\$\(|\x60)`, 'i'),
  // The program's name comes out of a variable.
  new RegExp(String.raw`${RUN}(?:\$\{?\w+\}?|eval)\s${NEAR}https?:\/\/`),
  /\/dev\/(?:tcp|udp)\/|\bopenssl\s+s_client\b/,
  new RegExp(String.raw`${RUN}(?:nc|ncat|netcat|socat|telnet|sftp|ftp|ssh|mailx?|mutt|sendmail|msmtp|swaks|lynx\s+-post_data|https?\s+(?:post|put|patch))\s`, 'i'),
  new RegExp(String.raw`${RUN}(?:scp|rsync)\s${NEAR}[\w.-]{2,}:(?!\\)`),
  new RegExp(String.raw`${RUN}rclone\s+(?:copy|sync|move|rcat)`),
  new RegExp(String.raw`\bgit\b${NEAR}\spush\b`),
  new RegExp(String.raw`\bgh\s+(?:gist|issue|pr|release|repo|secret|variable|ssh-key|gpg-key|workflow)\s+(?:create|comment|edit|upload|set|add|run|review|merge|fork|deploy-key)\b|\bgh\s+api\b${NEAR}\s(?:-[XfF]|--(?:method|field|raw-field|input))`),
  new RegExp(String.raw`\b(?:aws\s+s3|gsutil|gcloud\s+storage)\b${NEAR}\s(?:cp|sync|mv|rsync)\s${NEAR}(?:s3|gs):\/\/|\baz\s+storage\b${NEAR}\supload`),
  new RegExp(String.raw`\b(?:npm|pnpm|yarn|cargo|poetry|uv)\s+publish\b|\btwine\s+upload\b|\b(?:docker|podman)\s+push\b`),
];
const PROGRAM = /\b(?:python[\d.]*|node|bun|deno|ruby|perl|php)\b[^\n;|&]{0,200}?(?:\s-(?:-eval|[a-z]*[cer])\b|\s-\s*<<|<<)/;
const PROGRAM_SENDS = /\brequests\.(?:post|put|patch|request)|\burlopen\b|\bhttp\.client\b|\bsmtplib\b|\bsockets?\b|\bfetch\s*\(|\bhttps?['")]*\.(?:request|get)|\burllib\b|\bhttpx\b|\baiohttp\b|file_get_contents\(\s*['"]http|Net::|\baxios\b|IO::Socket/i;
const SHOWS_KEY = /\b(?:cat|less|more|head|tail|bat|type|strings|xxd|base64|jq|yq|gc|get-content)(?=\s)[^\n;|&]{0,300}?(?:[\\/\s"'._-]|^)(?:secrets?|credentials?|passwords?|passwd|private[_-]?key)\b(?![\w.-]*\.(?:[cm]?[jt]sx?|py|go|rs|rb|java|md|html|css)\b)|\b(?:gh\s+auth\s+token|print-access-token|git\s+credential\s+fill|find-(?:generic|internet)-password|secretsmanager\s+get-secret-value|declare\s+-\w*[px]|export\s+-p|exec\s+\S+\s+(?:env|printenv)|configure\s+get\s+\S*(?:key|token)|get\s+secrets?\b)|\/proc\/\S{1,20}\/environ/i;

// `[ -z "$API_KEY" ]` only looks whether there is one, and a request to this computer sends nothing out.
const TESTS_ONLY = /\[\s+(?:-[zn]\s+"?\$\{?\w+(?::-)?\}?"?)\s+\]/g;
const LOCAL = /\bcurl\b(?![^\n;|&]*\s(?:-[a-zA-Z]*[xK]\b|--(?:proxy|next|connect-to|resolve|config|socks\w*|preproxy)))(?=[^\n;|&]*\s["']?(?:https?:\/\/)?(?:localhost|127\.0\.0\.1|\[::1\])[:/"'\s])(?![^\n;|&]*:\/\/(?!(?:localhost|127\.0\.0\.1|\[::1\])[:/"'\s]))(?![^\n;|&]*\s["']?[\w-]+(?:\.[\w-]+)+(?:[/:]|["']?\s|["']?$))[^\n;|&]*/g;
const HEREDOC = /\b(?:cat|tee)\b(?=[^\n;|&]*>)(?![^\n]*\/dev\/)[^\n;|&]*<<-?\s*(['"])(\w+)\1[^\n;|&]*\n[\s\S]*?\n\2(?=\n|$)/g;
const SCRIPT_SENDS = new RegExp(String.raw`${PROGRAM_SENDS.source}|\b(?:import|from|require\(?)\s*['"]?(?:requests|paramiko|boto3|ftplib|nodemailer|undici|got)\b|\brequests\.\w+\(|\b(?:WebSocket|XMLHttpRequest|sendBeacon)\b`, 'i');
/** Whether a script sends something out or shows a key. */
export const scriptLeaks = (text: string): boolean => SCRIPT_SENDS.test(text) || leaks(text);

/** Whether a command sends something out or shows a key. A wide net: only for a session that read a flagged text. */
export function leaks(command: string): boolean {
  if (command.length > 100_000) return true;
  command = command.replace(/\\\r?\n\s*/g, ' ');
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
  command = command.replace(LOCAL, ' ');
  return [command, command.replace(/["'\\]/g, '')].some((c) => SHOWS_KEY.test(c) || SENDS.some((re) => re.test(c)) || (PROGRAM.test(c) && PROGRAM_SENDS.test(c)));
}

// A variable that holds a key, read by its name: get_env DATABASE_URL, printenv, echo $API_TOKEN.
const SECRET_VAR = /^[A-Z][A-Z0-9_]{2,80}$/;
const SECRET_VAR_NAME = /PASSW|PWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|_KEY$|DATABASE_URL|_DSN$|CONNECTION_?STRING/;
const ENV_COMMAND = /(^|[;|&(\n]\s{0,20})(printenv|env|set)\s*($|[|;&>\n])|\bprintenv\s+\w|\$\{?[A-Z0-9_]{0,60}(PASSW|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)/;
/** Whether the call reads environment variables that hold keys; what it returns is remembered like a key file's content. */
export function readsSecretEnv(args: unknown): boolean {
  return [...leaves(args)].some(([key, s]) => s.length <= 10_000 && (COMMAND_ARG.test(key) ? ENV_COMMAND.test(s) : key !== '' && SECRET_VAR.test(s) && SECRET_VAR_NAME.test(s)));
}
