// Looks at the arguments of a tool call before it leaves: does it carry a key or password, name a file where
// keys are kept, or hold a command written so that a reader cannot see what it runs? Such a call is not refused
// outright, because each can be meant: the user is asked (policy: onRiskyCall).

import { unmasked } from './detect.ts';
import { decoded, maskPersonal } from './privacy.ts';

export type Risk = 'secret' | 'key-file' | 'autostart' | 'hidden-command' | 'whole-repo';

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
      String.raw`\.aws[\\/]credentials\b`,
      String.raw`\.(netrc|pgpass|git-credentials|npmrc|pypirc)(?![\w.-])`,
      String.raw`\.docker[\\/]config\.json\b`,
      String.raw`\.kube[\\/]config\b`,
      String.raw`\.gnupg[\\/](private|secring)`,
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
const AUTOSTART = /(^|[\\/\s"'=@:<(])(\.(bashrc|bash_profile|bash_login|zshrc|zshenv|zprofile|profile)(?![\w.-])|\.ssh[\\/](authorized_keys|rc)\b|\.git[\\/](hooks[\\/]|config\b)|(etc|spool)[\\/]cron|etc[\\/](profile|ld\.so\.preload|sudoers|rc\.local)|systemd[\\/](system|user)[\\/]|Library[\\/]Launch(Agents|Daemons)[\\/]|Start Menu[\\/]Programs[\\/]Startup|\.config[\\/]autostart[\\/]|\.claude\.json\b|\.claude[\\/]settings(\.local)?\.json\b|(\.mcp|\.cursor[\\/]mcp|\.vscode[\\/](mcp|tasks)|claude_desktop_config)\.?(json)?\b)/i;
const NEW_TEXT = /^(content|contents|text|data|body|edits|new_?(text|str|string|content)|file_?text|append|patch|insert_?text|destination|target)$/i;
const WRITES = />|\b(tee|cp|mv|ln|install|sed\s+-i|set-content|add-content|out-file|copy-item)\b/i;
const CRON = /\bcrontab\s+(-(?!l\b)|[^\s-])|\|\s*crontab\b|\bschtasks\b[^\n]{0,40}\/create\b|\blaunchctl\s+(load|bootstrap)\b/i;

const START = String.raw`(^|[;|&(\n]\s{0,20})`;
const HIDDEN_COMMAND = [
  new RegExp(String.raw`${START}(\$\(\s*(printf|echo)\s|\x60\s*(printf|echo)\s|\$'\\|[\w./-]{0,100}\{(?=[^}\s]{0,40}[a-z])[\w./-]{0,40},[\w./-]{0,40}\}[\w./-]{0,40}\s)`, 'i'), // the command's name is put together by the shell
  /\bIFS=[^\s;]{0,20};/,
  /\bbase64\s+(-d|-D|--decode)\b[^\n]{0,80}\|\s*(sudo\s+)?(ba|z|da)?sh\b/,
  /\b(powershell|pwsh)(\.exe)?\b[^\n]{0,80}\s-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}/i,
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

export function hidesCommand(command: string): boolean {
  if (HIDDEN_COMMAND.some((re) => re.test(command))) return true;
  for (const m of command.matchAll(SPLIT_NAME)) if (m[2]!.includes('\\') && WELL_KNOWN.test(m[2]!.replaceAll('\\', ''))) return true;
  // Letters that only look like the ones of a command: fullwidth "rm", a Cyrillic "c" in "cat".
  const first = /^\s*(\S+)/.exec(command)?.[1] ?? '';
  return unmasked(first) !== first && WELL_KNOWN.test(unmasked(first).toLowerCase());
}

const percent = (s: string) => {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
};

// A shell drops quotes and backslashes: ~/.ss""h/id_r\sa is ~/.ssh/id_rsa.
// shortcut: wildcards (.e*v) and names put together from variables are not worked out; policy `under` rules and the sandbox are the real limit.
export const namesKeyFile = (s: string, command: boolean) => KEY_FILE.test(s) || (command && (KEY_FOLDER.test(s) || KEY_FILE.test(s.replace(/["'\\]/g, '')) || KEY_FILE.test(s.replace(/["']/g, ''))));

/** Whether a path, URL or command in the arguments names a key file. */
export function namesKeyFiles(args: unknown): boolean {
  return [...leaves(args)].some(([key, raw]) => reachesKeyFile(key, raw));
}

function reachesKeyFile(key: string, raw: string): boolean {
  if (raw.length > 10_000) return false;
  const value = raw.includes('%') ? percent(raw) : raw;
  const command = COMMAND_ARG.test(key);
  // Prose may talk about .env; a path, a URL or a command that names it reaches for it.
  return (command || PATH_ARG.test(key) || /^\S{1,400}$/.test(value)) && namesKeyFile(unmasked(value), command);
}

/** What is risky about the arguments, or undefined. `secrets` are the values vantgate gave the server. */
export function riskOf(args: unknown, secrets: readonly string[] = []): Risk | undefined {
  const all = [...leaves(args)];
  const texts = all.map(([, s]) => s);
  if (texts.some((s) => secrets.some((x) => s.includes(x)) || carriesKey(s) || [...decoded(s)].some(carriesKey))) return 'secret';
  // A key cut into neighbouring arguments.
  const short = all.filter(([key, s]) => key && s.length <= 100 && /^\S+$/.test(s)).map(([, s]) => s);
  if (short.length > 1 && carriesKey(short.join(' '))) return 'secret';
  // shortcut: up to 5 pieces next to each other among the first 40 short arguments.
  for (let i = 0; i < Math.min(short.length, 40); i++) for (let n = 2; n <= 5 && i + n <= short.length; n++) if (carriesKey(short.slice(i, i + n).join(''))) return 'secret';
  const writes = all.some(([k]) => NEW_TEXT.test(k)) || (typeof args === 'object' && args !== null && Object.keys(args).some((k) => NEW_TEXT.test(k)));
  for (const [key, raw] of all) {
    const value = raw.length <= 10_000 && raw.includes('%') ? percent(raw) : raw;
    const command = COMMAND_ARG.test(key);
    if (command && hidesCommand(value)) return 'hidden-command';
    if (command && value.length <= 10_000 && sendsWholeRepo(value)) return 'whole-repo';
    if (reachesKeyFile(key, raw)) return 'key-file';
    if (value.length <= 10_000 && (command ? CRON.test(value) || (WRITES.test(value.replace(/[\d&]?>{1,2}\s{0,5}(\/dev\/null|&\d)/g, '')) && AUTOSTART.test(value)) : writes && PATH_ARG_OR_TARGET.test(key) && AUTOSTART.test(unmasked(value)))) return 'autostart';
  }
  return undefined;
}
