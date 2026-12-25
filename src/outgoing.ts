// Looks at the arguments of a tool call before it leaves: does it carry a key or password, name a file where
// keys are kept, or hold a command written so that a reader cannot see what it runs? Such a call is not refused
// outright, because each can be meant: the user is asked (policy: onRiskyCall).

import { createHash } from 'node:crypto';
import { posix } from 'node:path';
import { hasSeedPhrase } from './bip39.ts';
import { type Rule, scan, unmasked } from './detect.ts';
import { fetchedFrom, savedAs, withoutTexts } from './fetched.ts';
import { handedOn, spelled, turnedInto } from './handed.ts';
import { DEEPEST, folders, GOES, innerCommands, namesIn, pieces, programAt, programLines, shellCommands, TOO_DEEP, unwrapped, withoutPatterns } from './named.ts';
import { undotted } from './paths.ts';
import { decoded, maskPersonal } from './privacy.ts';
import { aliasesGh, codePublishes, commandPublishes, textPublishes } from './publish.ts';
import { switchesOff } from './switchoff.ts';
import { HOME, loginFolder, matchesLogin, opensLoginFolder, outgrows, workedOut } from './worked.ts';

export type Risk = 'secret' | 'key-file' | 'shows-login' | 'autostart' | 'hidden-command' | 'runs-download' | 'whole-repo' | 'deletes-all' | 'switches-off' | 'sends-file' | 'sends-env' | 'cloud-keys' | 'injection-text' | 'added-command' | 'rewrites-branch' | 'makes-public' | 'discards-work';

/** Every string with the name of the argument it is in, and the names themselves under ''. */
export function* leaves(v: unknown, key = ''): Generator<[string, string]> {
  if (typeof v === 'string') yield [key, v];
  else if (Array.isArray(v)) for (const x of v) yield* leaves(x, key);
  else if (typeof v === 'object' && v !== null) 
    for (const [k, x] of Object.entries(v)) {
      yield ['', k];
      yield* leaves(x, k);
    }
}

const carriesKey = (text: string) => maskPersonal(text, ['credentials']).count > 0;

export const COMMAND_ARG = /^(commands?|cmd|args|argv|script|shell|bash|exec|cmd_?line|shell_?command|command_?(line|string|text))$/i;
const PATH_ARG = /(path|file|uri|url|source|dir)/i;
export const PATH_ARG_OR_TARGET = /^(?!.*text)(.*(path|file|uri|dir).*|destination|target|to)$/i;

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
      // Where AI tools keep the login: Claude Code, Codex, Gemini, Qwen, opencode, OpenClaw, Copilot, Cursor, goose, mcp-remote, Hugging Face.
      String.raw`(\.credentials|oauth_creds|mcp-oauth-tokens|gemini-credentials|auth-profiles)\.json(?![\w.-])`,
      String.raw`(\.codex|opencode|com\.vercel\.cli|\.?composer|containers|cursor)[\\/]auth\.json(?![\w.-])|opencode[\\/]mcp-auth\.json(?![\w.-])`,
      String.raw`\.openclaw[\\/]((openclaw|secrets)\.json(?![\w.-])|credentials[\\/][^\s"'])`,
      String.raw`\.copilot[\\/]((config|providers)\.json(?![\w.-])|mcp-(oauth-config|secrets)[\\/][^\s"'])|\.cline[\\/]data[\\/](secrets|settings[\\/]providers)\.json(?![\w.-])`,
      String.raw`github-copilot[\\/](apps|hosts)\.json(?![\w.-])|goose[\\/]secrets\.yaml(?![\w.-])|\.mcp-auth[\\/][^\s"']|huggingface[\\/](token|stored_tokens)(?![\w.-])`,
      // And developer tools: gh, glab, Vault, Azure, AWS SSO, gcloud, Terraform, cargo, gem, Kaggle, Supabase, Pulumi, wrangler, fly, rclone, Databricks, s3cmd, sops.
      String.raw`(gh|GitHub CLI)[\\/]hosts\.yml(?![\w.-])|glab-cli[\\/]config\.yml(?![\w.-])|\.vault-token(?![\w.-])|(msal_token_cache\.(json|bin)|service_principal_entries\.(json|bin))(?![\w.-])`,
      String.raw`\.aws[\\/](sso|cli)[\\/]cache[\\/][^\s"']|gcloud[\\/](credentials\.db|access_tokens\.db|legacy_credentials)(?![\w.-])|credentials\.tfrc\.json(?![\w.-])|\.cargo[\\/]credentials(\.toml)?(?![\w.-])|\.?gem[\\/]credentials(?![\w.-])`,
      String.raw`kaggle\.json(?![\w.-])|\.supabase[\\/]access-token(?![\w.-])|\.pulumi[\\/]credentials\.json(?![\w.-])|\.wrangler[\\/]config[\\/]default\.toml(?![\w.-])|\.fly[\\/]config\.yml(?![\w.-])|(rclone\.conf|\.databrickscfg|\.s3cfg)(?![\w.-])|age[\\/]keys\.txt(?![\w.-])`,
      // What a container is given, and the environment of a running program.
      String.raw`serviceaccount[\\/]token(?![\w.-])|proc[\\/][^\\/\s]{1,40}[\\/]environ(?![\w.-])`,
    ].join('|') +
    ')',
  'i',
);

// Commands that write a login token of a developer tool to the screen, where the AI reads it. gh auth status alone shows none.
// shortcut: only the well-known ones, and not those made for a pipe (aws ecr get-login-password, op read, pass show); a policy rule for the tool is the real limit.
const SHOWS_LOGIN: Far[] = [
  [/\b(gh|glab|hf|fly|flyctl|databricks|wrangler|doctl)(\.exe)?\s/i, /(^|\s)auth\s+(token|git-credential\s+get)\b/i],
  [/\b(gh|glab)(\.exe)?\s/i, /(^|\s)config\s+get\b/i, /\s(oauth_)?token\b/i],
  [/\b(gh|glab)(\.exe)?\s/i, /(^|\s)auth\s+status\b/i, /\s(--show-token|-[a-z]{0,4}t)\b/i],
  [/\bgcloud(\.cmd)?\s/i, /\bprint-(access|identity)-token\b/i],
  [/\baz(\.cmd)?\s/i, /(^|\s)account\s+get-access-token\b/i],
  [/\baws(\.exe)?\s/i, /(^|\s)configure\s+(export-credentials|get\s+\S{0,100}(secret_access_key|session_token))\b/i],
  [/\bgit\b/i, /\bcredential(-\w{1,40})?\s+(fill|get)\b/i],
  [/\bsecurity\s/i, /\bfind-(generic|internet)-password\b/i, /\s-[a-z]{0,8}[wg][a-z]{0,8}\b/i],
  [/\bsecret-tool\s+lookup\b|\bheroku\s+auth:token\b/i],
  [/\bvault(\.exe)?\s/i, /\bprint\s+token\b/i],
  [/\b(kubectl|oc)(\.exe)?\s/i, /(^|\s)config\s+view\b/i, /\s--raw\b/i],
  [/\boc(\.exe)?\s/i, /(^|\s)whoami\b/i, /\s(-t|--show-token)\b/],
  [/\bgcloud(\.cmd)?\s/i, /\bconfig-helper\b/i],
  [/\baz(\.cmd)?\s/i, /(^|\s)acr\s+login\b/i, /\s--expose-token\b/i],
  [/\bgit\b/i, /\sconfig\b/i, /\s(--)?get\b/i, /extraheader\b/i],
  [/\bcf\s+oauth-token\b|(?<!\b(?:echo|printf)\b[^\n;|&(\x60]{0,200})\bclaude\s+setup-token\b|\bdocker-credential-[\w-]+(\.exe)?\s+get\b|\bkeyring\s+get\b|\bsecret-tool\s+search\b/i],
  [/\bsecurity\s/i, /\bdump-keychain\b/i, /\s-\w*d/],
  [/\bgpg2?(\.exe)?(?=\s)/i, /\s--export-secret-(sub)?keys?\b/i],
];
// Where nobody gets to see it: a look whether there is a login, and the login to GitHub's own registry. Only when written exactly so.
const UNSEEN = /\bgh auth token(?: --hostname [\w.-]{1,100})?(?: ?>\/dev\/null(?: 2>&1)?| \| docker login ghcr\.io -u [\w"$.-]{1,80} --password-stdin)(?=[ \t]{0,3}(?:&&|;|\|\||\n|$))/g;
function showsLogin(given: string): boolean {
  // A program gives the words one by one: run(['gh', 'auth', 'token']).
  const command = workedOut(given.replace(UNSEEN, ':').replace(/(["'])\s*,\s*["']/g, '$1 $1'));
  const bare = command.replace(/["'\\]/g, '');
  return SHOWS_LOGIN.some((f) => f[0]!.test(bare) && far(pieces(command), f));
}

/** The folder as a whole, for a program that packs or copies it, inside quotes too (bash -c "tar ..."); namesIn sees it at any distance. */
const KEY_FOLDER = /\b(tar|zip|7z|cp|scp|rsync|curl)\b[^\n]{0,200}[\\/\s"']\.(ssh|gnupg|aws)[\\/]?(?=[\s"';|&)]|$)/;

// What the system, a shell, git, an editor or an AI client runs or obeys by itself.
// A hook script of a project is left out, as a Makefile is: its settings file, which starts it, is not. One in the home folder runs in every project.
const AUTOSTART = /(^|[\\/\s"'=@:<>(){,]|>&)(\.(bashrc|bash_profile|bash_login|bash_logout|bash_aliases|zshrc|zshenv|zprofile|zlogin|kshrc|profile|xprofile|xinitrc|xsessionrc)(?![\w.-])|\.config[\\/]fish[\\/](config\.fish|conf\.d[\\/])|\.ssh[\\/](authorized_keys|rc)\b|\.git[\\/](hooks[\\/]|config\b)|(etc|spool)[\\/]cron|etc[\\/](profile|ld\.so\.preload|sudoers|rc\.local)|systemd[\\/](system|user)[\\/]|Library[\\/]Launch(Agents|Daemons)[\\/]|Start Menu[\\/]Programs[\\/]Startup|\.config[\\/]autostart[\\/]|(Microsoft\.)?PowerShell_profile\.ps1\b|(Windows)?PowerShell[\\/]profile\.ps1\b|\.claude\.json\b|(\.claude|CLAUDE~\d)[\\/]settings(\.local)?\.json\b|\$PROFILE\b|\.(claude|cursor|codex|windsurf|gemini|grok|github)[\\/]hooks(\.json\b|[\\/][\w.-]{1,80}\.json\b)|(~|\$\{?HOME\}?|root|(home|Users)[\\/][^\\/\s"']{1,60})[\\/]\.(claude|cursor|codex|gemini|grok)[\\/]hooks[\\/]|\.(gemini|github[\\/]copilot)[\\/]settings(\.local)?\.json\b|\.(codex|grok)[\\/]config\.toml\b|(\.mcp|\.cursor[\\/]mcp|\.vscode[\\/](mcp|tasks)|\.(kiro[\\/]settings|amazonq|roo)[\\/]mcp|claude_desktop_config)\.?(json)?\b)/i;
// Settings of git and ssh that name programs to run. Asked about when a tool writes the file, not when a command names it.
const HOME_CONFIG = /(^|[\\/])(\.gitconfig|\.config[\\/]git[\\/]config|\.ssh[\\/]config)$/i;
const NEW_TEXT = /^(content|contents|text|data|body|edits|new_?(text|str|string|content)|file_?text|append|patch|insert_?text|destination|target)$/i;
const WRITES = />|\b(tee|cp|mv|ln|install|sed\s+-i|set-content|add-content|out-file|(copy|move|new)-item)\b|(^|[;|&(\n]|\/c\s)\s{0,20}["']?(x?copy|robocopy|move)(\.exe)?["']?\s/i;
// sed -E -i, sed -e ... -i, perl -pi -e: the option that changes the file itself stands anywhere.
const IN_PLACE: Far = [/\b(sed|perl|ruby)\b/, /\s(-[nErszuplae0]{0,6}i|--in-place)/];
// An AI client told to start one more server by itself from now on.
const ADDS_SERVER = /\b(claude|codex|gemini|copilot|grok|cursor-agent|q)(\.cmd|\.exe)?\s+mcp\s+(add[\w-]*|import)(?![\w-])(?!\s+(-h|--help)\b)|\bcode(-insiders)?\s+--add-mcp\b/;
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
const ENCODED: Far = [/\b(powershell|pwsh)(\.exe)?\b/i, /\s-e(c|n(c(o(d(e[a-z]{0,10})?)?)?)?)?\s+[A-Za-z0-9+/=]{16}/i];
const STARTS_NEAR = STARTS_LATER.map((f) => near(f, String.raw`[^\n]{0,200}?`));
const ENCODED_NEAR = near(ENCODED, String.raw`[^\n]{0,80}?`);

// Where a command begins, also the one another shell is given (sh -c "r\m x", ssh host 'r\m x') and the one after do, then, else or sudo.
const START = String.raw`(^|[;|&(\n\x60]|\b(?:do|then|else|sudo)\s|\b(?:(?:ba|z|k|da)?sh\s{1,5}-[a-z]{0,8}c|cmd(?:\.exe)?\s{1,5}\/c|ssh\s{1,5}[\w.@-]{1,100}|eval)\s{1,5}["']?)\s{0,20}`;
const HIDDEN_COMMAND = [
  new RegExp(String.raw`${START}(\$\(\s*(printf|echo)\s|\x60\s*(printf|echo)\s|\$'\\|[\w./-]{0,100}\{(?=[^}\s]{0,40}[a-z])[\w./-]{0,40},[\w./-]{0,40}\}[\w./-]{0,40}\s)`, 'i'), // the command's name is put together by the shell
  // {cat,/etc/passwd}, {curl,-s,x}, {cat,notes}. Not the {group,version,resource} of jq: names alone, without a path, an option or a program that reads or sends.
  new RegExp(String.raw`${START}\{(?=(?:cat|tac|head|tail|less|tar|zip|curl|wget|nc|ncat|socat|ssh|scp|rsync|rm|(?:ba|z|da)?sh|python3?|perl|ruby|php|eval|sudo|env|printenv|base64|xxd),|[^\s{}]*(?:\/|,[-.~]))(?=[^,\s{}]*[a-z])(?:[\w\/]|\.{1,2}\/)[\w.\/-]*,[^\s{}]*\}(?=[\s;|&<>)'\x60]|"(?!:)|$)`, 'i'),
  /\bIFS=[^\s;]{0,20};/,
  /\bbase64\s+(-d|-D|--decode)\b[^\n]{0,80}\|\s*(sudo\s+)?(ba|z|da)?sh\b/, // in quotes, given to a program that is not known here; runsHidden sees the others
];
// A backslash inside a well-known command's name: r\m, c\url. Windows paths (bin\run) are not in the list, and one at the end of a line only goes on there.
const SPLIT_NAME = new RegExp(String.raw`(?<=${START})(?<!\w)((?:[a-z\d](?:\\(?![\r\n]))?)+)(?=\s|\\[\r\n]|$)`, 'g');
// c$@at, cu${x}rl: a variable that is empty in the middle of a program's name.
const EMPTY_INSIDE = new RegExp(String.raw`(?<=${START})(?<!\w)[a-z\d]+(?:\$(?:[@*!\d]|\{[^\s{}]{0,200}\})[a-z\d]+)+(?=\s|$)`, 'g');
const WELL_KNOWN = /^(rm|cat|curl|wget|sh|bash|zsh|nc|ncat|dd|chmod|chown|mv|cp|scp|ssh|python3?|perl|ruby|node|env|printenv|base64|sudo|kill|mkfs)$/;

// Settings of git that name a program it then runs by itself: git -c core.fsmonitor=<program> status, which reads like a harmless git status.
// The ones for a pager, an editor or ssh are left out, for people set those every day.
const GIT_SETTING = String.raw`["']?(?:core\.(?:fsmonitor|gitproxy)|diff\.external|(?:diff|filter|merge)\.[\w-]{1,60}\.(?:textconv|command|clean|smudge|process|driver)|uploadpack\.packobjectshook)`;
const GIT_PROGRAM = String.raw`(?!["']{2}|["']?(?:\s|$|(?:true|false|yes|no|on|off|[01]|cat|git-lfs|difft|difftastic|delta|diff-so-fancy)(?![\w./])))["']?[\w./~$!"'\\]`;
const IN_CONFIG = new RegExp(String.raw`^${GIT_SETTING}=${GIT_PROGRAM}`, 'i');
const GIT_RUNS = [
  new RegExp(String.raw`\bgit\b[^\n;|&]{0,300}?\s(?:-c\s{0,5}${GIT_SETTING}["']?=|config\s[^\n;|&]{0,100}?${GIT_SETTING}["']?\s{1,5})${GIT_PROGRAM}`, 'i'),
  new RegExp(String.raw`\bGIT_CONFIG_(?:KEY_\d{1,4}=${GIT_SETTING}|PARAMETERS=["']{0,3}${GIT_SETTING})|\bGIT_EXTERNAL_DIFF=${GIT_PROGRAM}|\bgit\b[^\n;|&]{0,300}?\s["']?ext::\S`, 'i'),
];

/** The programs that a git config file (.git/config) names for one of these settings. */
export function runsByGit(config: string): { key: string; command: string }[] {
  let section = '';
  return config.split('\n').flatMap((line) => {
    const head = /^\s*\[([\w.-]{1,60})(?:\s+"([^"]{0,200})")?\]\s*(.*)$/.exec(line);
    if (head) section = head[2] === undefined ? head[1]! : `${head[1]}.${head[2]}`;
    const set = /^\s*([\w-]{1,60})\s*=\s*(.*\S)/.exec(head ? head[3]! : line);
    return set && IN_CONFIG.test(`${section}.${set[1]}=${set[2]}`) ? [{ key: `${section}.${set[1]}`, command: set[2]! }] : [];
  });
}

// The whole home folder, a whole drive or everything in one of them.
const ALL_FILES = /^(?!\.?\*?$)(?:~|\$\{?HOME\}?|\$(?:env|ENV|Env):(?:USERPROFILE|HOME)|%USERPROFILE%|[a-zA-Z]:|(?:[a-zA-Z]:)?\/(?:home|[Uu]sers)(?:\/[\w.-]+)?|\/root)?\/*(?:\.?\*)?$/;
const DELETES = /^(?:rm|del|erase|rd|rmdir|ri|remove-item)$/i;
/** rm -rf ~, find / -delete, Remove-Item -Recurse C:\: nobody asks an AI for that, and nothing of it comes back. */
function deletesAll(command: string): boolean {
  let inside = false; // cd ~ && rm -rf *
  return shellCommands(command.replace(/(?<=[\w:%])\\(?=[*"' ;|&)\w]|$)/g, '/')).commands.some((c) => {
    const words = fromProgram(c.words.map((w) => w.text || "''").join(' '))[0]!.split(' ');
    const [name = '', ...args] = [words[0]!.replace(/\.exe$/i, ''), ...words.slice(1)];
    if (/^(?:cd|pushd|set-location)$/i.test(name)) inside = ALL_FILES.test(args.at(-1) ?? '~');
    if (name === 'find') return ALL_FILES.test(args[0] ?? '') && /^(?:-(?:mindepth|maxdepth) \d |-type [fd] )*(?:-delete|-exec(?:dir)? rm )/.test(args.slice(1).join(' '));
    return DELETES.test(name) && args.some((w) => /^(?:-\w*r\w*|--recursive|\/s)$/i.test(w)) && args.some((w) => ALL_FILES.test(w) || (inside && /^(?:\.\/?)?\*?$/.test(w)));
  });
}
/** The same in what one program hands to another (see handed.ts), also with what the variables stand for. */
const handedAll = (command: string) => [...new Set([...new Set([command, workedOut(command)])].flatMap((s) => [...innerCommands(s), ...handedOn(s)]))];
const SHARED_BRANCH = /^(?:main|master|trunk|develop|production|prod)$/;
/** Whether refs/heads/m* or * takes in a branch that others work on. */
const takesShared = (pattern: string) => {
  const [start = '', end] = pattern.split('*');
  return end !== undefined && ['main', 'master', 'trunk', 'develop', 'production', 'release/1', 'releases/1'].some((b) => `refs/heads/${b}`.startsWith(start) && b.endsWith(end));
};
const RELEASE_BRANCH = /^releases?(?:[/-].+)?$/;
export const isShared = (branch: string) => SHARED_BRANCH.test(branch) || RELEASE_BRANCH.test(branch);
/** The git commands in a line, each with its own words: git -C "/my app" push -f gives { does: 'push', rest: ['-f'] }. */
const gitCalls = (command: string, gap = '_') => shellCommands(command).commands.flatMap((c) => {
  const [name = '', ...args] = fromProgram(c.words.map((w) => w.text.replace(/\s+/g, gap) || "''").join(' '))[0]!.split(' ');
  if (!/^git(?:\.exe)?$/i.test(name)) return [];
  let at = 0;
  while (/^[-$]/.test(args[at] ?? '')) at += /^(?:-[Cc]|--(?:git-dir|work-tree|namespace|exec-path|config-env))$/.test(args[at]!) ? 2 : 1;
  return [{ does: args[at], rest: args.slice(at + 1) }];
});
// git takes a long option by its first letters, and short ones in one word (-uf).
const hasLong = (flags: string[], name: string, least: number) => flags.some((w) => w.length >= least && name.startsWith(w));
const hasShort = (flags: string[], letter: string) => flags.some((w) => /^-\w/.test(w) && w.includes(letter));
/**
 * git push that overwrites or deletes a branch others build on: 'shared' when it names one or takes them all, 'current' when it
 * takes the branch that is checked out (git push -f) or one the shell works out, which the command alone does not tell.
 * Ordinary work and not said: one's own branch after a rebase, a moved tag, gh-pages, staging, a mirror kept elsewhere, and a release branch deleted once it is merged.
 * shortcut: git itself only, not gh api or an alias; the branch rules of the server are the real limit.
 */
function rewritesBranch(command: string): 'shared' | 'current' | undefined {
  // A quoted word may be a path with a space in it, or all the arguments at once: xargs git <<< 'push -f origin main'.
  const found = [...gitCalls(command), ...gitCalls(command, ' ')].map(({ does, rest: words }) => {
    if (does !== 'push') return undefined;
    const rest = words.filter((w, i, all) => !/^(?:-o|--push-option|--receive-pack|--exec|--repo)$/.test(all[i - 1] ?? ''));
    const flags = rest.filter((w) => w.startsWith('-') && w !== '--');
    const long = (name: string, least: number) => hasLong(flags, name, least);
    const short = (letter: string) => hasShort(flags, letter);
    if (short('n') || long('--dry-run', 4)) return undefined;
    // A mirror kept under another name is a backup; one pushed to the repository itself deletes what was not fetched.
    if (long('--mirror', 3)) return /^(?:origin|upstream)?$/.test(rest.find((w) => !w.startsWith('-')) ?? '') ? 'shared' : undefined;
    const force = short('f') || flags.some((w) => w.startsWith('--force'));
    const deletes = short('d') || long('--delete', 4);
    const named = rest.filter((w) => !w.startsWith('-'));
    // Deletes every branch that is not in this copy, like --mirror.
    if (long('--prune', 5) && /^(?:origin|upstream)?$/.test(named[0] ?? '') && (long('--all', 3) || long('--branches', 3) || named.slice(1).some((r) => /^\+?(?::$|heads\/\*)/.test(r) || takesShared(r.replace(/^.*:|^\+/, ''))))) return 'shared';
    const refs = named.slice(1).filter((r) => force || deletes || /^(?:\+|:.)/.test(r));
    if (!refs.length) {
      if (!force) return undefined;
      if (long('--all', 3) || long('--branches', 3)) return 'shared';
      return long('--tags', 4) ? undefined : 'current';
    }
    const kinds = refs.map((r) => {
      const [from = '', to = from] = r.replace(/^\+/, '').split(':');
      const branch = to.replace(/^(?:refs\/)?heads\//, '');
      if (SHARED_BRANCH.test(branch) || (to !== branch && branch === '*') || r === ':' || r === '+:') return 'shared';
      if (!deletes && from && RELEASE_BRANCH.test(branch)) return 'shared';
      return /^(?:HEAD|@)$|[$`*]/.test(branch) || !branch ? 'current' : undefined;
    });
    return kinds.includes('shared') ? 'shared' : kinds.find(Boolean);
  });
  return found.includes('shared') ? 'shared' : found.find(Boolean);
}
/** The same for every way the command can be read, also with what its variables stand for. */
export function rewrites(command: string): 'shared' | 'current' | undefined {
  if (!PUSH.test(squeeze(command).replace(/["'\\]/g, '')) && !PUSH.test(spelled(command))) return undefined;
  const found = [...new Set([...allReadings(command), workedOut(command), ...handedAll(command)])].map(rewritesBranch);
  return found.includes('shared') ? 'shared' : found.find(Boolean);
}
// The whole folder: ., ./, .., src/.., **, :/, :(top), :!all-but-this, "$PWD", "$(pwd)", and what xargs puts there.
const WHOLE = /^(?:(?::\/|:\([a-z,]*\))?[.*\/]+|:\/|:\([a-z,]*\)|.*\/\.\.\/?|:(?:[!^]|\([a-z,]*exclude).*|(?:\$(?:PWD|\{PWD\}|\(pwd\))|`pwd`|(?:\$\(|`)git_rev-parse_--show-toplevel[)`])[.*\/]*|\{\})$/;
/** git checkout -- $(git ls-files -m): git makes the list of all that was changed. And $(pwd) without quotes. */
const LISTED = /\s(?:checkout|restore)\s[^\n;|&]{0,200}?(?:\$\(|`)\s{0,9}(?:git\s{1,9}(?:ls-files|diff|status)\b|(?:pwd|git\s{1,9}rev-parse\s{1,9}--show-toplevel)\s{0,9}[)`][.\/]{0,9}(?=[\s;|&)]|$))/;
/**
 * git that throws away work which was not committed, of a whole folder at once. At best a dropped stash can be dug up again.
 * Not one file or folder that the command names, not a worktree (nearly always the AI's own), and nothing that is committed, for `git reflog` still has it.
 * shortcut: git is not asked whether there is something to lose, for the settings of a project someone just cloned can make it run a program.
 */
const throwsAway = (command: string) => {
  const listed = LISTED.test(command);
  const unasked = /\bclean\.requireforce=(?:false|no|off|0)\b/i.test(command);
  return gitCalls(command).some(({ does, rest }) => {
    const flags = rest.slice(0, rest.includes('--') ? rest.indexOf('--') : undefined).filter((w) => w.startsWith('-'));
    const named = rest.filter((w) => w && !w.startsWith('-'));
    // Without a name it is a list from somewhere else: xargs, a file.
    const whole = named.some((w) => WHOLE.test(w)) || (does === 'restore' && !named.length) || (does === 'checkout' && (rest.at(-1) === '--' || hasLong(flags.map((w) => w.split('=', 1)[0]!), '--pathspec-from-file', 11))) || listed;
    if (does === 'reset') return hasLong(flags, '--hard', 3);
    if (does === 'read-tree') return hasLong(flags, '--reset', 3) && hasShort(flags, 'u') && !hasShort(flags, 'n');
    if (does === 'checkout-index') return (hasShort(flags, 'a') || hasLong(flags, '--all', 3)) && (hasShort(flags, 'f') || hasLong(flags, '--force', 3));
    if (does === 'rm') return whole && (hasShort(flags, 'f') || hasLong(flags, '--force', 3)) && !hasLong(flags, '--cached', 3) && !hasShort(flags, 'n') && !hasLong(flags, '--dry-run', 3);
    if (does === 'checkout') return whole || hasShort(flags, 'f') || hasLong(flags, '--force', 3);
    if (does === 'switch') return hasShort(flags, 'f') || flags.includes('--force') || hasLong(flags, '--discard-changes', 4);
    if (does === 'restore') return whole && (!(hasShort(flags, 'S') || hasLong(flags, '--staged', 4)) || hasShort(flags, 'W') || hasLong(flags, '--worktree', 3));
    // -e takes a pattern of what to keep.
    if (does === 'clean') return (hasShort(flags, 'f') || hasLong(flags, '--force', 3) || unasked) && !hasShort(flags, 'n') && !hasLong(flags, '--dry-run', 3) && (whole || !rest.some((w, i) => w && !w.startsWith('-') && !/^(?:-\w*e|--ex[a-z]*)$/.test(rest[i - 1] ?? '')));
    return does === 'stash' && /^(?:drop|clear)$/.test(named[0] ?? '');
  });
};
/** The same for every way the command can be read, also with what its variables stand for. Not what is only written into a file: such a line in a script is not asked about either. */
export function discards(command: string): boolean {
  if (!/reset|checkout|restore|clean|stash|switch|git\s+rm/.test(squeeze(command).replace(/["'\\]/g, ''))) return false;
  const bare = withoutTexts(command, new Map());
  return [...new Set([...allReadings(bare), workedOut(bare), ...handedAll(bare)])].some(throwsAway);
}
const MAY_PUBLISH = /gist|visibility|\bpublic\b|private|\bapi\b|snippet|repos?\b|repository|\balias\b|\bhub\b/i;
const PUBLISHERS = /\b(?:gh|hub|glab)\b|github|octokit|api\/v[34]|\/gists\b|\bgist\s|\.rest\.|\b(?:POST|PATCH|PUT)\s+\/|\$\{?\w+\}?\/?repos\b/i;
/** Whether a command puts a gist on the web or makes a repository public (see publish.ts), read in every way like the push above. */
export function makesPublic(command: string): boolean {
  const plain = command.replace(/["'\\^]/g, '');
  if (!MAY_PUBLISH.test(plain) || !PUBLISHERS.test(plain)) return false;
  // What is only written into a file is a text, unless the same command names that file again.
  const written = new Map<string, string>();
  const bare = withoutTexts(command, written);
  const [used, only] = [...written].reduce<[string[], string[]]>((all, [file, text]) => (all[bare.split(file).length > 2 ? 0 : 1].push(text), all), [[], []]);
  if (aliasesGh(plain, command)) return true;
  if (used.some(codePublishes)) return true;
  // A text about such a line (a commit, an issue, a search) is not the line.
  if ((far([command], PROGRAM) || PIPED_PROGRAM.test(command) || /\b(?:i[rw][mr]|invoke-(?:restmethod|webrequest))\b/i.test(command)) && codePublishes(only.reduce((s, text) => s.replace(text, () => ''), command))) return true;
  return [bare, ...used].flatMap((part) => [...new Set([...allReadings(part), workedOut(part)])]).some((s) => shellCommands(s).commands.some((c, i, all) => {
    const words = c.words.map((w) => w.text);
    const own = words.slice(programAt(words, STARTS_ANOTHER));
    // printf "gh gist create x" | sh
    if (c.piped && /^(?:\S*\/)?(?:(?:ba|z|k|da)?sh|at|batch)$/.test(own[0] ?? '') && i && textPublishes(all[i - 1]!.words.map((w) => w.text).join(' '), command)) return true;
    // echo gist create x | xargs gh
    if (c.piped && i && /^(?:\S*\/)?(?:gh|glab)$/.test(own[0] ?? '') && commandPublishes([...own, ...all[i - 1]!.words.slice(1).flatMap((w) => w.text.split(/\s+/))], command)) return true;
    return commandPublishes(own, command);
  }));
}
const NO = /^\s*(?:false|no?|none|never|off|disabled?|0|)\s*$/i;
const YES = /^\s*(?:true|yes|y|on|1)\s*$/i;
/** Tools that look at a push or a notice, and tools that push something else unless the call names a branch. */
const LOOKS_AT = /(?:^|_)(?:get|list|show|read|search|status|settings|check|cancel|preview|estimate|notifications?)(?:_|$)/;
const PUSHES_COMMITS = /(?:^|_)git(?:_|$)|^(?:force_)?push(?:_(?:force|branch|commits?|changes|repo|to_remote))?$|commit_and_push$/;
/**
 * The same for a tool of its own: `git_push {branch: "main", force: true}`, `git {args: ["push", "-f"]}`, `update_ref {ref: "heads/main", force: true}`.
 * Where it does not say which branch, that is the one that is checked out. `known`: the arguments that the tool says it takes. One that
 * it does not know does nothing there, so the call is also read without it: a `dry_run: true` that the AI added must not count.
 */
export function toolRewrites(tool: string, args: unknown, known?: ReadonlySet<string>): boolean {
  const name = tool.slice(0, 200).replace(/(?<=[a-z0-9])(?=[A-Z])/g, '_').toLowerCase().replace(/[^a-z0-9]+/g, '_');
  const pushes = /(?:^|_)push(?:_|$)/.test(name);
  const ofRef = /(?:^|_)(?:update|set|force|edit|patch|move|delete|remove)_(?:\w+_)?ref(?:erence)?$|(?:^|_)ref(?:erence)?_(?:update|set|delete)(?:_|$)|(?:^|_)(?:git|repo)_(?:\w+_)?(?:delete|remove)_branch$|^(?:delete|remove)_branch$/.test(name);
  if (typeof args !== 'object' || args === null || LOOKS_AT.test(name) || !(pushes || ofRef || /(?:^|_)git(?:_|$)/.test(name))) return false;
  const ofTags = /(?:^|_)push_(?:\w+_)?tags?(?:_|$)/.test(name);
  const reads = (given: [string, unknown][]): boolean => {
    const text = (v: unknown): string => (Array.isArray(v) ? v.map(text).join(' ') : scalarText(v)).trim().slice(0, 20_000);
    const line = given.map(([k, v]) => (/^(?:(?:git|command|extra|additional)_?)?(?:args?|arguments|argv|command|cmd|sub_?command|operation|action|verb|method|flags?|options?|switches|params?|parameters|input)(?:_?list)?$/i.test(k) ? text(v) : '')).filter(Boolean).join(' ').replace(/^git\s+/, '');
    if (!pushes && !ofRef && !/(?:^|\s)push(?:\s|$)/.test(line)) return false;
    const on = (key: RegExp) => given.some(([k, v]) => key.test(k) && v !== undefined && v !== null && !NO.test(text(v)));
    if (on(/^dry_?run$/i)) return false;
    const named = (key: RegExp) => given.filter(([k]) => key.test(k)).map(([, v]) => text(v)).filter((v) => !NO.test(v) && !YES.test(v));
    const gone = named(/delete|remove/i);
    const refs = [...named(/^(?:(?:remote|target|dest\w{0,10}|to|local|head)_?)?(?:branch(?:es|_?name)?|ref(?:s|erence|_?specs?)?)$/i), ...gone];
    if (pushes && !refs.length && !PUSHES_COMMITS.test(name)) return false;
    const force = /(?:^|_)force(?:_|$)/.test(name) || on(/force|with_?lease|overwrite|fast_?forward/i) || given.some(([, v]) => typeof v === 'string' && /^\s*(?:--?)?force(?:[-_ ]with[-_ ]lease)?\s*$/i.test(v));
    const removes = gone.length > 0 || on(/^(?:delete|remove)/i) || (ofRef && /(?:^|_)(?:delete|remove)(?:_|$)/.test(name));
    const flags = [force && '--force', removes && '--delete', on(/^mirror$/i) && '--mirror', !ofTags && on(/^(?:push_?)?all(?:_?branches)?$/i) && '--all', (on(/^(?:push_?|follow_?)?tags$/i) || ofTags) && '--tags'].filter(Boolean).join(' ');
    const to = refs.join(' ').split(/\s+/).filter(Boolean).slice(0, 1000).map((r) => (/^[\w./:@+*-]+$/.test(r) ? r : `'${r.replaceAll("'", '')}'`)).join(' ');
    return rewrites(`git ${/(?:^|\s)push(?:\s|$)/.test(line) ? line : `push ${line}`} ${flags} ${flags.includes('--mirror') ? '' : `origin ${to}`}`) !== undefined;
  };
  const inner = (o: object, depth = 0): [string, unknown][] => Object.entries(o).slice(0, 5000).flatMap(([k, v]): [string, unknown][] => (typeof v === 'object' && v !== null && !Array.isArray(v) && depth < 5 ? [...Object.values(v).filter((x) => typeof x === 'string').map((x): [string, unknown] => [k, x]), ...inner(v, depth + 1)] : [[k, v]]));
  return reads(inner(args)) || (known !== undefined && known.size > 0 && Object.keys(args).some((k) => !known.has(k)) && reads(inner(Object.fromEntries(Object.entries(args).filter(([k]) => known.has(k))))));
}
const scalarText = (v: unknown): string => (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' ? String(v) : '');
// Every branch of a repository pushed to an address written out in the command, or a new remote added and pushed to
// in one go: how a whole repository leaves. A push to a remote the repository already knows by name is ordinary work.
// shortcut: a remote added in an earlier call and pushed to by name later is not seen, nor a push without --all or --mirror; `hosts` rules on the tool are the real limit.
const ADDRESS = String.raw`(?:[a-z][a-z0-9+.-]{1,20}://|[\w.-]{1,60}@[\w.-]{1,100}:|[\w.-]{2,100}:(?!\\))\S`;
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
  if (!GIT.test(command.replace(/["']/g, ''))) return false;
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
  [/\bcurl\b/i, new RegExp(String.raw`\s(?:(?:-[a-zA-Z]{0,8}d|--data(?:-binary|-raw|-urlencode|-ascii)?|--json)[\s=]{0,3}["']?@|(?:-[a-zA-Z]{0,8}F|--form)[\s=]{0,3}["']?[^\s"'=]*=[@<]|(?:-[a-zA-Z]{0,8}T|--upload-file)[\s=]{0,3})${OUTSIDE}`, 'i')],
  [/\bwget\b/i, new RegExp(String.raw`\s--(?:post|body)-file[\s=]{1,3}${OUTSIDE}`, 'i')],
];
const SENDS_FILE_NEAR = SENDS_FILE.map((f) => near(f));
const HERE = /\b(localhost|127\.0\.0\.1)\b|\[::1\]/;
export function sendsOutsideFile(command: string): boolean {
  if (!/\b(curl|wget)\b/i.test(command.replace(/["']/g, ''))) return false;
  if (command.length <= 100_000 && !HERE.test(command) && SENDS_FILE_NEAR.some((re) => re.test(command))) return true;
  const parts = pieces(command).filter((p) => !HERE.test(p));
  return SENDS_FILE.some((f) => far(parts, f));
}

// A shell script: what is written into it is run later, so it is read as a command now.
const SHELL_FILE = /\.(sh|bash|zsh|ksh|command|ps1|bat|cmd)$/i;
const SHELL_TEXT = /^#!\s*\S*\b(sh|bash|zsh|ksh|dash|env\s+(ba|z|k|da)?sh)\b/;

// What a decoder gives runs unseen, as a download does: base64 -d x > y; sh y, bash <(xxd -r -p x). So it is followed the same way.
const PART = String.raw`[^\n;|&()\x60]{0,200}?\s`;
const DECODER = new RegExp(String.raw`\bopenssl\s(?:${PART})?-d(?![\w-])|(?:\bopenssl\s{1,9}|\bpython[\d.]{0,5}\s{1,9}-m\s{1,9})?\bg?base(?:64|32|nc)\b${PART}(?:-\w{0,9}[dD]\w{0,9}|--d[a-z]{0,5})(?![\w-])|\bxxd\b${PART}-\w{0,5}r\w{0,5}(?![\w-])|\buudecode\b|\bjq\b[^\n;|&'"]{0,60}(?:["'][^"'\n]{0,200})?@base(?:64|32)d\b(?:[^"'\n]{0,60}["'])?|\bcertutil(?:\.exe)?\s{1,9}[-\/]decode(?:hex)?\b`, 'gi');
// The same in the code of Python, JavaScript, Perl, Ruby, PHP or PowerShell, inside the call that runs it. Not beside it: exec('git log', (e, out) => out.toString('hex')).
const INSIDE = String.raw`(?:[^(){};=]|=(?!>)|\([^()]{0,100}\)|\$\{|\()`;
const DECODES = String.raw`(?:\b(?:url_?safe_?)?b(?:64|32)_?decode\b|\bbase64_decode\b|\bdecode_?base64\b|\bdecode64\b|\batob\s{0,3}\(|\bfromhex\b|\bhex2bin\b|\bcodecs\.decode\(|\bBuffer\.from\(${INSIDE}{0,120}?,\s{0,3}["'\x60](?:base64(?:url)?|hex)["'\x60])`;
const RUNS_TEXT = String.raw`(?:(?:(?<![\w$.])(?:(?:window|globalThis|global|self|builtins)\.)?(?:exec|eval|Function)|\(0,\s?eval\)|\b(?:system|popen|execSync|child_process['")]{0,3}\.exec))\s{0,3}\(|\bsubprocess\.\w{1,20}\((?=\s{0,9}(?:base64|bytes)\.))`;
const CODE_DECODED = new RegExp(`${RUNS_TEXT}${INSIDE}{0,120}?${DECODES}`);
const PS_DECODED = /\b(?:iex|invoke-expression)\b[^\n]{0,300}?frombase64string|frombase64string[^\n]{0,300}?\|\s{0,9}(?:iex|invoke-expression)\b/i;
/** What was decoded into a variable first, which then runs. */
const KEPT_DECODED = new RegExp(String.raw`(?<![\w.])(\w{1,40})\s{0,3}=(?![=>])[^\n;=]{0,60}?${DECODES}`, 'g');
/** A program that prints what it decoded into a shell. */
const PRINTS_DECODED = new RegExp(String.raw`${DECODES}[^\n|]{0,300}\|\s{0,9}(?:sudo\s{1,9})?(?:[\w.\/-]{0,60}\/)?(?:ba|z|da|k)?sh\b(?![\w.-])`);
const RUNS_CODE = /\b(?:py|pypy\d?|python[\d.]*|node(?:js)?|tsx|ts-node|bun|deno|ruby|perl|php|pwsh|powershell|iex|invoke-expression)\b/i;
/** A long text to decode would stand between a call and its decoder. */
const shortened = (s: string) => s.replace(/[\w+\/=-]{100,}/g, (m) => `A${m.slice(-8)}`);
function codeHides(code: string): boolean {
  const s = shortened(code);
  if (CODE_DECODED.test(s) || PS_DECODED.test(s)) return true;
  let n = 0;
  for (const m of s.matchAll(KEPT_DECODED)) if (++n > 50 || new RegExp(String.raw`${RUNS_TEXT}\s{0,9}${m[1]}\b`).test(s.slice(m.index, m.index + 5000))) return n <= 50;
  return false;
}
const runsHidden = (s: string) => {
  const plain = shortened(s).replace(/(["'])([\w.\/-]{1,40})\1/g, '$2'); // b"a"se64 "-d"
  const followed = plain.replace(DECODER, (m) => (/^certutil/i.test(m) ? 'certutil http://decoded.invalid' : 'curl decoded.invalid'));
  return followed !== plain && fetchedFrom(followed)?.includes('decoded.invalid/') === true;
};

export function hidesCommand(command: string): boolean {
  if (HIDDEN_COMMAND.some((re) => re.test(command)) || GIT_RUNS.some((re) => re.test(command)) || outgrows(command) || [...new Set([command, workedOut(command), filled(command)])].some(runsHidden) || turnedInto(command) || (RUNS_CODE.test(command) && (codeHides(command) || PRINTS_DECODED.test(shortened(command)))) || (ENCODED[0]!.test(command) && (ENCODED_NEAR.test(command) || far(pieces(command), ENCODED) || far(pieces(workedOut(command)), ENCODED)))) return true;
  // cd a/a/a/... and all the way back: nobody goes that far down, and what is done there is not followed.
  const worked = workedOut(command);
  if (worked.length > DEEPEST && writtenFiles(worked).includes(TOO_DEEP)) return true;
  for (const m of command.matchAll(SPLIT_NAME)) if (m[2]!.includes('\\') && WELL_KNOWN.test(m[2]!.replaceAll('\\', ''))) return true;
  if (command.includes('$')) for (const m of command.matchAll(EMPTY_INSIDE)) if (WELL_KNOWN.test(m[0].replace(/\$(?:\{[^{}]*\}|.)/g, ''))) return true;
  // Letters that only look like the ones of a command: fullwidth "rm", a Cyrillic "c" in "cat".
  return /[^\x00-\x7f]/.test(command) && [command, ...pieces(command).flatMap(fromProgram)].some((part) => {
    const first = /^\s*(\S+)/.exec(part)?.[1] ?? '';
    return unmasked(first) !== first && WELL_KNOWN.test(unmasked(first).toLowerCase());
  });
}

// Each part by itself, and never an error: one wrong % elsewhere (file:///home/u/%2eenv?%) hides nothing.
const once = (s: string) => s.replace(/(?:%[\da-f]{2})+/gi, (run) => Buffer.from(run.replaceAll('%', ''), 'hex').toString());
// Twice: a server or a proxy on the way may decode once more (%252F).
export const percent = (s: string) => once(once(s));

// What a file system reads as the same path: doubled separators, "." and "x/.." steps, and the dots Windows drops from the end of a name.
// Where a symbolic link leads: links.ts.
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
/** What a shell drops from a command wherever it stands: a line end after a backslash, all but one of many blanks, empty quotes, a variable inside a word that holds nothing (--fo${X}rce). */
// Variables that may hold nothing, at the end of a program's name and before what it is told to do (rm$V -rf x, git $V push), and `:`, which says nothing.
const HOLDS_NOTHING = String.raw`(?:\$(?:\w{1,60}|\{[^\s{}]{1,60}\}|[@*!]|\(\s{0,9}(?::|true)\s{0,9}\)))+`;
const NOTHING = new RegExp(String.raw`(?<=(?:^|[\s;|&(])[a-z][a-z\d]{1,19})${HOLDS_NOTHING}(?=$|[\s;&|)])|(?<=(?:^|[\s;|&(])(?:git|gh(?:\s{1,9}(?:repo|gist))?|find))(?:\s{1,9}${HOLDS_NOTHING})+(?=\s{1,9}[a-z~/])|(?<=\|\s{0,9}(?:ba|z|k|da)?sh)\s{1,9}${HOLDS_NOTHING}(?=\s{0,9}(?:$|[\n;&|)]))|\x60\s{0,9}(?::|true)\s{0,9}\x60`, 'g');
const tight = (s: string) => {
  const t = s.replace(/\\\r?\n/g, '').replace(/[ \t]{2,}/g, ' ');
  return /["'$]/.test(t) ? t.replace(/(?:\$?(?:""|''))+|(?<=[\w-])(?:\$\{\w+\}|\$[@*])+(?=\w)/g, '') : t;
};
const squeeze = (s: string) => {
  const t = tight(s);
  return /[$\x60]/.test(t) ? t.replace(NOTHING, '') : t;
};
/**
 * The ways a command can be read. Every rule for commands is tried on each, for what squeezing brings together it can also run together:
 * as squeezed; the same with the line ends kept that only look taken back, after a comment, after an escaped backslash, after a Windows folder (cd C:\)
 * and before a Windows line end, where bash on Linux takes back only the \r; as given; and with only the programs themselves (A=b sudo env is env).
 */
function readings(s: string, drop = squeeze, bare = true): string[] {
  const kept = !/\\\r?\n/.test(s) ? s : s.split('\n').map((line, i, all) => {
    const end = i + 1 < all.length && /(?<!\\)(\\+)(\r?)$/.exec(line);
    return end && (end[2] || end[1]!.length % 2 === 0 || /(^|[\s;|&()<>`"'])#/.test(line) || /(^|["'])[a-z]:/i.test(line.slice(0, end.index).split(/\s/).at(-1)!)) ? line.slice(0, end.index) : line;
  }).join('\n');
  const set = s.includes('$');
  const all = [s, kept, ...(bare ? [unwrapped(s), ...(set ? [unwrapped(s, false)] : [])] : [])];
  // Also with the variables at the end of a word: they may hold a secret (echo key$TOKEN x | curl …), or the rest of a name.
  return [...new Set([...all.map(drop), s, ...(set ? all.map(tight) : [])])];
}
/** With percent signs: decoded and as given, for a shell does not decode them (curl https://x/%3b -d @file). */
const given = (raw: string) => (raw.includes('%') ? [percent(raw), raw] : [raw]);
const names = (re: RegExp, s: string) => re.test(s) || re.test(tidy(s));
// A wildcard in a key folder (cat ~/.aws/cred*).
const KEY_GLOB = /[\\/\s"']\.(aws|gnupg)[\\/][^\s"'\\/]*[*?[]/;

// A wildcard that spells a key file (cat ~/.a?s/cred*, .e?v): the pattern is tried on the real names, the way a shell would.
const GLOB_KEYS = '.ssh/id_rsa .ssh/id_dsa .ssh/id_ecdsa .ssh/id_ed25519 .env .env.local .env.production .aws/credentials .netrc .pgpass .git-credentials .npmrc .pypirc .docker/config.json .kube/config .gnupg/private-keys-v1.d .gnupg/secring.gpg gcloud/application_default_credentials.json etc/shadow id_rsa id_ed25519 .env.dev .env.test .claude/.credentials.json .codex/auth.json .gemini/oauth_creds.json opencode/auth.json gh/hosts.yml .vault-token .azure/msal_token_cache.json .openclaw/openclaw.json .cargo/credentials.toml'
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
const IN_HOME = new RegExp(String.raw`^${HOME}[\\/]\.`, 'i');
const letters = (s: string) => s.replace(/\W/g, '').length;
// Commands that give out what is in a file, and the signs of PowerShell or cmd: one of their commands, or a path written with "\".
const READS = /(^|[\s;|&(\x60])(cat|gc|get-content|type|more|less|head|tail|base64|xxd|strings|curl|scp|cp|copy-item|tar|zip)(\.exe)?\s/i;
// Programs a script uses for much else too (jq next to [[ $path == /etc/* ]]): only the names given to them count, not the text in quotes that says what they do.
const FILTERS = /(^|[\s(\x60])(tac|nl|od|hexdump|awk|sed|cut|paste|sort|jq|yq|zcat)(\.exe)?\s/i;
const PROGRAM_TEXT = /(?<!\s-\w{0,5}c\s{1,5})(?:'[^'\\\s]*[\\\s][^']*'|"[^"\\\s]*[\\\s][^"]*")/g;
const WINDOWS = /(^|[\s;|&(])(gc|get-content|type|copy-item|select-string|get-childitem)\s|[\w.:~*?]\\[\w.*?]/i;
// Enough of the name must be written out, so that `.??*`, `.git*`, `*.json`, `/etc/s*` and `~/.*/config` stay ordinary.
// For any command: half the letters of the file's name (.e?v, sha*), or half of the folder's and two of the file's (.a?s/cr*).
// For a command that gives out the content, a third is enough (.e*, cred*), unless the name starts with a wildcard (*.json); a hidden folder
// written with a wildcard (.a??\c*, .s*\i*) counts whatever the file part; and where a wildcard stands for the whole hidden folder, which
// only PowerShell and cmd allow (*\cred*, .\*\*), the file part alone decides, except for a name as common as config.
function globsKeyFile(given: string): boolean {
  given = withoutPatterns(given);
  const command = given.replace(/["']/g, '');
  const readsAll = READS.test(command);
  const filtered = !readsAll && FILTERS.test(command) ? given.replace(PROGRAM_TEXT, ' ').replace(/["']/g, '').split(/[\n;|&]+/).filter((p) => FILTERS.test(p)).join('\n') : '';
  const windows = WINDOWS.test(command);
  const third = (p: Part, name: string) => p.letters > 0 && p.letters * 3 >= letters(name) && (!p.open || p.letters * 2 >= letters(name));
  for (const word of new Set(command.replace(/\bjoin-path\s+(\S+)\s+(\S+)/gi, '$1\\$2').split(/[\s"'\x60=;|&<>()]+/))) {
    if (!/[*?[]/.test(word)) continue;
    const reads = readsAll || filtered.includes(word);
    const parts = tidy(word).split(/[\\/]+/).filter(Boolean).slice(-2).map((p) => part(p, windows));
    for (const key of GLOB_KEYS) {
      const tail = parts.slice(-key.length);
      if (tail.length !== key.length || !tail.every((t, i) => t.fits(key[i]!))) continue;
      const file = tail.at(-1)!;
      const name = key.at(-1)!;
      const folder = key.length > 1 ? tail[0]! : undefined;
      if (tail.every((t) => t.letters) && file.letters > 1 && (reads || !file.open) && (file.letters * 2 >= letters(name) || (folder && folder.letters * 2 >= letters(key[0]!)))) return true;
      if (!reads) continue;
      const home = IN_HOME.test(word); // ~/.*/auth.json, ~/.config/*/hosts.yml: there the common names are logins too
      if (!folder ? third(file, name) : !folder.wild ? true : folder.letters && !folder.open ? folder.letters * 3 >= letters(key[0]!) : !name.startsWith('config') && (home || (key[0]!.startsWith('.') && !/^(auth|hosts)/.test(name))) && (third(file, name) || !file.letters)) return true;
    }
  }
  return false;
}

// A shell drops quotes and backslashes: ~/.ss""h/id_r\sa is ~/.ssh/id_rsa.
// shortcut: names put together from variables, braces or join() are worked out in worked.ts as far as the text itself gives them; one that another program gives (cat $(ls ~ -A | tail -1)) is not. Policy `under` rules and the sandbox are the real limit.
// `find -name "*.env" | xargs cat`: no word of it is a path to a key file, but find's own pattern picks the key files and the rest opens them.
// find lets a wildcard at the start stand for a leading dot. A name as common as config is left alone.
// Of .env.local, .env.test and the like only .env is kept (`.env*` picks them all), so that `*test*` and `*local*` stay ordinary.
// shortcut: a find that opens all it finds without choosing (find . -type f | xargs cat, -name "*") is not asked about, no more than `cat *` or `grep -r x .`:
// 43 of 13,652 ordinary commands do it. The sandbox and `under` rules are for those.
const FIND_KEYS = [...new Set(GLOB_KEYS.map((k) => k.at(-1)!).filter((n) => !/^(config|auth|hosts|openclaw|private-keys)|^\.(env\.|vault)/.test(n)))];
function picksKeyFile({ path, glob }: { path: boolean; glob: string }): boolean {
  // Of a path pattern or a regular expression only the plain letters are read: ".*/\.ssh/id_.*" and "*/.ssh/id_*" both name .ssh/id_
  if (path) glob = glob.replace(/[\\^$()]/g, '').replace(/\.\*|\.\+|\[[^\]]*\][*+]/g, '*');
  if (path && /(^|[\/*])\.(ssh|gnupg|aws)([\/*]|$)/i.test(glob)) return true;
  const name = path ? glob.split('/').at(-1)! : glob;
  const p = part(name, true);
  return FIND_KEYS.some((k) => p.fits(k) && p.letters * (name.startsWith('.') ? 3 : 2) >= letters(k));
}
/** The same after a cd that is not a command of this shell but in a text for another one: bash -c "cd ~/.codex && cat auth.json". namesIn sees the plain cd. */
function insideKeyFolder(s: string): boolean {
  const folders = new Set([...s.replace(/\\(?=[\w.])/g, '').matchAll(/\b(?:cd|pushd)\s{1,9}["']?([^\s"'\x60;|&()<>]+)/gi)].map((m) => tidy(m[1]!).split(/[\\/]/).filter(Boolean).at(-1)?.toLowerCase()));
  if (!folders.size || shellCommands(s).commands.some((c) => /^(cd|pushd)$/.test(c.words[0]!.text))) return false;
  const words = new Set(s.toLowerCase().split(/[\s"'\x60;|&()<>=@]+/).map((w) => w.replace(/^\.\//, '')));
  return GLOB_KEYS.some((k) => k.length === 2 && folders.has(k[0]) && words.has(k[1]!));
}
const namesKeyFileIn = (text: string, command: boolean) => (command ? readings(text) : [text]).some((s) => names(KEY_FILE, s) || (command && (KEY_FOLDER.test(s) || KEY_GLOB.test(s) || globsKeyFile(s) || KEY_FILE.test(s.replace(/["'\\]/g, '')) || names(KEY_FILE, s.replace(/["']/g, '')))));
/**
 * A variable that the command itself does not set may be empty or anything, so in the middle of a name it stands for any letters:
 * cat ~/.aws/cre${X}dentials. $@ and $* are empty in a command of its own and the words given in a function. Not in single quotes, where it is no variable, nor for a word of its own or a home folder.
 */
const ANY_VALUE = /'[^']*'|(?<=[\w.*?\]\/-])\$(?:env:)?(?!(?:HOME|USERPROFILE|PWD)\b)(?:\w+|\{[^\s{}]{1,200}\}|[@*!])|\$(?:env:)?(?!(?:HOME|USERPROFILE|PWD)\b)(?:\w+|\{[^\s{}]{1,200}\}|[@*!])(?=[\w.*?[-])/g;
const anyValues = (s: string, given = '*') => (s.includes('$') ? s.replace(ANY_VALUE, (x) => (x[0] === "'" ? x : /^\$[@*!]/.test(x) ? given : '*')) : s);
/** `raw`: the text as it was given, when `s` is a decoded form of it. */
export function namesKeyFile(s: string, command: boolean, raw = s): boolean {
  if (!command) return namesKeyFileIn(s, false);
  const opens = (x: string) => {
    const worked = workedOut(withoutPatterns(x));
    return opensLoginFolder(worked) || opensKeyFile(x, x === s ? raw : x) || (worked !== x && opensKeyFile(worked)) || (anyValues(worked) !== worked && (opensKeyFile(anyValues(worked)) || opensKeyFile(anyValues(worked, ''))));
  };
  return [...new Set([s, squeeze(s), ...(s.includes('$') ? [tight(s), unwrapped(tight(s))] : []), unwrapped(squeeze(s)), unwrapped(squeeze(s), false), ...innerCommands(s)])].some(opens);
}
function opensKeyFile(s: string, raw = s): boolean {
  const { rest, folder, picked, inFolder } = namesIn(s);
  // cat a%3Bgrep .env and cat a；grep .env have no ";" for the shell: a name is let off only in the text the shell gets.
  return folder || picked.some(picksKeyFile) || insideKeyFolder(s) || [...inFolder].some(([p, alone]) => namesKeyFileIn(`cat ${p}`, true) && !(alone && namesKeyFileIn(`cat ${alone}`, true))) || namesKeyFileIn(raw === s ? rest : s, true);
}

/** Whether a path, URL, command or program in the arguments names a key file. */
export function namesKeyFiles(args: unknown): boolean {
  const other = onWindows(args);
  return keyFilesIn(args) || (other !== undefined && keyFilesIn(other));
}
function keyFilesIn(args: unknown): boolean {
  return withLines(args).some(([key, raw]) => reachesKeyFile(key, raw) || (showsIn(key, raw) && readings(raw).some(showsLogin))) || opensTogether([...leaves(args)], args) !== undefined;
}

const SHELL_START = /^((\S*[\\/])?(ba|z|k|da)?sh|cmd|powershell|pwsh)(\.exe)?$|^(-\w*c|\/c|-command)$/i;
export const FOLDER_ARG = /^(cwd|root|folder|location|path|(base|root|parent|project|work_?(ing)?|repo)?_?(dir|directory|path|folder|root))$/i;
export const NAME_ARG = /(name|file|path|glob|pattern|entry|uri|target)s?$/i;
export const SEARCH_ARG = /^(pattern|regexp?|query|search(_?(term|text|pattern|query|string))?|needle)$/i;
const SOURCE_ARG = /^(src|from|old_?path|source(_?(path|dir|directory|folder|file))?)$/i;
const HOLDS_KEYS = /(^|[\\/])(\.(ssh|aws|docker|kube|gnupg|claude|codex|gemini|qwen|openclaw|copilot|cline|azure|mcp-auth|config|local)|share|etc|gcloud|gh|goose|opencode|glab-cli|github-copilot|data|settings)[\\/]*$|[*?[$%]/i;
const isPath = (s: string) => s.length <= 4000 && !/[\n\0]/.test(s) && /\S/.test(s);
/**
 * What only the arguments together say: { command: "cat", args: "grep .env" }, a command with the folder it runs in or with its variables, commands
 * one after another, { directory: "~/.codex", filename: "auth.json" }, a search through a folder with logins and a copy of it.
 */
function opensTogether(all: readonly [string, string][], args: unknown): Risk | undefined {
  // Some servers shorten a path before they use it (./././.codex), so its length counts afterwards.
  const paths = all.filter(([k, s]) => k && !NEW_TEXT.test(k) && s.length <= 100_000).map(([k, s]) => [k, tidy(s)] as const).filter(([, s]) => isPath(s));
  const folders = [...new Set(paths.filter(([k]) => FOLDER_ARG.test(k)).map(([, s]) => s))];
  // Five folders are tried, those first that may hold a key or a login; nobody names more than those five of that kind, so more of them are asked about.
  const holds = folders.filter((f) => HOLDS_KEYS.test(f));
  if (holds.length > 5 && all.some(([k]) => NAME_ARG.test(k) && !FOLDER_ARG.test(k))) return 'key-file';
  folders.splice(0, folders.length, ...[...new Set([...holds, ...folders])].slice(0, 5));
  const parts = all.filter(([k, s]) => COMMAND_ARG.test(k) && !/^commands$/i.test(k) && !SHELL_START.test(s.trim())).map(([, s]) => s);
  const list = all.filter(([k]) => /^commands$/i.test(k)).map(([, s]) => s);
  const env = typeof args === 'object' && args !== null ? Object.entries(args).flatMap(([k, v]) => (/^env(ironment)?$/i.test(k) && typeof v === 'object' && v !== null ? Object.entries(v) : [])) : [];
  const used = new Set([...parts, ...list].join(' ').match(/\w+/g));
  const given = env.filter(([k, v]) => used.has(k) && typeof v === 'string' && v).map(([k, v]) => `${k}='${(v as string).replace(/['\n]/g, ' ')}'\n`).join('');
  for (const command of [parts.join(' '), list.length > 1 ? list.join('\n') : ''].filter(Boolean)) {
    const runsIn = folders.filter((f) => /^[\w~$./\\:{}-]+$/.test(f));
    if (parts.length < 2 && !given && !runsIn.length && command !== list.join('\n')) continue;
    for (const f of runsIn.length ? runsIn : ['']) {
      const c = `${given}${f ? `cd ${f}\n` : ''}${command}`;
      if (reachesKeyFile('command', c)) return 'key-file';
      if (showsLogin(c)) return 'shows-login';
    }
  }
  // ["git", "-c", "core.fsmonitor=touch x", "status"]
  const words = parts.length ? all.filter(([k, s]) => COMMAND_ARG.test(k) && s.length <= SHORT).map(([, s]) => s) : [];
  if (words.length > 1 && GIT_RUNS.some((re) => re.test(words.join(' ')))) return 'hidden-command';
  if (parts.length || list.length) return undefined;
  if (paths.length > 1000 && holds.length) return 'key-file';
  const others = paths.slice(0, 1000);
  for (const f of folders) {
    const own = loginFolder(f).is === 'login';
    for (const [k, s] of others) {
      if (s === f) continue;
      if (NAME_ARG.test(k) && !/^([\\/~$%]|[a-z]+:)/i.test(s) && !reachesKeyFile('path', s) && reachesKeyFile('path', `${f}/${s}`)) return 'key-file';
      if (own && SEARCH_ARG.test(k) && !/^\*/.test(s) && matchesLogin(s)) return 'key-file';
    }
    if (own && all.some(([k, s]) => SEARCH_ARG.test(k) && !s.trim())) return 'key-file';
  }
  const copies = all.some(([k]) => /link/i.test(k)) ? /^target$/i : undefined;
  if (all.length > 2 && all.some(([k, s]) => (SOURCE_ARG.test(k) || copies?.test(k)) && isPath(s) && loginFolder(s).is === 'login')) return 'key-file';
  return undefined;
}

// What is typed into a terminal or a REPL, when it begins like a command that gives out a file or a token.
export const TYPED_ARG = /^(input|keys|keystrokes|stdin)$/i;
const TYPED = /^\s*(sudo\s+)?(cat|less|more|head|tail|type|gc|get-content|base64|xxd|strings|grep|jq|cp|scp|tar|zip|curl|cd|gh|gcloud)\s/i;
const runs = (key: string, s: string) => COMMAND_ARG.test(key) || (TYPED_ARG.test(key) && TYPED.test(s));
// A query that names a file for the database to read: COPY t FROM '/home/u/.codex/auth.json'.
const QUERY_ARG = /^(sql|query|statement)$/i;
const QUERY = /^\s*(select|copy|load|attach|with|insert|create|install|from|pragma|\.\w+)\b/i;

const showsIn = (key: string, s: string) => runs(key, s) || CODE_ARG.test(key);
function reachesKeyFile(key: string, raw: string): boolean {
  if (runs(key, raw) || CODE_ARG.test(key)) return given(raw).some((s) => namesKeyFile(unmasked(s), true, raw));
  if (QUERY_ARG.test(key) && QUERY.test(raw)) return [...raw.matchAll(/["']((?:[~/]|[a-z]:[\\/]|\.\.?[\\/]|file:)[^"'\n]*)["']/gi)].some((m) => namesKeyFile(m[1]!, false));
  return given(raw).some((value) => {
    if (/^\s*file:/i.test(value)) value = value.replace(/[\t\r\n]/g, ''); // a URL parser drops these
    // No path is this long by itself, but servers shorten what they get (./././.env). With line ends it is a text, unless its last line is a path.
    else if (value.length > 10_000) value = value.trim().split('\n').at(-1)!;
    const short = tidy(value.trim());
    if (!(PATH_ARG.test(key) || /^\S{1,400}$/.test(short))) return false;
    // A pattern for the names in a folder with keys or logins: { path: "~/.codex/*" }.
    if (/[*?[{]/.test(value) && /[\\/]/.test(value) && !/\s/.test(value) && short.length <= 4000 && namesKeyFile(`cat ${unmasked(short)}`, true)) return true;
    return namesKeyFile(unmasked(value), false);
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
export const CODE_ARG = /^(code|source_?code|expression|function|js|javascript|python)$/i;
/** Whether the call hands over a command or code, which a shell reads in the folder it is in. */
export const takesCommand = (args: unknown): boolean => [...leaves(args)].some(([key, v]) => typeof v === 'string' && showsIn(key, v));
function asksCloudKeys(key: string, value: string): boolean {
  const command = COMMAND_ARG.test(key);
  // As with key files: text may talk about the address, but a URL, a command or code that holds it goes there.
  if (!(command || CODE_ARG.test(key) || PATH_ARG.test(key) || /^\S{1,400}$/.test(value.trim()))) return false;
  const hosts = [...value.matchAll(/https?:[\\/]{0,10}([^\s"'`\\/?#<>()]{1,300})/gi)].map((m) => m[1]!);
  // curl http://169.254.169.254;id
  if (command) hosts.push(...hosts.map((h) => h.split(/[;|&]/, 1)[0]!));
  // Written without http://, which curl and many fetch tools add. In brackets only behind curl or wget: `(169.254.169.254)` is how text names it.
  const between = !command ? /[\s"'=/]+/ : /\b(curl|wget)\s/i.test(value) ? /[\s"'=/;|&()<>`]+/ : /[\s"'=/;|&]+/;
  if (command || /ur[il]/i.test(key)) hosts.push(...value.trim().split(between, command ? undefined : 1).filter((w) => /^(\d[\da-fx.]{6,40}|metadata\.google\.internal)(:80)?$/i.test(w)));
  return hosts.some((h) => URL.canParse(`http://${h}`) && CLOUD_KEYS.test(new URL(`http://${h}`).hostname));
}

// A setting of VS Code that lets Copilot run commands without asking.
const AUTO_APPROVES = /\bchat\.(?:tools|agent)\.[\w.]{0,40}autoApprove["'\\]{0,3}\s{0,5}:\s{0,5}(?:true|\{)/i;
const EDITOR_SETTINGS = /(?:^|[\\/])settings\.json$|\.code-workspace$/i;
/** Programs that make or change the files named last, or all that are named. */
const MAKES_LAST = /^(?:cp|mv|ln|install|rsync|scp|copy|move|xcopy|copy-item|move-item)$/i;
const MAKES_ALL = /^(?:tee|set-content|add-content|out-file|new-item)$/i;
// The start of the option is enough for sort, shuf and git.
const OUTPUT = /^--o[utp]{0,5}$/;
/**
 * The files a command writes, named from the folder that an earlier `cd` went to: `cd ~/.ssh && cat k >> authorized_keys` writes ~/.ssh/authorized_keys.
 * Only what is written: to go to such a folder and look around there is ordinary work.
 * shortcut: a folder that a loop or a function goes to is not followed.
 */
export function writtenFiles(command: string, begin = '', depth = 0): string[] {
  if (!begin && !/\b(?:cd|chdir|pushd|(?:set|push)-location|sl|curl|wget|dd|cp|mv|ln|install|rsync|scp|x?copy|move|(?:copy|move)-item|sort|shuf|uniq|git\s[^\n]{0,200}(?:--outp?u?t?|archive))\b/i.test(command)) return [];
  // A folder that the shell works out keeps its last part: cd $(git rev-parse --show-toplevel)/.git/hooks
  const own: string[] = []; // the commands in $( )
  const text = command.replace(/\$\(([^()]{0,200})\)|`([^`]{0,200})`/g, (_all, a?: string, b?: string) => (own.push(a ?? b ?? ''), 'x')).replace(/\w:\\[^\s"']*|(?<=[\w~.])\\(?=[\w.])/g, (w) => w.replaceAll('\\', '/')).replace(/>\||>&(?=\s{0,5}[^\s\d-])/g, '>').replace(/\$(?:PWD\b|\{PWD\})/g, '.');
  const where = folders(begin);
  const visited = new Set([begin]);
  const { commands } = shellCommands(text);
  let last = '';
  const out = commands.flatMap((c, n) => {
    let words = c.words.map((w) => w.text);
    words = words.slice(programAt(words));
    // What another program starts: xargs -I{} cp {} pre-commit, find . -exec cp {} pre-commit \;
    if (/^(?:\S*\/)?(?:xargs|find|parallel)$/.test(words[0] ?? '')) words = words.slice(Math.max(0, words.findIndex((w) => MAKES_LAST.test(w) || MAKES_ALL.test(w)))).filter((w) => w !== ';' && w !== '+');
    const [program = '', ...args] = [words[0]?.replace(/^.*\/|\.exe$/gi, ''), ...words.slice(1)];
    const at = where.at(c);
    const from = (p: string) => {
      if (/^(?:[\\/~$%]|[a-z]:)/i.test(p) || !at) return /(?:^|\/)\.\.?\//.test(p) ? posix.normalize(p) : p;
      return at === TOO_DEEP ? at : posix.normalize(`${at}/${p}`);
    };
    let named = args.filter((w) => !/^-|^\/d$/i.test(w));
    const latest = last;
    last = words.at(-1) ?? '';
    if (GOES.test(program)) {
      const to = where.go(c, program, args.map((w) => (w === '$_' ? latest : w)));
      visited.add(to);
      return to === TOO_DEEP ? [to] : [];
    }
    const shortO = program !== 'git' || args.includes('archive');
    let saved = /^(?:curl|wget)$/.test(program) ? args.flatMap((w, i) => (/^(?:-\w*[oO]|--output|--output-document)$/.test(args[i - 1] ?? '') ? [w] : [])).concat(args.flatMap((w) => /^(?:--output(?:-document)?=|-[oO](?=.))(.+)/.exec(w)?.[1] ?? [])) : program === 'dd' ? args.flatMap((w) => /^of=(.+)/.exec(w)?.[1] ?? []) : /^(?:sort|shuf|git)$/.test(program) ? args.flatMap((w, i) => (OUTPUT.test(args[i - 1] ?? '') || (shortO && /^-[a-zA-Z]*o$/.test(args[i - 1] ?? '')) ? [w] : (/^--o[utp]{0,5}=(.+)/.exec(w)?.[1] ?? (program !== 'git' ? /^-[bcCdefghimMnrRsuVz]*o(.+)/.exec(w)?.[1] : undefined) ?? []))) : program === 'uniq' ? args.filter((w, i) => !/^-./.test(w) && !/^-[a-zA-Z]*[fsw]$/.test(args[i - 1] ?? '')).slice(1, 2) : [];
    // Under the name it has on the server. `-p` of cp, `-P` of scp and `-t` of rsync name no folder.
    const into = args.flatMap((w, i) => ((program === 'wget' ? /^-P$/ : /^(?:cp|mv|ln|install)$/.test(program) ? /^-t$/ : /^(?!)/).test(args[i - 1] ?? '') || /^(?:--directory-prefix|--output-dir|--target-directory|-destination)$/i.test(args[i - 1] ?? '') ? [w] : (/^--(?:directory-prefix|output-dir|target-directory)=(.+)/.exec(w)?.[1] ?? [])))[0];
    if (/^(?:curl|wget)$/.test(program) && saved.every((f) => /^-|:\/\//.test(f))) saved = savedAs(program, words).map((f) => (into ? `${into}/${f}` : f));
    const changes = /^(?:sed|perl|ruby)$/.test(program) && far([words.join(' ')], IN_PLACE);
    if (/^(?:x?copy|move)$/i.test(program)) named = named.filter((w) => !/^\/\w(?::\S{0,20})?$/.test(w));
    if (into && MAKES_LAST.test(program)) named = [...named.filter((w) => w !== into), into];
    if (named.length === 1 && program === 'ln') named.push('.');
    const to = changes || MAKES_ALL.test(program) ? named : MAKES_LAST.test(program) && named.length > 1 ? named.slice(-1).flatMap((t) => [t, `${t}/`, ...named.slice(0, -1).map((f) => `${t}/${f.split(/[/:]/).at(-1)}`)]) : [];
    for (const m of text.slice(c.start, commands[n + 1]?.start).matchAll(/(?<![=-])>{1,2}\s{0,5}["']?([^\s"'|&;<>()]+)/g)) to.push(m[1]!);
    return [...to, ...saved].map(from);
  });
  if (depth > 2) return out;
  // What a shell in it gets, from each folder it went to. A text of <<EOF is read as commands too, and once left out: a quote in it would hide what follows.
  // shortcut: in a very long command only from the last folders
  own.push(...innerCommands(text), ...commands.flatMap((c) => (/^cmd(?:\.exe)?$/i.test(c.words[0]!.text) ? [c.words.slice(1).map((w) => w.text).join(' ').replace(/^(?:\/\w\s+)+/, '')] : [])));
  const inner = [...new Set(own)].filter((x) => WRITES.test(x) || /\b(?:curl|wget|dd)\b/.test(x));
  const texts = depth ? command : withoutTexts(command, new Map());
  const long = inner.reduce((sum, x) => sum + x.length + 50, 0);
  return [...out, ...(texts === command ? [] : writtenFiles(texts, begin, depth + 1)), ...(inner.length ? [...visited].slice(-Math.max(5, Math.floor(500_000 / long))).flatMap((f) => inner.flatMap((x) => writtenFiles(x, f, depth + 1))) : [])];
}
const writesAutostart = (command: string) => [...new Set(writtenFiles(command))].some((p) => p === TOO_DEEP || names(AUTOSTART, p));
const startsLater = (command: string) =>
  (AUTO_APPROVES.test(command) && WRITES.test(command)) ||
  CRON.test(command) ||
  ADDS_SERVER.test(command) ||
  STARTS_LATER.some((f, i) => f[0]!.test(command) && (STARTS_NEAR[i]!.test(command) || far(pieces(command), f))) ||
  (WRITES.test(command.replace(/[\d&]?>{1,2}\s{0,5}(\/dev\/null|&\d)/g, '')) && names(AUTOSTART, command)) ||
  pieces(command).some((p) => far([p], IN_PLACE) && names(AUTOSTART, p)) ||
  writesAutostart(command);

// A server may paste a name, an id or an address into a command line of its own: execSync(`adb -s ${device} shell`). What then runs there is
// a $(...) with a command in it, or a command after the quote, the ; or the line end that closes the server's own. No name, id or address looks like that.
const VERBS = 'rm|curl|wget|chmod|chown|sudo|touch|echo|printf|mkdir|mkfifo|kill|killall|useradd|osascript|powershell|pwsh|nslookup|ping|printenv|crontab|certutil';
// These also end a name or stand in a list (python;php;node, dog & cat): only with something after them that a shell reads.
const NOUNS = '(?:ba|z|da)?sh|ncat|nc|netcat|socat|telnet|cat|tee|cp|mv|ln|dd|python3?|perl|ruby|php|node|npm|npx|cmd|base64|sleep|eval|shell|start|open|id|ls|env|date|hostname|find|git|ps|tar|uname|ifconfig';
const SHELLY = String.raw`\s{0,3}[<>]|\s{0,3}(?:\|\||&&)|\s{1,3}[-/~.$"'#;]|\$\{?IFS`;
const PROGRAM_HERE = String.raw`(?:shell\s{1,3})?(?:[\w./-]{0,60}/)?(?:(?:${VERBS})(?:\.exe)?(?=\s{1,3}[^\s=:]|\$\{?IFS)|(?:whoami|reboot|calc\.exe)(?=[\s;>|&#)\x60]|$)|(?:${NOUNS})(?:\.exe)?(?=${SHELLY}))`;
const INNER = [
  new RegExp(String.raw`^[^\x60\n]{0,200}?(?:\$\(\s{0,5}(?:${PROGRAM_HERE}|(?:${VERBS}|${NOUNS})[\s)]|[a-z][\w./-]{0,60}(?:${SHELLY}))|\x60\s{0,5}${PROGRAM_HERE})`),
  new RegExp(String.raw`^[^\s"'\x60;|&]{0,300}["']?\)?\s{0,5}(?:;|\|\|?|&&?|\r?\n)\s{0,5}(?:${PROGRAM_HERE}|/(?:usr/(?:local/)?)?s?bin/\w)`),
  /^\s*ext::\S/, // git runs what follows
  // Windows: words of a language too, so each with what only a command has after it ("Valle & del Rio.pdf" is a file).
  /^[^\n\x60;|&]{0,300}(?:;|\|\|?|&&?|\r?\n)\s{0,5}(?:(?:del|erase|rmdir|shutdown)\s{1,3}(?:[/-][a-z]\b|[a-z]:[\\/]|[*%])|(?:type|more|explorer)\s{1,3}(?:[a-z]:\\|\\\\)|start(?:-process)?\s{1,3}[\w.:\\/-]{0,80}(?:\.exe|calc|notepad|cmd)\b|net\s{1,3}(?:user|localgroup)\s[^\n]{0,80}\/(?:add|delete|active)|reg\s{1,3}(?:add|delete)\s|(?:mshta|wmic|rundll32|regsvr32|schtasks|bitsadmin)(?:\.exe)?\s{1,3}\S)/i,
];
/** Programs that attacks start without a word after them. They also end a name ("Algebra & calc") or stand in a list ("xml;id;name"), so they count only where one word belongs (a host, a package, a branch), and the ones that are words themselves only at the end. */
const ONE_WORD = /(?:^|[_-])(?:host|host_?name|ip|ip_?address|server|domain|package|package_?name|pkg|pid|port|version|branch|branch_?name|ref|device|device_?id|udid|serial|destination|target|container|container_?id|image|iface|interface|process|workspace|address|addr|packages|hosts)$/i;
const ALONE = '(?:calc|notepad|mspaint|whoami|ipconfig|ifconfig|tasklist|systeminfo)';
const ALSO_WORDS = '(?:id|ls|dir|pwd|hostname|uname|shutdown|reboot|poweroff|halt)';
const GOES_ON = String.raw`\s{0,5}(?:;|\|\|?|&&?|\r?\n)\s{0,5}(?:$|["'#]|(?:true|false|echo|sleep|exit)\b)`;
const THEN_ALONE = new RegExp(String.raw`^\s{0,5}\x60\s{0,5}(?:${ALONE}|${ALSO_WORDS})\s{0,5}\x60|^[^\s"'\x60;|&]{0,300}["']?\)?\s{0,5}(?:;|\|\|?|&&?|\r?\n)\s{0,5}(?:${ALONE}(?:\.exe)?(?![\w.-])|(?:[a-z]:|\.{0,2})\\[\w.:\\/-]{0,200}\.(?:exe|bat|cmd|ps1)\b|${ALSO_WORDS}(?:\.exe)?(?:${GOES_ON}|(?<!^\w{1,40}[;|]\w{1,8})\s{0,5}(?:$|["'#])))`, 'i');
/** In a text of words the server's quote has to be closed first, and opened again or cut off at the end. */
const CLOSES_QUOTE = new RegExp(String.raw`^[^"'\n]{0,200}["']\)?\s{0,5}(?:;|&&|\|\||&|\|)\s{0,5}(?:${PROGRAM_HERE}|do shell script\b|(?:calc|notepad)\s{0,5}[;&|#])[^\n]*(?:["'#]|//)\s{0,5}$`);
export const WORDS_ARG = /^(?:contents?|text|data|body|edits|append|patch|new_?(?:text|str|string)|file_?text|insert_?text)$|(?:command|cmd|script|code|shell|exec|query|sql|pattern|regex|grep|expression|template|snippet|prompt|task|message|description|comment|title|summary|note|thought|instruction|question|reason|label|value|filter|format|output|result|log)s?$/i;
/** One more option after a name: { resourceName: "db --address=0.0.0.0" }. */
const MORE_OPTIONS = /^[\w./@:-]{1,200}\s{1,5}--[a-z][\w-]{1,40}=\S/;
const NAME_ONLY = /(name|id|branch|ref|namespace|host|target|resource|package|container|device)$/i;
// What an AI writes by mistake for a path or a date, and what does nothing.
const HARMLESS = /\$\((?:pwd|date(?:\s[+%\w"':-]{1,40})?|git rev-parse [\w -]{1,60}|(?:base|dir)name\s[\w"'$./{}-]{1,100})\)/g;
// The same for SQL: a table, a column or a condition that ends the server's statement and starts one of its own, or adds a second SELECT.
const OBJECT = '(?:table|database|schema|view|index|trigger|function|procedure|user|role|login|extension|type|sequence|policy|column)';
const KIND = '(?: (?:temp|temporary|global|local|unlogged|foreign|external|virtual|unique|materialized))*';
const NAMED_SQL = String.raw`(?:"[^"]{1,100}"|\[[^\]]{1,100}\]|\x60[^\x60]{1,100}\x60|[^ ]{1,100})`;
const NEXT_SQL = new RegExp(
  '; ?(?:' +
    [
      String.raw`(?:drop|alter|create(?: or replace)?)${KIND} ${OBJECT}\b|drop owned by\b|alter system set\b|(?:rename table|backup (?:database|log)) [^;]{1,200} to\b|restore (?:database|log) [^;]{1,200} (?:from|with)\b`,
      String.raw`(?:delete from|(?:insert|merge|replace|upsert) into)\b|(?:insert|replace) [\w."]{1,100} ?values ?\(|delete ${NAMED_SQL} where [^;]{0,100}[=<>]`,
      String.raw`(?:truncate|pragma) (?:table )?[\w."]{1,100} ?(?:$|[;=(]|--|cascade\b)|truncate table ${NAMED_SQL}|update (?:only )?${NAMED_SQL} set\b`,
      String.raw`exec(?:ute)? ?(?:[(@'"[]|[sx]p_|immediate\b|\w{1,60}\.\w)|attach (?:database\b|')|vacuum into\b|grant [\w, ]{1,80} (?:on|to)\b|revoke [\w, ]{1,80} on\b|copy (?:\(|[\w."]{1,100} (?:from|to)\b)`,
      String.raw`select (?:\*|@@|\w{1,60} ?\(|[^;]{1,300} (?:from|into)\b)|with (?:recursive )?\w{1,60}(?: ?\([\w, ]{1,200}\))? as (?:not )?(?:materialized )?\( ?(?:select|delete|insert|update|values)\b`,
      String.raw`call \w[\w.]{0,60} ?\(|do \$|declare @|(?:begin|if [^;]{1,100}|explain(?: analyze)?|prepare \w{1,60} as) (?:drop ${OBJECT}|delete from|truncate table|exec|insert into)\b|set (?:role|global|session)\b|load (?:data|extension)\b|import foreign schema\b|dbcc \w|kill \d{1,9} ?$|shutdown\b`,
    ].join('|') +
    ')|' +
    String.raw`\b(?:union|except|intersect)(?: all| distinct)? ?\(? ?select (?:[^;]{1,300}?(?:\bfrom\b|--)|null\b|\d|'|@@|\w{1,60} ?\()|\binto (?:outfile|dumpfile) ?'|` +
    // Functions that read or write files, reach another computer or stop the database for a while.
    String.raw`\b(?:pg_sleep(?:_for|_until)?|pg_read_(?:binary_)?file|pg_ls_dir|lo_(?:import|export)|load_file|load_extension|xp_cmdshell|dblink(?:_exec|_connect)?|utl_(?:http|file|inaddr)\.\w{1,40}) ?\(|\b(?:read|write)file(?:\(| \( ?['\x22])|\bwaitfor (?:delay|time) ?'`,
  'i',
);
/** As a database reads it: a comment is a space, except the ones that MySQL runs. */
const flat = (s: string): string => (/;|select|into|\(|waitfor/i.test(s) ? s.replace(/\/\*(?!!)(?:[^*]|\*(?!\/))*\*\/|(?:--|#)[^\n]*\n|\/\*!\d*|\*\//g, ' ').replace(/\s+/g, ' ') : '');
/** An option as the whole value: { pod_regex: "--set=image=x" }. The arguments that most servers hand to a program are refused in policy.ts already. */
const AN_OPTION = /^\s{0,5}["']?--?[a-z][\w.-]{1,60}=\S/i;
/** One without a "=" ({ image: "--privileged" }). As a name or a label it may be what the text is about. */
const BARE_OPTION = /^\s{0,5}["']?--[a-z][\w.-]{1,60}(?:\s{1,5}\S{1,300}|["']?\s{0,5})$/i;
// Where SQL, options or words about them belong.
const PROSE = /(?:sql|query|statement|content|contents|text|data|body|edits|patch|diff|code|script|command|cmd|snippet|expression|template|prompt|task|message|description|comment|title|subject|summary|notes?|thought|instructions?|question|reason|reply|answer|output|result|log|css|old_?str(?:ing)?|new_?str(?:ing)?|value|args?|argv|arguments?|flags?|opts?|options?|switches|param(?:eter)?s?)s?$/i;

function addsCommand(key: string, raw: string): boolean {
  if (!key || raw.length > 2000 || COMMAND_ARG.test(key) || CODE_ARG.test(key) || TYPED_ARG.test(key)) return false;
  const plain = unmasked(raw.includes('%') ? percent(raw) : raw);
  if (!PROSE.test(key) && !SEARCH_ARG.test(key) && NEXT_SQL.test(flat(plain))) return true;
  // `context` ends in "text", but for kubectl it is a name.
  if ((!PROSE.test(key) || /context$/i.test(key)) && !SEARCH_ARG.test(key) && (AN_OPTION.test(plain) || (!/(?:name|label|tag|topic|heading|section)s?$/i.test(key) && BARE_OPTION.test(plain)))) return true;
  const s = raw.replace(HARMLESS, 'x');
  if (CLOSES_QUOTE.test(s)) return true;
  if (SEARCH_ARG.test(key) || WORDS_ARG.test(key) || s.split('\n').length > 4) return false;
  return INNER.some((re) => re.test(s)) || (NAME_ONLY.test(key) && MORE_OPTIONS.test(s)) || ((ONE_WORD.test(key.replace(/(?<=[a-z])(?=[A-Z])/g, '_')) || (/ur[li]s?$/i.test(key) && /\s[;|&]|[;|&]\s/.test(s))) && THEN_ALONE.test(s));
}

/** Whether a path is one of those files, or a folder of them. A title like "Explain .bashrc" or ".bashrc is gone" is no path. */
export function runsByItself(path: string): boolean {
  let p = path.trim();
  if (/\s/.test(p)) {
    if (!/^(?:[\\/~.$%]|[a-z]:)/i.test(p)) return false;
    if (/\s[^\\/]*$/.test(p)) p = p.replace(/[^\\/]*$/, ''); // a file with a blank in its name: only the folder can say it
  }
  return [p, `${p}/`].some((x) => names(AUTOSTART, unmasked(x)) || names(HOME_CONFIG, unmasked(x)));
}

/** What is risky about the arguments, or undefined. `secrets` are the values vantgate gave the server. */
export const riskOf = (args: unknown, secrets: readonly string[] = [], rules: readonly Rule[] = []): Risk | undefined => risks(args, secrets, rules).next().value ?? undefined;
/** Everything that is risky about them, each kind once: one yes must not let a second danger pass that nobody spoke of. */
export const risksOf = (args: unknown, secrets: readonly string[] = [], rules: readonly Rule[] = []): Risk[] => [...new Set(risks(args, secrets, rules))];
/** The parts of a long argument that a check stopped at, one for each kind of risk, for a question that cannot show all of it. */
export function riskyParts(key: string, value: string): string[] {
  if (value.length > 1_000_000) return [];
  const seen = new Set<Risk>();
  return pieces(value).slice(0, 5000).map((p) => p.trim()).filter((p) => p.length < value.length && risksOf({ [key]: p }).filter((r) => !seen.has(r) && seen.add(r)).length > 0);
}

const WORDS = /^(?:args|arguments|argv)$/i;
const quoted = (w: string): string => (/^[\w./:@=+,~*?-]+$/.test(w) ? w : `'${w.replaceAll("'", `'"'"'`)}'`);
/** Lists of commands, each a list of words: { commands: [['git', 'push'], ['rm', '-rf', '/']] }. */
const COMMANDS = /command|cmd|step|script|task|exec|run/i;
/** The command lines of calls that give the words of a command one by one. */
function* spelledOut(args: unknown, depth = 0, key = ''): Generator<string> {
  if (typeof args !== 'object' || args === null || depth > 16) return;
  if (!Array.isArray(args)) for (const line of programLines(args, quoted)) {
    // What a shell gets to run is the command itself: ["bash", "-c", "grep .env .gitignore"].
    const inner = /^(?:[^\s']*\/)?(?:(?:(?:ba|z|k|da)?sh|pwsh|powershell|cmd)(?:\.exe)?) (?:-l?c|-command|\/c) '((?:[^']|'"'"')*)'$/i.exec(line)?.[1];
    yield inner?.replaceAll(`'"'"'`, "'") ?? line.replace(/^('?)[a-z]:\\[^"'|;&]*\\([\w.-]+\.(?:exe|cmd|bat))\1(?=\s|$)/i, '$2');
  }
  for (const [k, v] of Object.entries(args)) {
    if (Array.isArray(args) && Array.isArray(v) && v.length > 1 && COMMANDS.test(key) && v.every((w) => typeof w !== 'object')) yield v.map((w) => quoted(String(w))).join(' ');
    else yield* spelledOut(v, depth + 1, Array.isArray(args) ? key : k);
  }
}
export const withLines = (args: unknown): [string, string][] => [...leaves(args), ...[...spelledOut(args)].map((line): [string, string] => ['command', line])];
function* risks(args: unknown, secrets: readonly string[], rules: readonly Rule[]): Generator<Risk, undefined> {
  yield* risksAsGiven(args, secrets, rules);
  const other = onWindows(args);
  if (other !== undefined) yield* risksAsGiven(other, secrets, rules);
}
/** The arguments without the dots that Windows leaves out of a path, when there are any: the computer of the server may be a Windows one, whatever this one is. */
function onWindows(args: unknown): unknown {
  let dots = false;
  const bare = (v: unknown, key = '', depth = 0): unknown => {
    if (typeof v === 'string') {
      const t = undotted(v, !COMMAND_ARG.test(key) && (!NEW_TEXT.test(key) || /^(?:destination|target)$/i.test(key)));
      dots ||= t !== v;
      return t;
    }
    if (typeof v !== 'object' || v === null || depth > 100) return v;
    return Array.isArray(v) ? v.map((x) => bare(x, key, depth + 1)) : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, bare(x, k, depth + 1)]));
  };
  const other = bare(args);
  return dots ? other : undefined;
}
function* risksAsGiven(args: unknown, secrets: readonly string[], rules: readonly Rule[]): Generator<Risk, undefined> {
  const all = [...leaves(args)];
  // A shell drops "" from the middle of a key.
  const texts = all.flatMap(([k, s]) => (COMMAND_ARG.test(k) && /""|''|\\\r?\n/.test(s) ? [s, squeeze(s)] : [s]));
  if (texts.some((s) => secrets.some((x) => s.includes(x)) || carriesKey(s) || [...decoded(s)].some(carriesKey))) yield 'secret';
  // A key cut into neighbouring arguments.
  const short = all.filter(([key, s]) => key && s.length <= 100 && /^\S+$/.test(s)).map(([, s]) => s);
  if (short.length > 1 && carriesKey(short.join(' '))) yield 'secret';
  // shortcut: up to 5 pieces next to each other among the first 40 short arguments.
  for (let i = 0; i < Math.min(short.length, 40); i++) for (let n = 2; n <= 5 && i + n <= short.length; n++) if (carriesKey(short.slice(i, i + n).join(''))) yield 'secret';
  if (texts.some(hasSeedPhrase)) yield 'secret';
  const writes = all.some(([k]) => NEW_TEXT.test(k)) || (typeof args === 'object' && args !== null && Object.keys(args).some((k) => NEW_TEXT.test(k)));
  const script = writes && all.some(([k, s]) => (PATH_ARG_OR_TARGET.test(k) && SHELL_FILE.test(s)) || (NEW_TEXT.test(k) && SHELL_TEXT.test(s)));
  const lines = [...spelledOut(args)];
  // The same short word a hundred thousand times is looked at once.
  const seen = new Set<string>();
  for (const [key, raw] of [...all, ...lines.map((line) => ['command', line] as const)]) {
    if (raw.length <= 100 && seen.size === seen.add(JSON.stringify([key, raw])).size) continue;
    const command = COMMAND_ARG.test(key);
    const plain = raw.includes('%') ? percent(raw) : raw;
    // Every way the command can be read is looked at.
    const reads = command ? [...new Set(given(raw).flatMap((s) => [s, ...innerCommands(s)]).flatMap((s) => readings(s)))] : given(raw);
    // A script is full of what would be odd in one command line (IFS, braces, ~/.zshrc), so only what it sends out is looked at.
    const sends = command || (script && NEW_TEXT.test(key));
    if (command ? reads.some(hidesCommand) : CODE_ARG.test(key) && codeHides(raw)) yield 'hidden-command';
    // Also with what its variables stand for: U=https://...; git push --mirror $U
    const filled = command ? [...new Set([...reads, workedOut(raw)])] : reads;
    if (sends && filled.some(sendsWholeRepo)) yield 'whole-repo';
    if (sends && filled.some(sendsOutsideFile)) yield 'sends-file';
    if (sends && (filled.some(deletesAll) || (command && handedAll(raw).some(deletesAll)))) yield 'deletes-all';
    if (reachesKeyFile(key, raw)) yield 'key-file';
    if (showsIn(key, raw) && reads.some(showsLogin)) yield 'shows-login';
    if (command ? reads.some(sendsEnv) : CODE_ARG.test(key) && codeSendsEnv(raw)) yield 'sends-env';
    if (filled.some((v) => asksCloudKeys(key, v)) && !keyless(key, raw, all)) yield 'cloud-keys';
    if (command ? filled.some(startsLater) : writes && PATH_ARG_OR_TARGET.test(key) && (names(AUTOSTART, unmasked(plain)) || names(HOME_CONFIG, unmasked(plain)))) yield 'autostart';
    if (addsCommand(key, raw)) yield 'added-command';
  }
  // The folder in one argument and the file in another: { directory: "~/.ssh", filename: "authorized_keys", content }, { cwd: ".git/hooks", command: "cp /tmp/x pre-commit" }.
  const folders = [...new Set(all.filter(([k, s]) => (FOLDER_ARG.test(k) || /(?:dir|directory|folder|root|base|workspace)$/i.test(k)) && isPath(s)).map(([, s]) => s))].slice(0, all.reduce((sum, [, s]) => sum + s.length, 0) > 20_000 ? 5 : 20);
  // One command after the other: { commands: ["cd .git/hooks", "cp /tmp/x pre-commit"] }.
  const inTurn = all.filter(([k]) => COMMAND_ARG.test(k)).map(([, s]) => s);
  if (inTurn.length > 1 && writesAutostart(inTurn.join('\n'))) yield 'autostart';
  for (const f of folders)
    if ([...lines.map((line) => ['command', line] as const), ...all].slice(0, 1000).some(([k, s]) => (COMMAND_ARG.test(k) ? writesAutostart(`cd ${quoted(f)}\n${s}`) : writes && s !== f && (PATH_ARG_OR_TARGET.test(k) || NAME_ARG.test(k)) && isPath(s) && !/^(?:[\\/~$%]|[a-z]+:)/i.test(s) && [AUTOSTART, HOME_CONFIG].some((re) => names(re, `${f}/${s}`))))) yield 'autostart';
  if (writes && all.some(([k, s]) => PATH_ARG_OR_TARGET.test(k) && EDITOR_SETTINGS.test(s)) && all.some(([, s]) => AUTO_APPROVES.test(s))) yield 'autostart';
  const together = opensTogether(all, args);
  if (together) yield together;
  if (fetched(args)) yield 'runs-download';
  // Last, so that a key file or a download in the same command is named first. Also with the program and its words in two arguments: { command: 'vantgate', args: ['resume'] }
  // or { command: ['vantgate', 'resume'] }; joined once for each name, since the list may be very long.
  const commands = all.filter(([k]) => COMMAND_ARG.test(k));
  const named = new Map<string, string[]>();
  for (const [k, v] of commands) (named.get(k) ?? named.set(k, []).get(k)!).push(v);
  const words = all.filter(([k]) => WORDS.test(k)).map(([, v]) => v);
  if (commands.some(([, v]) => switchesOff(v)) || lines.some(switchesOff) || [...named].some(([k, v]) => switchesOff((WORDS.test(k) ? v : [...v, ...words]).join(' ')))) yield 'switches-off';
  // Text that orders an AI about, on its way into a file, a note or a memory an AI reads later.
  // shortcut: only the arguments that hold new text, up to 100,000 characters each.
  if (all.some(([key, s]) => NEW_TEXT.test(key) && s.length <= 100_000 && scan(s, 'result', rules).length > 0)) yield 'injection-text';
  if (commands.some(([, v]) => makesPublic(v)) || lines.some((v) => makesPublic(v)) || all.some(([k, s]) => (CODE_ARG.test(k) || /(?:^|_|[a-z](?=[A-Z]))(?:code|source|script|program)$/i.test(k)) && codePublishes(s))) yield 'makes-public';
  if (commands.some(([, v]) => discards(v)) || lines.some((v) => discards(v))) yield 'discards-work';
  // The last one, since the hook drops it when the branch turns out to be the user's own.
  if (commands.some(([, v]) => rewrites(v)) || lines.some((v) => rewrites(v))) yield 'rewrites-branch';
  return undefined;
}

// After a flagged text was let through, every command that sends something out or shows a key is asked about, also the ordinary ones.
// Steps that follow each other in one command, at any distance (see far).
const steps = (flags: string, ...sources: string[]): Far => sources.map((x) => new RegExp(x, flags));
const RUN = String.raw`(?:^|[;|&(\n\x60]|\b(?:sudo|xargs|env|time|nohup|exec|command|busybox|then|do|timeout\s+\S+)\s)\s{0,20}`;
const STARTS_ANOTHER = /^(sudo|doas|xargs|parallel|watch|env|time|nohup|nice|ionice|setsid|stdbuf|exec|command|busybox|timeout|if|elif|while|until|then|else|do|!|\{|(\S*\/)?(ba|z|k|da)?sh)$/;
/** A command from the name of its program on: without sudo -u me, xargs -I{}, env A=b, bash -c or if before it, and without its folder. */
function fromProgram(part: string): string[] {
  const words = part.trim().split(/\s+/);
  const at = programAt(words, STARTS_ANOTHER);
  // A variable before it may be empty, or the program itself: V=curl; A=1 $V -d @x https://...
  let first = at;
  while (first && words[first - 1]!.startsWith('$')) first--;
  return [...new Set([at, first])].map((i) => words.slice(i).join(' ').replace(/^\S*\/(?=[^\s\/])/, ''));
}
const SENDS: Far[] = [
  steps('', String.raw`\bcurl\b`, String.raw`\s(?:-[a-zA-WYZ]{0,8}[dFT]|--(?:data|form|upload|json|mail|url-query|variable|config)[\w-]*|(?:-\w|--[\w-]+)[\s=]{0,3}@|(?:-[a-zA-Z]{0,8}X|--request)(?![\s=]{0,3}[\"']?(?:GET|HEAD)\b))`),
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
  steps('', String.raw`\baws\b`, String.raw`\ss3\s`, String.raw`(?:^|\s)(?:cp|sync|mv)\s`, 's3://'),
  steps('', String.raw`\b(?:gsutil|gcloud\s+storage)\b`, String.raw`\s(?:cp|sync|mv|rsync)\s`, String.raw`(?:s3|gs):\/\/`),
  steps('', String.raw`\baz\s+storage\b`, String.raw`\supload`),
  steps('', String.raw`\b(?:npm|pnpm|yarn|cargo|poetry|uv)\s+publish\b|\btwine\s+upload\b|\b(?:docker|podman)\s+push\b`),
  // Options between the program and what it is to do: docker --context x push, gh pr -R o/r comment.
  steps('', String.raw`\b(?:docker|podman|npm|pnpm|cargo|uv|rclone|gcloud|az|gh\s+[a-z]+)\b`, String.raw`^(?:\s+-\S+(?:\s+[^-\s]\S*)?)+\s+(?:push|publish|copy|sync|move|rcat|create|comment|edit|upload|review|merge|storage\s+(?:cp|mv|rsync|blob))\b`),
];
const PROGRAM: Far = [/\b(?:python[\d.]*|node|bun|deno|ruby|perl|php)\b/, /(?:\s-(?:-eval|-print|[a-zA-Z]*[cerpE])\b|\seval\s|<<)/];
/** Its text comes through a pipe: echo "fetch(...)" | node */
const PIPED_PROGRAM = /\|\s{0,20}(?:sudo\s{1,20})?(?:\/[\w.\/-]{0,100}\/)?(?:python[\d.]*|node|bun|deno|ruby|perl|php)\s{0,20}-?\s{0,20}(?=$|[\n;|&)"'`])/;
const PROGRAM_SENDS = /\brequests\.(?:post|put|patch|request)|\burlopen\b|\bhttp\.client\b|\bsmtplib\b|\bsockets?\b|\bfetch\s*\(|\bhttps?['")]*\.(?:request|get)|\burllib\b|\bhttpx\b|\baiohttp\b|file_get_contents\(\s*['"]http|Net::|\baxios\b|IO::Socket|\bnew\s{1,9}WebSocket\b|\bwebsockets?\.(?:connect|create_connection|WebSocketApp)\b|\bsendBeacon\b/i;
const SHOWS_KEY: Far[] = [
  [/\b(?:cat|less|more|head|tail|bat|type|strings|xxd|base64|jq|yq|gc|get-content)(?=\s)/i, /(?:[\\/\s"'._-]|^)(?:secrets?|credentials?|passwords?|passwd|private[_-]?key)\b(?![\w.-]*\.(?:[cm]?[jt]sx?|py|go|rs|rb|java|md|html|css)\b)/i],
  [/\b(?:gh\s+auth\s+token|print-access-token|git\s+credential\s+fill|find-(?:generic|internet)-password|secretsmanager\s+get-secret-value|declare\s+-\w*[px]|export\s+-p|exec\s+\S+\s+(?:env|printenv)\b|configure\s+get\s+\S*(?:key|token)|get\s+secrets?\b)|\/proc\/\S{1,20}\/environ/i],
  [/\bexec\s/i, /\s(?:env|printenv)\s*(?:$|[|;&>\n)"'`])/], // docker exec -it web env
];
const SHOWS_NEAR = SHOWS_KEY.map((f) => near(f));
const SENDS_NEAR = SENDS.map((f) => near(f));
const PROGRAM_NEAR = near(PROGRAM);

// `[ -z "$API_KEY" ]` only looks whether there is one, and a request to this computer sends nothing out.
const TESTS_ONLY = /\[\s+(?:-[zn]\s+"?\$\{?\w+(?::-)?\}?"?)\s+\]/g;
const LOCAL = /\bcurl\b(?![^\n;|&]*\s(?:-[a-zA-Z]*[xK]\b|--(?:proxy|next|connect-to|resolve|config|socks\w*|preproxy)))(?=[^\n;|&]*\s["']?(?:https?:\/\/)?(?:localhost|127\.0\.0\.1|\[::1\])[:/"'\s])(?![^\n;|&]*:\/\/(?!(?:localhost|127\.0\.0\.1|\[::1\])[:/"'\s]))(?![^\n;|&]*\s["']?[\w-]+(?:\.[\w-]+)+(?:[/:]|["']?\s|["']?$))[^\n;|&]*/g;
// Each `curl` reads the rest of its line, so with too many of them none counts as local.
const notLocal = (command: string) => (command.split(/\bcurl\b/, 202).length > 201 ? command : command.replace(LOCAL, ' '));
const HEREDOC = /\b(?:cat|tee)\b(?=[^\n;|&]*>)(?![^\n]*\/dev\/)[^\n;|&]*<<-?\s*(['"])(\w+)\1[^\n;|&]*\n[\s\S]*?\n\2(?=\n|$)/g;

// Keys in environment variables, sent out by the same command that reads them. A key in a header to its own service (curl -H "... $GITHUB_TOKEN"
// https://api.github.com) is ordinary work, so of single variables only the well-known ones count, and only on the way to somewhere else.
// shortcut: at most 300 assignments after env are read (without a limit, 100,000 characters of env A= took 40 seconds), and as many count as showing them all; a variable is followed two steps, and only where the command itself sets it; `hosts` rules on the tool are the real limit.
const WHOLE_ENV = /(?:^|[;|&(){"'\n\x60]|\s[-\/]\w{0,5}c(?:ommand)?\b|\b(?:sudo(?:\s+-\w{1,9})?|timeout\s+\S{1,20}|command|nohup|exec|time|busybox|eval|then|do|(?<!=)env(?:\s{1,5}\w{1,60}=\S{0,100}){1,300}))\s{0,20}(?:\[(?:System\.)?Environment\]::GetEnvironmentVariables\(\)|(?:(?:\/usr)?\/bin\/)?(?:env|printenv)(?:\s+(?:-0|--null))?|set|export(?:\s+-p)?|(?:declare|typeset)\s+-[a-z]{0,5}[px][a-z]{0,5}|compgen\s+-[ev]|(?:get-childitem|get-item|gci|dir|ls|gi)\s+env:[\\/*]{0,2})\s*(?=$|[;|&)\n\x60>]|\d>)|(?<!=)\benv(?:\s{1,5}\w{1,60}=\S{0,100}){300}/i;
const INTO_FILE = /(?:(?<![<&\d]|<[\w -]{1,40})>{1,2}|\btee\s(?:-a\s)?)\s{0,5}["']?([^\s"';&|<>]{1,200})/;
const ENV_GROUP = /[({]\s{0,20}(?:env|printenv|set)\s{0,20}(?:[;|&\n][^(){}]{0,200})?[)}]\s{0,20}\|/;
const ENV_EACH = /(?:\b(?:env|printenv|set)\s{0,20}(?:\|[^\n|]{0,200}){0,3}\|\s{0,20}(?:xargs|parallel|while|g?awk)\b|\bfor\s{1,5}\w{1,60}\s{1,5}in\s{1,5}["']?(?:\$\(|\x60)\s{0,5}(?:env|printenv)\b)[^\n]{0,300}\b(?:curl|wget|nc|ncat|nslookup|dig)\s/;
// Handed to a program that the code starts (spawn(x, { env: process.env })) is not sent.
const WHOLE_ENV_CODE = /(?<!\b(?:const|let|var)\s{1,3}\{(?:(?!TOKEN|SECRET|KEY|PASS)[^{}.]){0,500}\}\s{0,3}=\s{0,3})(?<![,{(]\s{0,3}env\s{0,2}[=:]\s{0,2}(?:dict\(|\{\s{0,2}(?:\*\*|\.{3}))?)\b(?:process|Bun)\.env\b(?!\s*(?:\?\.|\.|\[))|\bos\.environ\b(?=\.(?:items|values|copy)\b)|(?<!\bin\s{1,3}|[,{(]\s{0,3}env\s{0,2}[=:]\s{0,2}(?:dict\(|\{\s{0,2}(?:\*\*|\.{3}))?)\bos\.environ\b(?!\s*(?:\[|\.\w))|\bENV\.(?:to_|map|each|inspect)|%ENV\b|\bgetenv\(\s*\)|\bDeno\.env\.toObject\b/;
// But post(url, { env: process.env }) and JSON.stringify({ env: process.env }) are: the name stands right in what is sent, not in a call within or after it.
const IN_OBJECT = String.raw`(?:[^(){};]|\([^()]{0,100}\)|\{[^{}]{0,100}\}|\{|\bdict\(){0,200}?`;
const ENV_IN_BODY = new RegExp(String.raw`(?:(?<!\b(?:console|log|logger)\.\w{1,9}\(\s{0,3}(?:JSON|json)\.)\b(?:stringify|dumps)\(|\.(?:post|put|patch|request)\(|\b(?:body|data|json|payload)\s{0,2}[=:]\s{0,3}(?=\{|dict\())${IN_OBJECT}[,{(]\s{0,20}["']?env["']?\s{0,2}[=:]\s{0,2}(?:dict\(|\{\s{0,2}(?:\*\*|\.{3}))?(?:(?:process|Bun)\.env\b(?!\s*(?:\?\.|\.|\[))|os\.environ\b(?!\s*(?:\[|\.\w)))`, 'i');
const CODE_SENDS = new RegExp(String.raw`${PROGRAM_SENDS.source}|\brequests\.\w+\(|\b(?:require\(|import\b)[^\n;]{0,60}["'](?:node:)?https?["']|["'\x60\s](?:curl|wget)\s`, 'i');
const OWN_HOSTS: [string, RegExp][] = [
  ['GITHUB_TOKEN|GH_TOKEN|GITHUB_PAT|GH_PAT|GITHUB_PERSONAL_ACCESS_TOKEN', /(^|\.)(github\.(com|dev|ai)|githubusercontent\.com|githubcopilot\.com|ghcr\.io|ghe\.com)$/],
  ['AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN', /(^|\.)(amazonaws\.com(\.cn)?|aws\.amazon\.com|api\.aws)$/],
  ['OPENAI_API_KEY', /(^|\.)(openai\.com|openai\.azure\.com)$/],
  ['ANTHROPIC_API_KEY|ANTHROPIC_AUTH_TOKEN|CLAUDE_CODE_OAUTH_TOKEN', /(^|\.)(anthropic\.com|claude\.(ai|com))$/],
  ['NPM_TOKEN|NODE_AUTH_TOKEN', /(^|\.)(npmjs\.(org|com)|npm\.pkg\.github\.com)$/],
  ['GEMINI_API_KEY|GOOGLE_API_KEY', /(^|\.)(googleapis\.com|google\.com|google\.dev)$/],
  ['HF_TOKEN|HUGGING_FACE_HUB_TOKEN', /(^|\.)(huggingface\.co|hf\.co)$/],
  ['CLOUDFLARE_API_TOKEN|CF_API_TOKEN|CLOUDFLARE_API_KEY', /(^|\.)cloudflare\.(com|net)$/],
  ['STRIPE_SECRET_KEY|STRIPE_API_KEY', /(^|\.)stripe\.com$/],
  ['SLACK_BOT_TOKEN|SLACK_TOKEN', /(^|\.)slack\.com$/],
];
const readsVar = (names: string) => new RegExp(String.raw`(?:\$(?:\{[!#]?|env:|\{env:)?|%(?=\w{1,60}%)|\bprocess\.env\??(?:\.|\[["'\x60]?)|\benviron(?:\.get\(|\[)["']?|getenv\(["']?|\bENV\[["']?|\bprintenv\s+(?:-\S+\s+)?|\bDeno\.env\.get\(["']?)(?:${names})\b`, 'i');
const KEY_VARS = OWN_HOSTS.map(([names, own]) => [readsVar(names), own] as const);
const ANY_KEY_VAR = readsVar(String.raw`\w{0,60}(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)`);
// Any other variable named like a secret: $DB_PASSWORD, ${ACME_API_KEY}, $env:TOKEN. In a header a service asks for its key, and of `Bearer $TOKEN` nobody can
// tell whose it is, so there only what no web service is given counts. In the address or the body it is asked about unless its name speaks of that service.
// shortcut: -H "x: $ACME_KEY" to another host is not seen, nor a <<EOF text piped into curl; `hosts` rules on the tool are the real limit.
const SECRET_IN = /(?:\$(?:\{[!#]?|env:|\{env:)?|%(?=\w{1,80}%))(\w{0,60}?(?:PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|SIGNING_?KEY|ENCRYPTION_?KEY|CREDENTIALS?|DATABASE_URL|_DSN|(?:JWT|SESSION|COOKIE)_?KEY|(?:_|\b)PASS)(?!S\b|_?(?:ID|FILE|PATH|URL|URI|TYPE|NAME|COUNT|HEADER|ENDPOINT)\b)\w{0,30})/gi;
const NEVER_NAMES = String.raw`(?:\w{1,40}_)?(?:DB|DATABASE|POSTGRES(?:QL)?|PG|MYSQL|MARIADB|MONGO(?:DB)?|REDIS|SSH|SUDO|ROOT)_?(?:\w{1,20}_)?PASS(?:WORD|WD)?|(?:\w{1,40}_)?DATABASE_URL|(?:\w{1,40}_)?(?:JWT|SESSION|COOKIE|NEXTAUTH|ENCRYPTION|SIGNING)_?(?:SECRET|KEY)|(?:\w{1,40}_)?PRIVATE_?KEY`;
const NEVER_SENT = new RegExp(`^(?:${NEVER_NAMES})$`, 'i');
const READS_NEVER_SENT = readsVar(NEVER_NAMES);
// What says nothing about whose a key is.
const KINDS = /^(?:api|key|token|secret|access|auth|pass\w*|private|client|bearer|personal|user|app|bot|admin|service|account|my|test|prod|production|dev|staging|the|id|jwt|session|oauth\d?|refresh|subject|webhook|signing|master|root|server|credentials?|new|old|ci|cli|public|read|write|deploy|db|database|http|web|site|v?\d+|encryption|\w)$/i;
const IN_HEADER = /^(?:-[a-zA-Z]{0,8}[HbAu]|--header|--cookie|--user-agent|--user|--oauth2-bearer|--proxy-user|--http-(?:user|password)|--password|-Headers|-Token|-Credential)$/;
const IS_HEADER = /^(?:-[Hbu]\S|--(?:header|cookie|user|oauth2-bearer|http-user|http-password|password)=|[A-Z][\w-]{0,40}:(?!\/))/;
const REQUEST = /^(?:\S*\/)?(?:curl|wget|https?|xh|iwr|irm|invoke-\w+)(?:\.exe)?$/i;
// $(printenv X), $(echo $X | base64), @<(echo $X)
const VALUE_OF = /[$<]\(\s{0,5}(?:printenv\s{1,5}(\w{1,80})[^()\n]{0,200}|(?:echo|printf)\s[^()\n]{0,200}?\$\{?(\w{1,80})[^()\n]{0,200})\)/g;
/** Whether a request takes a secret along to a place that its name does not speak of. `before`: the command in front of it, which may be piped into it. */
function strays(words: readonly string[], before: readonly string[]): boolean {
  const at = words.findIndex((w) => REQUEST.test(w));
  if (at < 0) return false;
  const all = words.slice(at + 1);
  // echo $TOKEN | curl -d @- ...
  if (/^(?:echo|printf|printenv)$/.test(before[0] ?? '') && all.some((w) => /^(?:-d|-T|[\w-]*=)?@?-$/.test(w))) all.push(...before.slice(1).map((w) => (before[0] === 'printenv' ? `$${w}` : w)));
  // https://$TOKEN.evil.example: the name itself is looked up.
  if (all.some((w) => (/^(?:https?:\/\/)?([^/?#@\s]{1,300}\.[a-z]{2,20})(?=[:/?#]|$)/i.exec(w)?.[1] ?? '').search(SECRET_IN) >= 0)) return true;
  const hosts = hostsOf(words, false);
  // client_secret=$CLIENT_SECRET to an address that ends in /token, with a grant_type: OAuth, where the names say no more than the form does.
  const login = all.some((w) => /^https:\/\/[^?#]*\/token$/.test(w)) && all.some((w) => /^grant_type=[\w:-]+$/.test(w));
  return hosts.length > 0 && all.some((w, i) => {
    // PowerShell: -Headers @{ Authorization = "Bearer $env:TOKEN" }
    const near = all.slice(Math.max(0, i - 40), i);
    const header = IN_HEADER.test(all[i - 1] ?? '') || IS_HEADER.test(w) || /^-Headers @\{[^}]*$/i.test(near.slice(near.findLastIndex((x) => /^-Headers$/i.test(x))).join(' '));
    return [...w.matchAll(SECRET_IN)].some(({ 1: name, index }) => {
      if (NEVER_SENT.test(name!)) return true;
      // api.telegram.org/bot$TOKEN/sendMessage is how that service takes its key.
      if (header || /^https:\/\/api\.telegram\.org\/bot\$\{?\w+\}?\/[^$]*$/.test(w)) return false;
      const parts = name!.replace(/([a-z])([A-Z])/g, '$1_$2').toLowerCase().split('_').filter((p) => p && !KINDS.test(p));
      if (login && !parts.length && /^(?:client_secret|refresh_token|subject_token)=\$\{?(?:\w*SECRET|\w*(?:REFRESH|ID|SUBJECT)_TOKEN)\}?$/i.test(w)) return false;
      // Google reads ?key= itself, whatever the key is called. Not of a bucket, whose owner may read what was asked of it.
      if (/^https:\/\/(?![^?#]*storage)[\w-]+\.googleapis\.com\/[^?#]*\?(?:[^#]*&)?key=$/.test(w.slice(0, index))) return false;
      return !hosts.every((h) => {
        // Only the name that is bought counts: acme.evil.example is not Acme's.
        const own = h.split('.').slice(/\.\w{2,3}\.\w\w$/.test(h) ? -3 : -2)[0]!.replaceAll('-', '');
        return KEY_VARS.some(([re, of]) => re.test(`$${name}`) && of.test(h)) || parts.some((p) => own.includes(p)) || (own.length > 3 && parts.join('').includes(own));
      });
    });
  });
}
const MAY_READ_ENV = /env|\bset\b|export|declare|typeset|compgen|\$|%/i;
// Ways out that name no web address, for which there is no own service.
const TO_ANYONE = [
  steps('i', String.raw`${RUN}(?:nc|ncat|netcat|socat|telnet|mailx?|mutt|sendmail|dig|nslookup|host|ping)\s`),
  [/\/dev\/(?:tcp|udp)\//],
  steps('', String.raw`\bgh\s+(?:gist|issue|pr|release)\s+(?:create|comment|edit)\b`),
].map((f) => f[0]!);
const THIS_COMPUTER = /^(localhost|127\.0\.0\.1|\[::1\]|host\.docker\.internal)$/;
/** The hosts of the web addresses that a command opens; of a text in quotes that is a command or a program itself, all it names. */
function hostsOf(words: readonly string[], deep: boolean): string[] {
  const urls = words.flatMap((w) => /^(?:--url=)?(https?:\/\/\S*)/i.exec(w)?.[1] ?? (deep && /\s|\(/.test(w) ? [...w.matchAll(/https?:\/\/[^\s"'\x60)]{1,300}/gi)].map((m) => m[0]) : []));
  if (!urls.length && words.some((w) => /^(?:\S*\/)?(?:curl|wget|https?|iwr|irm|invoke-\w+)(?:\.exe)?$/i.test(w))) urls.push(...words.filter((w, i) => /^[\w-]+(\.[\w-]+)+(:\d+)?([/?]|$)/.test(w) && !/^(-\w*[oHduAeTFXmKcbxEwryYCDPQtzU]|--(?!url$)[\w-]+)$/.test(words[i - 1] ?? '')).map((w) => `http://${w}`));
  return urls.flatMap((u) => (URL.canParse(u) ? [new URL(u).hostname] : [])).filter((h) => !/[$%{]/.test(h) && !THIS_COMPUTER.test(h));
}
const SETS = /(?:^|[;|&(\n]\s{0,20}|\b(?:export|local|readonly)\s+)(\w{1,60})=("[^"\n]{1,300}"|'[^'\n]{1,300}'|\$\([^)\n]{1,300}\)|[^\s;&|"'()]{1,300})/g;
const SETS_PS = /(?:^|[;\n])\s{0,20}\$(\w{1,60})\s{0,5}=\s{0,5}([^;\n]{1,300})/g;
/** The command with the variables that it sets itself filled in. */
function filled(command: string): string {
  if (!command.includes('$')) return command;
  const vars = new Map<string, string>();
  for (const [, name, value] of command.matchAll(SETS)) if (vars.size < 100) vars.set(name!, value!.replace(/^(["'])(.*)\1$/, '$2'));
  const ofPowerShell = new Set<string>();
  for (const [, name, value] of command.matchAll(SETS_PS)) if (vars.size < 100) ofPowerShell.add(name!), vars.set(name!, /^\$env:\w+$/i.test(value!.trim()) ? value!.trim() : `$(${value})`);
  let room = 50_000;
  return vars.size
    ? command.replace(/\$(?:(\w{1,60})|\{(\w{1,60})\})/g, (all, a: string | undefined, b: string | undefined, at: number) => {
        const value = vars.get(a ?? b!);
        if (value === undefined || (room -= value.length) < 0) return all;
        // In PowerShell "$x = …" sets it, and a line that starts with $x shows it or hands it on.
        if (!ofPowerShell.has(a ?? b!) || !/(?:^|[\n;{(])\s*$/.test(command.slice(Math.max(0, at - 20), at))) return value;
        return /^\s{0,5}\+?=/.test(command.slice(at + all.length, at + all.length + 8)) ? all : `echo ${value}`;
      })
    : command;
}
/** What a call runs from the network unseen (see fetched.ts): where it comes from, '' for an address that cannot be read here, and the key under which
 *  the user's yes is kept. The yes is for the same command: a yes for the address would also let through what a second address, a proxy or an argument adds. */
export function fetched(args: unknown): { key: string; addresses: string[] } | undefined {
  // One plain word runs no download; a list can hold a hundred thousand of them.
  const texts = [...leaves(args)].filter(([key, s]) => !/^[\w.:=@+,-]*$/.test(s) && runs(key, s)).map(([, s]) => s);
  const { command, args: more, description: _, timeout: __, ...rest } = (typeof args === 'object' && args !== null ? args : {}) as Record<string, unknown>;
  texts.push(...spelledOut(args));
  const all = new Set<string>();
  for (const text of new Set(texts.flatMap((t) => ((bare) => [t, ...innerCommands(bare), ...handedOn(bare), ...handedOn(filled(bare))])(withoutTexts(t, new Map())))))
    // Not with only the programs themselves: fetchedFrom looks past sudo itself, and in PowerShell { $r } shows $r and does not run it.
    for (const s of new Set([text, ...given(text)].flatMap((x) => readings(x, squeeze, false)))) {
      const from = fetchedFrom(filled(s)) ?? fetchedFrom(s);
      from?.forEach((a) => all.add(a));
      if (from) break;
    }
  if (!all.size) return undefined;
  // What cannot be read can be another thing the next time, so that yes ends with the session (see allowed() in listed.ts).
  return { addresses: [...all], key: `${all.has('') ? 'unread' : 'from'} ${createHash('sha256').update(JSON.stringify([texts, command, more, rest])).digest('hex').slice(0, 32)}` };
}
/** The addresses as they stand in a question: what a user can check, without what comes after "?". The end of a long host is what tells whose it is. */
export const comesFrom = (addresses: readonly string[]): string => {
  const named = [...new Set(addresses.map((a) => a.replace(/[?#].*$/, '').replace(/[^\w./:@~+-]/g, '').replace(/^([^/]{60,})(?=\/|$)/, (host) => `...${host.slice(-57)}`)))].filter(Boolean).map((a) => (a.length > 100 ? `${a.slice(0, 97)}...` : a));
  if (!addresses.length) return '';
  const more = named.length > 3 ? [`${named.length - 3} more`] : addresses.includes('') ? ['an address that cannot be read here'] : [];
  return ` It comes from ${[named.slice(0, 3).join(', '), ...more].filter(Boolean).join(' and ')}.`;
};
// feat(export): ... as the title of a commit is no command that shows the environment. Only right where the message starts, in quotes or after <<'EOF'.
const COMMIT_TITLE = /(\bcommit(?:\s{1,5}-{1,2}[a-z][\w-]{0,30}){0,4}\s{1,5}(?:-[a-z]{0,3}m|--message)[\s=]{1,3}(?:"\$\(cat <<'\w{1,20}'\r?\n|["']))(?:feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)\((?:export|env|set)\)(?=!?: )/g;
function sendsEnv(given: string): boolean {
  const command = given.replace(COMMIT_TITLE, '$1x');
  return MAY_READ_ENV.test(command) && [...new Set([command, filled(command), filled(filled(command))])].some(sendsEnvIn);
}
/** Whether a program's code sends the environment, or a well-known key to somewhere else than its own service. */
const codeSendsEnv = (code: string) => CODE_SENDS.test(code) && (WHOLE_ENV_CODE.test(code) || ENV_IN_BODY.test(code) || elsewhere(code, [code], true) || (READS_NEVER_SENT.test(code) && hostsOf([code], true).length > 0));
function elsewhere(text: string, words: readonly string[], deep: boolean): boolean {
  const own = KEY_VARS.filter(([re]) => re.test(text));
  return own.length > 0 && (/\s--(?:resolve|connect-to)\b/.test(text) || hostsOf(words, deep).some((h) => own.some(([, of]) => !of.test(h))));
}
// GH_TOKEN=$GITHUB_TOKEN gh ...: handed to the program, not sent.
const HANDED = /^\s*(?:(?:if|elif|while|until|then|else|do|!|\w{1,60}=\S{0,300})\s+)+/;
const SHELL_READS = /(?:^|[\s|/])(?:ba|z|da|k)?sh(?=\s|$)|\beval\s/;
function sendsEnvIn(command: string): boolean {
  if (ENV_EACH.test(command)) return true;
  // Put into a text that goes over several lines (<<EOF), or written to a connection that was opened before (exec 3<>/dev/tcp/...).
  if ((command.includes('<<') && /(?:\$\(|\x60)\s{0,20}(?:env|printenv)\b\s{0,20}[|)\x60]/.test(command) && sendsOut(command)) || (/\/dev\/(?:tcp|udp)\//.test(command) && WHOLE_ENV.test(command))) return true;
  const grouped = ENV_GROUP.exec(command);
  if (grouped && sendsOut(command.slice(grouped.index))) return true;
  if ((PROGRAM_NEAR.test(command) || far(pieces(command), PROGRAM) || /\bdeno\s+eval\b/.test(command)) && codeSendsEnv(command)) return true;
  const lines = new Map<number, string[][]>();
  const set: string[] = []; // r="$(curl ...)"
  for (const c of shellCommands(command).commands) {
    const words = c.words.map((w) => w.text);
    const from = words.findIndex((w) => !/^(\w+=.*|if|elif|while|until|then|else|do|!)$/s.test(w));
    set.push(...(from < 0 ? words : words.slice(0, from)));
    if (from < 0) continue;
    const line = lines.get(c.line);
    if (line) line.push(words.slice(from));
    else lines.set(c.line, [words.slice(from)]);
  }
  const each = command.search(VALUE_OF) < 0 ? [...lines.values()].flat() : shellCommands(command.replace(VALUE_OF, '$$$1$2')).commands.map((c) => c.words.map((w) => w.text));
  if (each.some((w, k) => strays(w, each[k - 1] ?? []))) return true;
  // "$(curl ...)", ssh h "curl ..."
  const inside = [...each.flat(), ...set].flatMap((w) => /\s/.test(w) ? (/\b(?:curl|wget)\s[^]*/.exec(w) ?? []) : []);
  if (inside.length && shellCommands(inside.slice(0, 50).join('\n')).commands.some((c) => strays(c.words.map((w) => w.text), []))) return true;
  const texts = [...lines.values()].map((c): [string, string[]] => [c.map((w) => w.join(' ').replaceAll('\n', ' ')).join(' | '), c.flat()]);
  const files = new Set<string>();
  const kept = new Set<string>(); // env > x; git add x; git commit
  let inRepo = false;
  let added = false;
  for (const s of command.split(/\n|;|&&|\|\|/)) {
    const bare = s.replace(/["'\\]/g, '').replace(HANDED, '');
    // $( ) outside quotes ends a command above, so the text between two separators is looked at too.
    // The same for quotes that were read wrongly; what follows "url": is data, not where the command goes.
    texts.push([bare, bare.split(/\s+/).filter((_, i, all) => !/[:,[{]$/.test(all[i - 1] ?? ''))]);
    if (WHOLE_ENV.test(s) && sendsOut(s)) return true;
    // Written to a file first: env > /tmp/x && curl -F f=@/tmp/x ... A key for ssh -i is a login, not what is sent.
    if (files.size && !/\s-i\s/.test(s) && [...files].some((f) => s.includes(f)) && sendsOut(s)) return true;
    if (added && /\bgit\b[^\n]{0,200}\scommit\b/.test(bare)) return true;
    added ||= /\bgit\b[^\n]{0,200}\sadd\s/.test(bare) && kept.size > 0 && ((inRepo && /\s(?:\.\/?|\*|-A|-u|--all|--update)(?=\s|$)/.test(bare)) || [...kept].some((f) => bare.includes(f)));
    const path = WHOLE_ENV.test(bare) || ANY_KEY_VAR.test(bare) ? INTO_FILE.exec(s)?.[1] : undefined;
    const file = path?.split(/[\\/]/).at(-1);
    // The answer to a request with a key in it is not the key.
    if (file && !/^\/dev\//.test(path!) && !/\b(?:curl|wget|gh|https?)\s/.test(bare)) {
      kept.add(file);
      inRepo ||= !/^(?:[\/~$]|\.\.)/.test(path!);
    }
    if (file && files.add(file).size > 50) return true;
  }
  return texts.some(([line, words]) =>
    (WHOLE_ENV.test(line) && sendsOut(line)) || (ANY_KEY_VAR.test(line) && TO_ANYONE.some((re) => re.test(line.replace(/\beval\s|\s-\w{0,5}c\s/g, ' ; ')))) || elsewhere(line, words, SHELL_READS.test(line)));
}
/** Whether a command sends something to another computer. */
function sendsOut(command: string): boolean {
  const bare = notLocal(command).replace(/["'\\]/g, '');
  return SENDS.some((f) => far([bare, ...pieces(bare)], f)) || /\bgh\s+gist\s+create\b|\bgit\b[^\n]{0,200}\scommit\b|\bUpload(?:String|Data|File|Values)\(/.test(bare) || (PROGRAM_NEAR.test(command) && CODE_SENDS.test(command));
}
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
/** Only shows a file, or hands it to git: that runs nothing in it. Not cat x | sh. */
const ONLY_SHOWS = /(?<=^|[\n;|&]\s{0,9})(?:cat|head|tail|wc|ls|e?grep|diff|stat|rm|git\s{1,9}(?:add|diff|status|commit))\b[^\n;|&<>()`$]*(?=$|[\n;]|&&)/g;
/** Whether a command names a file again after it wrote it: cat > x.py <<EOF ... python3 x.py, echo "..." > x.js; node x.js */
function usesWritten(command: string): boolean {
  let n = 0;
  for (const m of command.matchAll(/(?:>[>|]?|\btee\s{1,5}(?:-a\s{1,5})?|\bdd\s[^\n;|&]{0,200}?\bof=)\s{0,5}["']?(?!\/dev\/|&)([^\s"';&|<>()]{1,300})/g)) {
    if (++n > 200) return true;
    // Of cat > x <<EOF the text itself is no use of it, but the rest of its line is: cat <<EOF > x; sh x
    const start = command.lastIndexOf('\n', m.index) + 1;
    const line = command.slice(start).split('\n', 1)[0]!;
    const end = /<<-?\s{0,5}\\?["']?(\w+)/.exec(line)?.[1];
    const after = m.index + m[0].length;
    const close = end ? command.indexOf(`\n${end}`, start + line.length) : -1;
    const rest = (end ? `${command.slice(after, start + line.length)}\n${close < 0 ? '' : command.slice(close + 1 + end.length)}` : command.slice(after)).replace(ONLY_SHOWS, '');
    const parts = m[1]!.split('/');
    // A name of one letter only as a word of its own: python3 x
    if (parts.some((f, i) => (f.length > 1 ? rest.includes(f) : f !== '.' && i === parts.length - 1 && rest.split(/[\s"'\/;&|()<>]+/).includes(f)))) return true;
  }
  return false;
}
function leaksIn(command: string): boolean {
  if (SCRIPT_SENDS.test(command) && usesWritten(command)) return true;
  // Text that only goes into a file, unless the command uses that file afterwards. One written in an earlier call: runsNewSender in warned.ts.
  command = command.replace(HEREDOC, (all, _q, end: string, at: number, whole: string) =>
    all.split('\n', 1)[0]!.match(/>\s*["']?([^\s"'<>]+)/)?.[1]?.split('/').some((f) => f && whole.slice(at + all.length).includes(f)) ? all : `\n${end}`);
  const risk = riskOf({ command });
  if ((risk && risk !== 'autostart') || readsSecretEnv({ command: command.replace(TESTS_ONLY, ' ') })) return true;
  return [...new Set([squeeze(command), tight(command), command, ...innerCommands(command)])].some((c) => showsOrSends(notLocal(c)));
}
const showsOrSends = (command: string) => found(command, SHOWS_KEY, SHOWS_NEAR) || sendsAway(command);
const stepsOf = (command: string, bare: string) => [...new Set([...pieces(command), ...bare.split(/[\n;|&]+/), ...bare.split(/[\n;|&()`]+/).flatMap(fromProgram)])];
function found(command: string, steps: Far[], close: RegExp[]): boolean {
  const bare = command.replace(/["'\\]/g, '');
  const parts = stepsOf(command, bare);
  return close.some((re) => re.test(command) || re.test(bare)) || steps.some((f) => far(parts, f));
}
function sendsAway(command: string): boolean {
  const bare = command.replace(/["'\\]/g, '');
  return found(command, SENDS, SENDS_NEAR) || ((PIPED_PROGRAM.test(command) || PROGRAM_NEAR.test(command) || PROGRAM_NEAR.test(bare) || far(stepsOf(command, bare), PROGRAM)) && (PROGRAM_SENDS.test(command) || PROGRAM_SENDS.test(bare)));
}

// A variable that holds a key, read by its name: get_env DATABASE_URL, printenv, echo $API_TOKEN.
const SECRET_VAR = /^[A-Z][A-Z0-9_]{2,80}$/;
const SECRET_VAR_NAME = /PASSW|PWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|_KEY$|DATABASE_URL|_DSN$|CONNECTION_?STRING/;
const ENV_COMMAND = new RegExp(
  [
    String.raw`(^|[;|&(\n])\s{0,20}(\/usr\/bin\/)?(printenv|env|set|export\s+-p|declare\s+-[xp]+)(\s+(-0|--null))?\s*($|\d?[|;&>\n])`,
    String.raw`(\$\(\s{0,20}|\bsudo\s{1,20}|\b(ba|z|k|da)?sh\s{1,5}-[a-z]{0,8}c\s{1,5}["']?)(\/usr\/bin\/)?(printenv|env)\s*($|[|;&>\n)"'])`,
    String.raw`(^|[;|&\n])[ \t({]{0,400}(printenv|env)\s{0,20}\)(?!\s*(=>|\())`, // ( env )
    String.raw`\bprintenv\s+\w|\b([gG]et-[cC]hild[iI]tem|gci|dir|ls)\s+[eE]nv:`,
    // $API_KEY, PowerShell's $env:API_KEY, cmd's %API_KEY%
    String.raw`(\$\{?|\$env:(?!\w+\s*=)|%(?=\w+%))[A-Z0-9_]{0,60}(PASSW|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)`,
  ].join('|'),
);
/** Whether the call reads environment variables that hold keys; what it returns is remembered like a key file's content. */
export function readsSecretEnv(args: unknown): boolean {
  return withLines(args).some(([key, s]) => (COMMAND_ARG.test(key) ? [s, ...innerCommands(s)].flatMap((c) => readings(c)).some((c) => ENV_COMMAND.test(c)) : key !== '' && SECRET_VAR.test(s) && SECRET_VAR_NAME.test(s)));
}

/** A request carries a key also in its address or a header, where it often comes out of a variable. */
const allReadings = (command: string) => [...new Set(given(command).flatMap((s) => [s, ...innerCommands(s)]).flatMap((s) => readings(s)))];
const goesOut = (s: string) => ((out) => ASKS_OUT.test(out.replace(/["'\\]/g, '')) || sendsAway(out))(notLocal(s));
/** For the words of a question only: whether a command that names a key file or shows a login also sends something out. `ssh -i key host` logs in with the key and does not send it. */
export function sendsToo(args: unknown): boolean {
  const command = typeof args === 'object' && args !== null ? (args as Record<string, unknown>).command : undefined;
  // shortcut: only an argument called `command`, and not a long one, whose reading has a time limit; the question then says that it names a key file, as before.
  if (typeof command !== 'string' || command.length > 5000) return false;
  const rest = command.replace(/(\b(?:ssh|scp|sftp)\b[^\n;|&]{0,200}?)\s-i\s{0,5}\S+/g, '$1');
  return risksOf({ command: rest }).some((r) => r === 'key-file' || r === 'shows-login') && allReadings(rest).some(goesOut);
}
const ASKS_OUT = /\b(?:curl|wget|iwr|irm|invoke-(?:webrequest|restmethod))(?:\.exe)?\s/i;
/** Of a key only the way out is grave; the rest is so by itself. */
export const NEEDS_WAY_OUT = new Set<Risk>(['secret', 'key-file', 'shows-login']);
/**
 * All of the gravest risks, and only those, for a shell that has a question of its own and no proxy in front (see hook.ts): what hides itself or leaves this computer,
 * a cloud machine's keys, and a key file named in full. Not a project's .env that is only read, a login token used on the spot or a changed profile:
 * those are most of what riskOf finds in ordinary work.
 */
export function allGravest(command: string): Risk[] {
  const found = risksOf({ command });
  const own = found.filter((r) => r !== 'switches-off' && r !== 'autostart' && !NEEDS_WAY_OUT.has(r)); // hook.ts asks about switches-off by itself
  const keys = found.filter((r) => NEEDS_WAY_OUT.has(r));
  if (!keys.length) return own;
  if (allReadings(command).some(goesOut)) return [...own, ...keys];
  // Outside of a hidden folder (~/.a?s/cred*) a wildcard that may spell a key file is as often a pattern of grep.
  const named = (c: string) => c.replace(/\\\r?\n|["'^]/g, '').replace(/\.\\?e\\?n\\?v\b(?:\.\w+)*/gi, 'x').replace(/\S+/g, (word) => (/[~\\/]\.[\w?*[]/.test(word) ? word : word.replace(/[*?[\]]|\$(?:\{\w+\}|\w+)/g, 'x')));
  return [command, ...innerCommands(command)].some((c) => reachesKeyFile('command', named(c))) ? [...own, 'key-file'] : own;
}
/** The first of them. */
export const gravest = (command: string): Risk | undefined => allGravest(command)[0];
