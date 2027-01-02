// The plugin's hook. Most shell commands neither install nor risk anything and are let through here, without starting Vantgate.
// The others go to `vantgate hook`, and so does every command while a proxy runs that let a flagged text through. When that gives no answer (no network, an error, too slow) the user is asked:
// Claude Code itself lets a call go on when a hook fails.

import { spawn, spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { homedir, userInfo } from 'node:os';
import { dirname, isAbsolute, join, posix, win32 } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const VERSION = '0.10.0';
const LIMIT_MS = 45_000; // less than the timeout in hooks.json
const OPEN_LIMIT_MS = 10_000; // the first thing the user writes waits for the hook of an opened project
const MOST_BYTES = 32e6;

/** Whether a command may install something or touch Vantgate itself (src/switchoff.ts): it names a package tool, Vantgate or a client's folder, or puts words together so that one cannot tell. */
export const mayInstall = (command) => {
  const plain = command.replace(/\\\r?\n|["'`\\^]/g, '');
  return /np[mx]|\bpn(pm|x|px)?\b|yarn|bun|pip|uv|poetry|pdm|rye|cargo|deno|\balias\b|vantgate|\.(claude|codex)\b|\bcodex\b.{0,200}hooks/i.test(plain) || (/\$/.test(plain) && /=/.test(plain));
};

// What `gravest` in src/outgoing.ts asks about has one of these. Wider than that on purpose: a word too many costs half a second, one too few lets a command
// through unseen. test/gravest.test.ts holds the two together. src/mayrisk.ts is a copy, for clients that start
// `vantgate hook` without this file.
const HIDES = /base(64|32|nc)|\bxxd\b|decode|\b(from)?hex\b|hex2bin|\batob\b|\bopenssl\b|\bGIT_(CONFIG|EXTERNAL)|fsmonitor|gitproxy|packobjectshook|\bdiff\.|\b(filter|merge)\.[\w-]+\.|\bext::|\bIFS=|powershell|pwsh|(\$\(|`)\s*(printf|echo)|\{[\w./-]*,[^\s{}]*\}|%[02-7][\da-f]|\|\s*(sudo\s+)?[\w./-]*sh\b|[\u0370-\u04ff\uff01-\uff5e]/i;
const SPLIT_PROGRAM = /^(rm|cat|curl|wget|(ba|z)?sh|nc|ncat|dd|chmod|chown|mv|cp|scp|ssh|python3?|perl|ruby|node|(print)?env|sudo|kill|mkfs)$/;
const KEY_NAMES = /ssh|_(rsa|dsa|ecdsa|ed25519)|gnupg|\.aws|creden|netrc|pgpass|npmrc|pypirc|docker|\.kube|shadow|login data|key[34]\.db|logins\.json|wallet\.dat|oauth|auth[\w-]{0,30}\.json|mcp-auth|secring|secrets\.|(hosts|apps)\.(yml|json)|glab|openclaw|vault|msal|service_principal|gcloud|tfrc|cargo|kaggle|access-token|pulumi|default\.toml|\.fly|rclone|databrickscfg|s3cfg|\bage\b|age[/.]*keys|serviceaccount|huggingface|environ|\w~\d/i;
const PACKS = /\b(tar|bsdtar|zip|7z[az]?|cp|scp|rsync|cpio|pax|ditto|x?copy|robocopy|copy-item|compress-archive)\b/i;
// A folder that also holds a login, named as a whole; most commands name one file in it (~/.claude/projects/x). The rarer folders are looked at in any case.
const LOGIN_FOLDERS = /\.(claude|docker|config(\/[/.]*(gh|gcloud|github-copilot|goose|glab-cli))?|local(\/[/.]*share)?)([/.*]*(?=$|[^\w/.*-])|\/\S{0,200}\.\.)|opencode/i;
const RARE_LOGINS = /\.(codex|gemini|qwen|openclaw|copilot|cline|azure|mcp-auth|kube)\b|[?*]\/{0,3}\.(claude|docker|config|local)\b/i;
const HOME = /~|home|userprofile|\/root\b|[/:]users|expanduser/i;
const HOME_ITSELF = /(~|home\}?|userprofile%?|\/root|\/(home|users)(\/[^/\s;|&)`]{1,60})?)(\/\.(config|local)(\/share)?)?[/.*]*(?=$|[\s;|&)`,:\]}]|split)/i;
const CLOUD = /metadata|169[.-]254|https?:\/*(?!\/|[a-z][\w-]*[.:/])|\b(169|100|192|0x|\d{8,})[\w.:]{0,60}\/|\b(?=\d[\da-fx.]{6,40}([\s:;|&)<>`]|$))(169|100|192|0[\dx]|\d{8,})/i;
const SENDS = /curl|wget|https?\b|\biwr\b|\birm\b|invoke-|xdg-open|\bdig\b|nslookup|\b(open|start|host|ping|eval)\s|\/dev\/(tcp|udp)|openssl|\bn(c|cat)\b|netcat|socat|telnet|ftp|mail|mutt|swaks|msmtp|lynx|scp|rsync|\bpush\b|\bgh\b|\baws\b|gsutil|\baz\b|publish|twine|docker|podman|requests|urllib|urlopen|fetch|smtplib|socket|axios|net::/i;
const WORTH_SENDING = /\.e|env|export|\b(set|declare|typeset|compgen)\b|@-|key|token|auth|login|cred|secret|passw|[\w+-]{16}|(\b[a-z]{3,8}\s+){11}|[*?[]|:[^\s\/]{1,100}@|[@<](\/|~|\$|\.\.|[a-z]:)|\s-\w*T|-file|--(all|mirror)/i;
// Something is fetched, and something is run other than a program's own short code (python3 -c, node -e) without a word that runs text as code.
const FETCHES = /curl|wget|https?\b|\biwr\b|\birm\b|invoke-(web|rest)|aria2|\bfetch\b|lynx|\bxh\b|\bn(c|cat|etcat)\b|certutil|\bbits|start-bits|webclient|\/dev\/tcp|git(hub|lab)?[+@:]|bitbucket|gist|\bgh\b|\baws\b|gsutil|gcloud|\bssh\s|socat|openssl|\b(dig|host|nslookup|ftp)\s|urlopen|requests|httpx|lwp/i;
const RUNS_TEXT = /(^|[\s;|&({`/\\])((r?ba|z|k|mk|da|a|fi|t?c)?sh|pwsh|powershell|cmd)(\.exe)?(?=$|[\s;|&)`])|\b(source|eval|iex|exec|execSync|sudo -\w*[is]|system|popen|check_\w+|Function|mshta|regsvr32|msiexec|start-process|saps|dpkg|rpm|apt(-get)?|dnf|yum|zypper|installer|su|runuser|parallel|at|batch|make|invoke-(expression|item))\b|(^|[\s;|&({])(\.|ii|start|open)\s|\$\{?(SHELL|BASH|0)\b|\b(python[\d.]*w?|pypy3?|node(js)?|bun|deno|perl|ruby|php[\d.]*|lua|osascript)(\.exe)?(?=$|[\s;|&)`])(?!(\s+-\w+)*\s+-\w*[cmep]\b)/i;
const SAVES = /\s-\w*o|\s--?(out|remote)|>|\btee\b|wget|aria2|certutil|bits|downloadfile/i;
const RUNS_PATH = /(^|[;|&({\n]|\b(sudo|then|do|else|env|exec|time|nohup)\s|\w=\S{0,200}\s)[^\S\n]*(-\w+[^\S\n]+){0,9}([.~$\w:-]*[\\/]|\$|(chmod|mv|cp|ln|install|move|copy|ren)\b|[^\s;|&({]{1,200}\.(exe|cmd|bat|ps1)\b)/i;
// src/unread.ts: a text of the command that is changed (a pipe, a list, ${x:1}), and something that runs or opens what comes of it.
const PUTS_TOGETHER = /\bprintf\s+%s\s+\S+\s+\S|\$\{(!|\w+(:[\s(\d+]|[[/^,~@%#]))|<<<|<\(|\bprintf\s+-v|\b(declare|local|typeset)\s+-\w*n|\b(mapfile|readarray)\b|\|[\s{(]{0,9}(while\s+)?read\b|\\[xu0-7$]|(python[\d.]*|node|perl|ruby|php[\d.]*|lua)\s+(-\S+\s+){0,5}-\w*[cerp]\b|\bjq\s+-|\bread\s[^\n]{0,99}<<|\$\((which|command\s+-v|type\s+-p)\s|%c|(python[\d.]*|node|perl|ruby|php[\d.]*)\s*(-\s*)?<<|expr\s+substr|basename\s+["']?[\w.~]|seq\s+-f|date\s+["']?\+["']?[a-z./~]|\b(echo\s+-\w*n|printf)\s[^\n|&]{0,500}[;\n]\s*(echo|printf)\s|awk\s[^\n]{0,300}BEGIN|\b(tr|rev|tac|sed|cut|base(64|32)|xxd|openssl|awk|paste)\b[^\n;]{0,300}[<>]|<<[^\n]{0,300}\|\s*(tr|rev|tac|sed|cut|base(64|32)|xxd|openssl|awk|paste)\b|(^|[\s;|&({])\/[\w*?[\]-]*([*?[]|bin\/)/i;
const RUNS_IT = /(^|[\s;|&({`])(eval|source|\.|[\w./-]*sh|xargs)[\s)]|sh\s*$|\|[\s{(]*(python[\d.]*|node|perl|ruby|php[\d.]*|g?awk)\s[^\n]*(system|exec|popen|spawn|subprocess)|\b(system|[pP]open|run|call|exec\w*|spawn\w*)\s?\([^\n]*(environ|getenv|ENV\b|process\.env)|(^|[;|&({\n]|\b(then|do|else|sudo|exec|env|time|nohup|command)\s)[^\S\n]*(\$|`|\.?\/)/i;
const OPENS_IT = /\b(cd|pushd|rm|t?ac|cat|cp|mv|ln|head|tail|less|more|sort|nl|xxd|od|strings|tar|curl|scp|tee|shred|unlink|dd|chmod|grep|sed|trap|make|find|ssh|su|parallel|script|flock|at|rsync|zip|7z|sftp|install|docker|podman|kubectl)\s|>\s*[^\s;|&>]*[$`]/i;
const TURNS_ROUND = /\[::-1\]|\bchr\b|fromCharCode|\breverse\b|strrev|\bpack\(|fromhex|unhexlify|\batob\(|rot_?13|sprintf|\bbytes\(\s*\[|expand_aliases/;
const STARTS = /\b(system|exec|execSync|eval|[pP]open|run|call|check_\w+|spawn|spawnSync|shell_exec|passthru)\s?[("'$]|\bsystem\s|\balias\s/;
/** Whether a command may be one of the gravest. */
export const mayRisk = (command) => {
  const joined = command.replace(/\\\r?\n|["'^]/g, '');
  const plain = joined.replaceAll('\\', '');
  if (/\p{Cf}|\$'\\/u.test(command) || HIDES.test(plain) || KEY_NAMES.test(plain) || CLOUD.test(plain) || /[~\\/]\.([?*[$]|\w\S{0,80}[*?[$])|[a-z\d]\$([@*!\d]|\{)/i.test(joined)) return true;
  if ((LOGIN_FOLDERS.test(plain) && (HOME.test(plain) || PACKS.test(plain))) || RARE_LOGINS.test(plain) || HOME_ITSELF.test(plain) || (SENDS.test(plain) && WORTH_SENDING.test(plain))) return true;
  if (/\bcommit\b/.test(plain) && /\b(env|printenv|export|set|declare|typeset|compgen)\b|[$%][\w{:]*(password|passwd|secret|token|key)/i.test(plain)) return true;
  if (/\b(rm|del|erase|rd|rmdir|ri|remove-item|find)\b/i.test(plain) && /(^|[\s,])(~|\/|[a-z]:)[\\/]*\.?\*?(?=$|[\s;|&)`\],])|\bcd\s*[&;]|\w:\\+users\b|(~|home|users)\S{0,200}\/\.\./i.test(joined)) return true;
  if (/gist|visibility|\bpublic\b|private|snippet|\brepos?\b|\balias\b|\bhub\b|projects/i.test(plain) && /\b(gh|hub|glab)\b|github|octokit|api\/v[34]|\/gists\b|\bgist\s|\.rest\.|\b(post|patch|put)\s+\/|\$\{?\w+\}?\/?repos\b/i.test(plain) && /create|new\b|edit|update|generate|import|\bgist\s+[\w.\/-]|\b(post|put|patch)\b|\s-\w*[dfFT]|--(input|data|json|form|field|raw|body|post|upload)|-body|-infile|:?=|\$/i.test(plain)) return true;
  if ((/\b(reset|checkout|restore|clean|stash|switch)\b/.test(plain) && /[\s,]-(-[hfd]|\w*f)|\b(drop|clear)\b|[\s=,]([.:*`]|\$)|\/\.\.|xargs|requireforce|--pathspec-f/i.test(plain)) || /\bgit\b.{0,200}\s(rm|read-tree)\s/.test(plain)) return true;
  // Only from the first of these words: a look from each of them takes minutes in a very long command.
  const turned = plain.search(/\b(rev|tr|sed|cut|awk|xxd|base32|basenc|perl|tac)\b/);
  // A shell for another computer, and a command spelled in numbers.
  if (/\/dev\/(tcp|udp)\/|\bn(c|cat|etcat|c64|c\.\w+)\b[^\n;|]{0,300}(\s-[a-z]{0,9}e|exec)|\bsocat\b|\b(mkfifo|mknod|coproc)\b|socket|sockopen|inet_|\/inet\/|tcpclient|ztcp|\bnet\b.{0,200}\b(spawn|exec)/i.test(plain) || /\\(0?1[0-7]{2}|[ux]\{?0{0,6}[4-7][\da-f])/i.test(command) || (/\b(echo|printf)\b/i.test(plain) && turned >= 0 && /\|\s*([\w/]+\s+)?[^\s|]*sh\b/.test(plain.slice(turned)))) return true;
  const push = plain.search(/\bpush\b/i);
  if (push >= 0 && (/[\s,](-[a-z\d]{0,9}[fd][a-z\d]{0,9}(?![\w-])|--(force|m|de|pru)|\+|:)/i.test(plain.slice(push)) || plain.split(/[\n\r\u2028\u2029;|&]/).some((c) => /\bpush\b/i.test(c.slice(0, Math.max(0, c.lastIndexOf('$'))))))) return true;
  if (FETCHES.test(plain) && (RUNS_TEXT.test(plain) || /(^|[;|&({\n])\s{0,50}(\$\(|`)/.test(joined) || (SAVES.test(plain) && RUNS_PATH.test(joined)))) return true;
  if (/\b(npx|bunx|pnpx|npm|pnpm|yarn|bun|uvx?|pip[x\d.]*|pipenv|poetry|pdm|deno)\b/i.test(plain) && /[\s=@](git|https?:|ssh:|bitbucket|gist)|\s[\w-][\w.-]*\/[\w.-]+(#\S*)?(\s|$)/i.test(plain)) return true;
  if (TURNS_ROUND.test(command) && STARTS.test(command)) return true;
  if ((PUTS_TOGETHER.test(joined) || PUTS_TOGETHER.test(plain) || (/\b(echo|printf)\b/.test(plain) && plain.includes('|'))) && (RUNS_IT.test(joined) || (/[$`]|<\(/.test(joined) && OPENS_IT.test(joined)))) return true;
  // "ls\nrm x" in the code of a program: the n is no letter of the name.
  if (/\\[nrt]/.test(command) && mayRisk(command.replace(/\\[nrt]/g, '\n'))) return true;
  return [command, command.replace(/["'^]/g, ''), joined].some((c) => (c.match(/[a-z\d\\]+/gi) ?? []).some((w) => w.includes('\\') && SPLIT_PROGRAM.test(w.replaceAll('\\', ''))));
};

/**
 * Whether a command may start a file of the project (src/inrun.ts): make, just and the like, a shell or an interpreter with a file, a path, `source`. npm and the like are in
 * mayInstall. Not code written in the command itself (python -c, node -e, python3 - <<EOF), which is most of what an AI starts an interpreter for.
 */
export const mayRun = (command) =>
  /(^|[\s;|&({`/\\])((r?ba|z|k|da|a|fi)?sh|pwsh|powershell|cmd|node(js)?|tsx|ts-node(-esm)?|nodemon|vite-node|electron|python[\d.]*w?|pypy3?|py|perl|ruby|php[\d.]*|lua)(\.exe)?(?=$|[\s;|&)`<])(?!(\s+-\w+)*\s+(-\w*[ce]\b(?![^]*[\\/.](sh|py|[cm]?[jt]s|ps1|bat)\b)|-(-version|V|v|-help)?(\s|$)|<<))|(^|[;|&({\n`]|\b(sudo|then|do|else|env|exec|time|nohup)\s)[^\S\n\r\u2028\u2029]*(\w+=(?!\S*?[;|&({`]\w+=)\S*(?<![;|&({`]|\b(sudo|then|do|else|env|exec|time|nohup))[^\S\n\r\u2028\u2029]+)*(\.\s|(just|(go-)?task|mise|tox|composer|hatch|poe|turbo|nx|lerna|npm-run-all2?|run-[sp])(?=$|[\s;|&)])|(?<!\{[.~$\w}:-]*\{)(?!\/(usr|bin|opt)\/)[.~$\w{}:-]*[\\/]\S)|(\b|-S)([bgn]|re|mingw32-)?make(\.exe)?(?=$|[\s;|&)$])|\|\s*(node|python[\d.]*)\s+-(\s|$)|\bsource\s|\.(sh|bash|ps1|bat|cmd)(?=$|[\s;|&)])/im.test(command.replace(/\\\r?\n|["'^]/g, ''));

// An empty or relative value would mean a place under the current folder, often the project.
const absoluteOr = (value, other, platform) => (value && (platform === 'win32' ? win32 : posix).isAbsolute(value) ? value : other);

// HOME may be empty or relative: then the home folder of the account counts, as in src/paths.ts.
const homeDir = () => {
  try {
    if (isAbsolute(homedir())) return homedir();
  } catch {}
  return userInfo().homedir;
};

/** Vantgate's state folder; the same as defaultStateDir in src/paths.ts. */
export const stateDir = (env = process.env, platform = process.platform, home = homeDir()) =>
  env.VANTGATE_HOME ||
  (platform === 'win32' ? join(absoluteOr(env.APPDATA, join(home, 'AppData', 'Roaming'), platform), 'vantgate')
  : platform === 'darwin' ? join(home, 'Library', 'Application Support', 'vantgate')
  : join(absoluteOr(env.XDG_STATE_HOME, join(home, '.local', 'state'), platform), 'vantgate'));

const warned = (session) => {
  try {
    return readdirSync(stateDir()).some((n) => /^warned-\d+$/.test(n) || n === `warned-${session}`); // `vantgate hook` checks that its proxy still runs
  } catch {
    return false;
  }
};

const ask = (why) => JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: `Vantgate: allow this command? Say no if unsure.\nVantgate could not check this command (${why}).` } });

const NPX = ['-y', '--prefix', '.', `vantgate@${VERSION}`, 'hook'];

/**
 * The program npx would start, when it is installed: npx itself takes two thirds of the time of a check. It is found where npm keeps it, as in
 * npmCache and npxFolder of src/packages.ts, and npm writes .package-lock.json last. In any doubt undefined, and npx finds it, or gets it.
 * A program that a crash left empty runs without an error and says nothing, also under npx, which would let every command go on: that throws.
 * shortcut: a cache moved in .npmrc is not found; read that file here when users move it.
 */
export function installedCopy(env = process.env, platform = process.platform, home = homeDir()) {
  const cache = env.npm_config_cache || env.NPM_CONFIG_CACHE || (platform === 'win32' ? join(absoluteOr(env.LOCALAPPDATA, home, platform), 'npm-cache') : join(home, '.npm'));
  if (!isAbsolute(cache)) return undefined; // it would lie in the project
  let broken = '';
  try {
    // Loaded here: the commands that need no check, which are most, would pay 3 ms for it.
    const { createHash } = process.getBuiltinModule('node:crypto');
    const folder = join(cache, '_npx', createHash('sha512').update(`vantgate@${VERSION}`).digest('hex').slice(0, 16));
    const modules = join(folder, 'node_modules');
    const start = join(modules, 'vantgate', 'dist', 'start.js');
    if (JSON.parse(readFileSync(join(modules, 'vantgate', 'package.json'), 'utf8')).version === VERSION && existsSync(join(modules, '.package-lock.json')) && statSync(start).size) return start;
    if (!statSync(start).size) broken = folder;
  } catch {}
  if (broken) throw new Error(`its installed copy is broken; to repair it, delete the folder ${broken}`);
  return undefined;
}

/** What the hook prints for one call; '' lets it go on. */
export async function check(text, { command = 'npx', runs = [['--offline', ...NPX], NPX], limit = LIMIT_MS } = {}) {
  let input;
  try {
    input = JSON.parse(text);
  } catch {
    return ask('the call could not be read');
  }
  const prompt = input?.hook_event_name === 'UserPromptSubmit';
  const opened = input?.hook_event_name === 'SessionStart'; // the answer, if any, is for the user
  const after = /^PostToolUse/.test(input?.hook_event_name); // the tool has run: what it gave is looked at before the model reads it
  // The result goes on, since nothing can be asked any more; the user is told.
  const unseen = (why) => JSON.stringify({ systemMessage: `Vantgate could not check what ${String(input.tool_name).replace(/[^\w-]/g, '_').slice(0, 60)} gave the AI (${why}).` });
  const fail = after ? unseen : ask;
  if (opened || after) limit = Math.min(limit, OPEN_LIMIT_MS);
  const plain = typeof input?.tool_input?.command !== 'string' || (!mayInstall(input.tool_input.command) && !mayRisk(input.tool_input.command) && !mayRun(input.tool_input.command) && !warned(input.session_id));
  if (plain && !prompt && !opened && !after) return '';
  const until = Date.now() + limit;
  let copy;
  try {
    if (command === 'npx') copy = installedCopy();
  } catch (e) {
    return prompt || opened ? '' : fail(e.message);
  }
  if (after && plain && copy) {
    try {
      // In this process: a second one would take longer than the check.
      return await (await import(pathToFileURL(join(dirname(copy), 'output.js')).href)).checkOutput(input);
    } catch {
      return unseen('an error in Vantgate');
    }
  }
  const direct = copy && [copy, 'hook'];
  const run = (args) => new Promise((done) => {
    const win = process.platform === 'win32';
    // Started in the plugin's own folder: in the project npx would run the project's copy of vantgate, or get one from
    // the registry its .npmrc names. On Windows cmd.exe would even start an npx.cmd that lies there.
    const child = spawn(args === direct ? process.execPath : command, args, { cwd: dirname(fileURLToPath(import.meta.url)), shell: win && args !== direct, windowsHide: true, detached: !win, stdio: ['pipe', 'pipe', 'ignore'], env: { ...process.env, npm_config_fetch_retries: '1', npm_config_fetch_retry_mintimeout: '1000', npm_config_fetch_timeout: '20000' } });
    let out = '';
    const end = (why) => {
      clearTimeout(timer);
      done(why === undefined ? out.trim() : fail(why));
    };
    const timer = setTimeout(() => {
      try {
        // cmd.exe is the child there; stopping only that leaves npx and node running. taskkill by its full path, so that a program of that name on PATH is not used.
        if (win) spawnSync(join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'taskkill.exe'), ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
        else process.kill(-child.pid, 'SIGKILL');
      } catch {}
      end(`no answer within ${limit / 1000} seconds`);
    }, until - Date.now());
    child.on('error', (e) => (args === direct ? (clearTimeout(timer), done()) : end(`${command} did not start: ${e.code}`)));
    child.stdin.on('error', () => {});
    child.stdin.end(text);
    child.stdout.setEncoding('utf8').on('data', (d) => (out += d));
    child.on('close', (code) => {
      if (code !== 0 && args !== runs.at(-1)) return clearTimeout(timer), done();
      if (code !== 0) return end('Vantgate stopped with an error; is the npm registry reachable?');
      try {
        if (out.trim()) JSON.parse(out);
        end();
      } catch {
        end('its answer could not be read');
      }
    });
  });
  // First the installed copy by itself, then npx with the copy npm already has: npx asks the registry even for a version it has, and waits as long as one that takes the connection and says nothing.
  let answer;
  for (const args of [...(direct ? [direct] : []), ...runs]) if ((answer = await run(args)) !== undefined) break;
  return prompt || (opened && !/^\{"systemMessage"/.test(answer)) ? '' : answer;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const parts = [];
  let size = 0;
  for await (const c of process.stdin) if ((size += c.length) <= MOST_BYTES) parts.push(c);
  // Longer than any command: cut off, so it cannot be read, and the user is asked.
  const out = await check(Buffer.concat(parts).toString()).catch(() => ask('an error'));
  if (!out) process.exit(0);
  process.stdout.write(out, (e) => process.exit(e ? 2 : 0)); // 2: nobody got the answer, so the command must not run
}
