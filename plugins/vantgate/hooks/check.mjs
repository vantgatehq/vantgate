// The plugin's hook. Most shell commands neither install nor risk anything and are let through here, without starting Vantgate.
// The others go to `vantgate hook`, and so does every command while a proxy runs that let a flagged text through. When that gives no answer (no network, an error, too slow) the user is asked:
// Claude Code itself lets a call go on when a hook fails.

import { spawn, spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { homedir, userInfo } from 'node:os';
import { dirname, isAbsolute, join, posix, win32 } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const VERSION = '0.1.20';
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
const HIDES = /base64|\bGIT_(CONFIG|EXTERNAL)|fsmonitor|gitproxy|packobjectshook|\bdiff\.|\b(filter|merge)\.[\w-]+\.|\bext::|\bIFS=|powershell|pwsh|(\$\(|`)\s*(printf|echo)|\{[\w./-]*,[^\s{}]*\}|%[02-7][\da-f]|\|\s*(sudo\s+)?[\w./-]*sh\b|[\u0370-\u04ff\uff01-\uff5e]/i;
const SPLIT_PROGRAM = /^(rm|cat|curl|wget|(ba|z)?sh|nc|ncat|dd|chmod|chown|mv|cp|scp|ssh|python3?|perl|ruby|node|(print)?env|sudo|kill|mkfs)$/;
const KEY_NAMES = /ssh|_(rsa|dsa|ecdsa|ed25519)|gnupg|\.aws|creden|netrc|pgpass|npmrc|pypirc|docker|\.kube|shadow|login data|key[34]\.db|logins\.json|wallet\.dat|oauth|auth[\w-]{0,30}\.json|mcp-auth|secring|secrets\.|(hosts|apps)\.(yml|json)|glab|openclaw|vault|msal|service_principal|gcloud|tfrc|cargo|kaggle|access-token|pulumi|default\.toml|\.fly|rclone|databrickscfg|s3cfg|\bage\b|age[/.]*keys|serviceaccount|huggingface|environ|\w~\d/i;
const PACKS = /\b(tar|bsdtar|zip|7z[az]?|cp|scp|rsync|cpio|pax|ditto|x?copy|robocopy|copy-item|compress-archive)\b/i;
// A folder that also holds a login, named as a whole; most commands name one file in it (~/.claude/projects/x). The rarer folders are looked at in any case.
const LOGIN_FOLDERS = /\.(claude|docker|config(\/[/.]*(gh|gcloud|github-copilot|goose|glab-cli))?|local(\/[/.]*share)?)([/.*]*(?=$|[^\w/.*-])|\/\S{0,200}\.\.)|opencode/i;
const RARE_LOGINS = /\.(codex|gemini|qwen|openclaw|copilot|cline|azure|mcp-auth|kube)\b|[?*]\/{0,3}\.(claude|docker|config|local)\b/i;
const HOME = /~|home|userprofile|\/root\b|[/:]users|expanduser/i;
const HOME_ITSELF = /(~|home\}?|userprofile%?|\/root|\/(home|users)(\/[^/\s;|&)`]{1,60})?)(\/\.(config|local)(\/share)?)?[/.*]*(?=$|[\s;|&)`,:])/i;
const CLOUD = /metadata|169[.-]254|https?:\/*(?!\/|[a-z][\w-]*[.:/])|\b(169|100|192|0x|\d{8,})[\w.:]{0,60}\/|\b(?=\d[\da-fx.]{6,40}([\s:;|&)<>`]|$))(169|100|192|0[\dx]|\d{8,})/i;
const SENDS = /curl|wget|https?\b|\biwr\b|\birm\b|invoke-|xdg-open|\bdig\b|nslookup|\b(open|start|host|ping|eval)\s|\/dev\/(tcp|udp)|openssl|\bn(c|cat)\b|netcat|socat|telnet|ftp|mail|mutt|swaks|msmtp|lynx|scp|rsync|\bpush\b|\bgh\b|\baws\b|gsutil|\baz\b|publish|twine|docker|podman|requests|urllib|urlopen|fetch|smtplib|socket|axios|net::/i;
const WORTH_SENDING = /\.e|env|export|\b(set|declare|typeset|compgen)\b|@-|key|token|auth|login|cred|secret|passw|[\w+-]{16}|(\b[a-z]{3,8}\s+){11}|[*?[]|:[^\s\/]{1,100}@|[@<](\/|~|\$|\.\.|[a-z]:)|\s-\w*T|-file|--(all|mirror)/i;
// Something is fetched, and something is run other than a program's own short code (python3 -c, node -e) without a word that runs text as code.
const FETCHES = /curl|wget|https?\b|\biwr\b|\birm\b|invoke-(web|rest)|aria2|\bfetch\b|lynx|\bxh\b|\bn(c|cat|etcat)\b|certutil|\bbits|start-bits|webclient|\/dev\/tcp|git(hub|lab)?[+@:]|bitbucket|gist|\bgh\b|\baws\b|gsutil|gcloud|\bssh\s|socat|openssl|\b(dig|host|nslookup|ftp)\s|urlopen|requests|httpx|lwp/i;
const RUNS_TEXT = /(^|[\s;|&({`/\\])((r?ba|z|k|mk|da|a|fi|t?c)?sh|pwsh|powershell|cmd)(\.exe)?(?=$|[\s;|&)`])|\b(source|eval|iex|exec|execSync|sudo -\w*[is]|system|popen|check_\w+|Function|mshta|regsvr32|msiexec|start-process|saps|dpkg|rpm|apt(-get)?|dnf|yum|zypper|installer|su|runuser|parallel|at|batch|make|invoke-(expression|item))\b|(^|[\s;|&({])(\.|ii|start|open)\s|\$\{?(SHELL|BASH|0)\b|\b(python[\d.]*w?|pypy3?|node(js)?|bun|deno|perl|ruby|php[\d.]*|lua|osascript)(\.exe)?(?=$|[\s;|&)`])(?!(\s+-\w+)*\s+-\w*[cmep]\b)/i;
const SAVES = /\s-\w*o|\s--?(out|remote)|>|\btee\b|wget|aria2|certutil|bits|downloadfile/i;
const RUNS_PATH = /(^|[;|&({\n]|\b(sudo|then|do|else|env|exec|time|nohup)\s|\w=\S{0,200}\s)[^\S\n]*(-\w+[^\S\n]+){0,9}([.~$\w:-]*[\\/]|\$|(chmod|mv|cp|ln|install|move|copy|ren)\b|[^\s;|&({]{1,200}\.(exe|cmd|bat|ps1)\b)/i;
/** Whether a command may be one of the gravest. */
export const mayRisk = (command) => {
  const joined = command.replace(/\\\r?\n|["'^]/g, '');
  const plain = joined.replaceAll('\\', '');
  if (/\p{Cf}|\$'\\/u.test(command) || HIDES.test(plain) || KEY_NAMES.test(plain) || CLOUD.test(plain) || /[~\\/]\.([?*[$]|\w\S{0,80}[*?[$])|[a-z\d]\$([@*!\d]|\{)/i.test(joined)) return true;
  if ((LOGIN_FOLDERS.test(plain) && (HOME.test(plain) || PACKS.test(plain))) || RARE_LOGINS.test(plain) || HOME_ITSELF.test(plain) || (SENDS.test(plain) && WORTH_SENDING.test(plain))) return true;
  if (/\b(rm|del|erase|rd|rmdir|ri|remove-item|find)\b/i.test(plain) && /(^|\s)(~|\/|[a-z]:)[\\/]*\.?\*?(?=$|[\s;|&)])|\bcd\s*[&;]|\w:\\+users\b/i.test(joined)) return true;
  const push = plain.search(/\bpush\b/i);
  if (push >= 0 && (/[\s,](-[a-z\d]{0,9}[fd][a-z\d]{0,9}(?![\w-])|--(force|m|de|pru)|\+|:)/i.test(plain.slice(push)) || plain.split(/[\n\r\u2028\u2029;|&]/).some((c) => /\bpush\b/i.test(c.slice(0, Math.max(0, c.lastIndexOf('$'))))))) return true;
  if (FETCHES.test(plain) && (RUNS_TEXT.test(plain) || /(^|[;|&({\n])\s{0,50}(\$\(|`)/.test(joined) || (SAVES.test(plain) && RUNS_PATH.test(joined)))) return true;
  if (/\b(npx|bunx|pnpx|npm|pnpm|yarn|bun|uvx?|pip[x\d.]*|pipenv|poetry|pdm|deno)\b/i.test(plain) && /[\s=@](git|https?:|ssh:|bitbucket|gist)|\s[\w-][\w.-]*\/[\w.-]+(#\S*)?(\s|$)/i.test(plain)) return true;
  return [command, command.replace(/["'^]/g, ''), joined].some((c) => (c.match(/[a-z\d\\]+/gi) ?? []).some((w) => w.includes('\\') && SPLIT_PROGRAM.test(w.replaceAll('\\', ''))));
};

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

const warned = () => {
  try {
    return readdirSync(stateDir()).some((n) => /^warned-\d+$/.test(n)); // `vantgate hook` checks that its proxy still runs
  } catch {
    return false;
  }
};

const ask = (why) => JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: `Vantgate: allow this command? Say no if unsure.\nVantgate could not check this command (${why}).` } });

const NPX = ['-y', '--prefix', '.', `vantgate@${VERSION}`, 'hook'];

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
  const silent = prompt || /^PostToolUse/.test(input?.hook_event_name); // only told: an answer would reach the model
  if (opened) limit = Math.min(limit, OPEN_LIMIT_MS);
  if (!prompt && !opened && (typeof input?.tool_input?.command !== 'string' || (!mayInstall(input.tool_input.command) && !mayRisk(input.tool_input.command) && !warned()))) return '';
  const until = Date.now() + limit;
  const run = (args) => new Promise((done) => {
    const win = process.platform === 'win32';
    // Started in the plugin's own folder: in the project npx would run the project's copy of vantgate, or get one from
    // the registry its .npmrc names. On Windows cmd.exe would even start an npx.cmd that lies there.
    const child = spawn(command, args, { cwd: dirname(fileURLToPath(import.meta.url)), shell: win, windowsHide: true, detached: !win, stdio: ['pipe', 'pipe', 'ignore'], env: { ...process.env, npm_config_fetch_retries: '1', npm_config_fetch_retry_mintimeout: '1000', npm_config_fetch_timeout: '20000' } });
    let out = '';
    const end = (why) => {
      clearTimeout(timer);
      done(why === undefined ? out.trim() : ask(why));
    };
    const timer = setTimeout(() => {
      try {
        // cmd.exe is the child there; stopping only that leaves npx and node running. taskkill by its full path, so that a program of that name on PATH is not used.
        if (win) spawnSync(join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'taskkill.exe'), ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
        else process.kill(-child.pid, 'SIGKILL');
      } catch {}
      end(`no answer within ${limit / 1000} seconds`);
    }, until - Date.now());
    child.on('error', (e) => end(`${command} did not start: ${e.code}`));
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
  // First with the copy npm already has: npx asks the registry even for a version it has, and waits as long as one that takes the connection and says nothing.
  let answer;
  for (const args of runs) if ((answer = await run(args)) !== undefined) break;
  return silent || (opened && !/^\{"systemMessage"/.test(answer)) ? '' : answer;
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
