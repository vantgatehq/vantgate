// A quick look whether `gravest` (outgoing.ts) can find anything: that takes some 25 ms in a program just started, and nine of ten commands have nothing in them.
// The same text as in plugins/vantgate/hooks/check.mjs, which runs without this package; test/gravest.test.ts compares them.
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
export const mayRisk = (command: string) => {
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
