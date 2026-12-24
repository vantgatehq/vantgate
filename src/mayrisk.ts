// A quick look whether `gravest` (outgoing.ts) can find anything: that takes some 25 ms in a program just started, and nine of ten commands have nothing in them.
// The same text as in plugins/vantgate/hooks/check.mjs, which runs without this package; test/gravest.test.ts compares them.
const HIDES = /base64|\bIFS=|powershell|pwsh|(\$\(|`)\s*(printf|echo)|\{[\w./-]*,[^\s{}]*\}|%[02-7][\da-f]|\|\s*(sudo\s+)?[\w./-]*sh\b|[\u0370-\u04ff\uff01-\uff5e]/i;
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
/** Whether a command may be one of the gravest. */
export const mayRisk = (command: string) => {
  const joined = command.replace(/\\\r?\n|["'^]/g, '');
  const plain = joined.replaceAll('\\', '');
  if (/\p{Cf}|\$'\\/u.test(command) || HIDES.test(plain) || KEY_NAMES.test(plain) || CLOUD.test(plain) || /[~\\/]\.([?*[$]|\w\S{0,80}[*?[$])|[a-z\d]\$([@*!\d]|\{)/i.test(joined)) return true;
  if ((LOGIN_FOLDERS.test(plain) && (HOME.test(plain) || PACKS.test(plain))) || RARE_LOGINS.test(plain) || HOME_ITSELF.test(plain) || (SENDS.test(plain) && WORTH_SENDING.test(plain))) return true;
  return [command, command.replace(/["'^]/g, ''), joined].some((c) => (c.match(/[a-z\d\\]+/gi) ?? []).some((w) => w.includes('\\') && SPLIT_PROGRAM.test(w.replaceAll('\\', ''))));
};
