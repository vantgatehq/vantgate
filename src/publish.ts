// What puts something of the user's in public: a gist, and a repository that is made public or is new and public. Anyone may have copied it before it is taken back.
// Ordinary work and not said: a pull request or an issue, a push, a private repository, a list of gists.
// A secret gist counts too: whoever has its address can read it, without a login.
// shortcut: GitHub and GitLab only, by their programs (gh, hub, glab), their addresses and the names of tools. Not seen: a copy of gh under another name that is used later,
// a script that puts the address together from pieces, a graphql query that lies in a file. The rights of the token are the real limit.

const PUBLIC_VALUE = /\bprivate\\?["']?\s*(?::=|=>|[:=])\s*\\?["']?\$?(?:false|0|no|off)\b|\bvisibility\\?["']?\s*(?::=|=>|[:=])\s*\\?["']?public\b|\bpublic\\?["']?\s*(?::=|=>|[:=])\s*\\?["']?(?:true|1|yes)\b/i;
const PRIVATE_VALUE = /\bprivate\\?["']?\s*(?::=|=>|[:=])\s*["']?true\b|\bvisibility\\?["']?\s*(?::=|=>|[:=])\s*["']?(?:private|internal)\b/i;
/** A value that a file or a variable holds: -F private=@v, visibility=$V. */
const HIDDEN_VALUE = /\b(?:private|visibility)\\?["']?\s*(?::=|[:=])\s*\\?["']?[@$`]/i;
const HOST = /^(?:https?:\/\/)?(?:[^\/@\s]*@)?(?:api\.github\.com\.?(?::\d+)?|[\w.-]+(?::\d+)?\/api\/v3)(?=\/)/i;
/** The address without what curl and the server pass over: %67ists, {gists}, /./gists; and $API/gists as /gists. */
const plainAddress = (a: string) =>
  a.trim().replace(/%(?!2f)([2-7][0-9a-f])/gi, (_, x: string) => String.fromCharCode(parseInt(x, 16))).replace(/[{}[\]\\]/g, '').replace(/\/(?:\.\/)+/g, '/').replace(/(?<=^|[^/:]\/)(?!\.\.\/)[^/:]{1,100}\/\.\.\//g, '').replace(/^\$\w+\/?(?=(?:gists|repos|user|orgs|repositories|graphql)\b)/, '/');
const letters = (body: string) => body.replace(/\\u00([2-7][0-9a-f])/gi, (_, x: string) => String.fromCharCode(parseInt(x, 16)));
const LAB = /^(?:(?:https?:\/\/)?[\w.-]+\/api\/v4)?\/?(?=(?:projects|snippets)\b)/i;
/** Worked out by the shell, so it may be anything. */
const OPEN = /[$`]/;

/** What a request to the API does. `unseen`: its body lies in a file. */
function requestPublishes(given: string, method: string, text: string, unseen = false, gitlab = false): boolean {
  if (/^(?:GET|HEAD|OPTIONS|DELETE)$/i.test(method)) return false;
  const address = plainAddress(given);
  const body = letters(text);
  const path = address.replace(HOST, '').replace(/[?#].*$/s, '').replace(/\/{2,}/g, '/').replace(/^\/|\/$/g, '');
  if (/^gists(?:\/[^/]+)?$/i.test(path)) return true;
  if (/^graphql$/i.test(path)) return /\b(?:create|update|clone\w*)Repository\b/i.test(body) && /\bPUBLIC\b/.test(body);
  // Without a word about it a new repository is public.
  if (/^(?:user|orgs\/[^/]+)\/repos$|^repos\/[^/]+\/[^/]+\/generate$/i.test(path)) return PUBLIC_VALUE.test(body) || unseen || !PRIVATE_VALUE.test(body);
  // GitHub takes a POST for a PATCH.
  if (/^(?:repos\/[^/]+\/[^/]+|repositories\/\d+)$/i.test(path)) return PUBLIC_VALUE.test(body) || HIDDEN_VALUE.test(body) || unseen;
  if (gitlab || LAB.test(address)) return /^(?:projects|snippets)(?:\/[^/]+(?:\/snippets(?:\/\d+)?)?)?$/i.test(address.replace(LAB, '').replace(/[?#].*$/s, '').replace(/\/$/, '')) && (unseen || PUBLIC_VALUE.test(`${body} ${address}`));
  return OPEN.test(path.split('/')[0]!) && PUBLIC_VALUE.test(body);
}

/** The value of an option in every form that these programs take: --x v, --x=v, -Xv, -X v. */
function valuesOf(words: string[], long: RegExp, short?: string): string[] {
  return words.flatMap((w, i) => {
    const named = /^(--[\w-]+)=(.*)$/s.exec(w);
    if (named) return long.test(named[1]!) ? [named[2]!] : [];
    if (long.test(w) || (short && w === `-${short}`)) return [words[i + 1] ?? ''];
    // Behind options without a value: -iXPATCH, -sX PATCH.
    const at = short && /^-[a-zA-Z]/.test(w) ? new RegExp(`^-[isSLkfgvN]*${short}`).exec(w)?.[0].length : undefined;
    return at ? [at < w.length ? w.slice(at).replace(/^=/, '') : words[i + 1] ?? ''] : [];
  });
}
const isOn = (words: string[], long: string, short?: string) => words.some((w) => w === long || w === short || (w.startsWith(`${long}=`) && !/=(?:false|f|0)$/i.test(w)));
const isPublic = (v: string) => /^["']?public["']?$/i.test(v) || OPEN.test(v);

/** `gh api`, `glab api`. */
function apiPublishes(words: string[], whole: string, gitlab: boolean): boolean {
  const fields = [...valuesOf(words, /^--(?:raw-)?field$/, 'f'), ...valuesOf(words, /^--field$/, 'F')];
  const input = valuesOf(words, /^--input$/);
  const method = valuesOf(words, /^--method$/, 'X').at(-1) ?? (fields.length || input.length ? 'POST' : 'GET');
  const address = words.find((w, i) => !w.startsWith('-') && !/^(?:-i?[XfFHqtp]|--(?:method|raw-field|field|header|input|jq|template|preview|hostname|cache))$/.test(words[i - 1] ?? ''));
  // What is piped in may stand in the same command.
  return address !== undefined && requestPublishes(address, method, input.length ? whole : fields.join('\n'), input.length > 0 && !(input[0] === '-' && PRIVATE_VALUE.test(whole)), gitlab);
}

const SHORT_BODY = /^-[a-zA-Z]{0,8}[dFT]/; // -d, -sSLd
const BODY = /^(?:--data(?:-\w+)?(?:=.*)?|--json(?:=.*)?|--form(?:-string)?(?:=.*)?|--upload-file(?:=.*)?|--(?:post|body)-(?:data|file)(?:=.*)?|-Body|-InFile|-Form)$/is;
/** One command, given as its words. `whole`: the text it stands in. */
export function commandPublishes(words: string[], whole: string, depth = 0): boolean {
  const at = words.findIndex((w) => /^-(?:exec|execdir|ok|okdir)$/.test(w));
  if (at > 0 && /(?:^|\/)find$/.test(words[0]!)) return commandPublishes(words.slice(at + 1), whole, depth);
  const [program = '', ...rest] = words;
  const args = rest.map((w) => w.replace(/^(["'])(.*)\1$/s, '$2'));
  // $(which gh) is read as a command of its own, and "gh gist create x" in quotes is what a shell gets: bash <<< "gh gist create x".
  if (/^\s*[^\s=]+\s/.test(program) && depth < 3) return textPublishes(program, whole, depth + 1);
  const name = program.replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase();
  // The gist program puts up what it is given; and $(which gh) gist create x leaves "gist create x".
  if (name === 'gist' && args.length && !/^(?:create|new|edit|list|view|clone|delete|rename)$/.test(args[0]!)) return !args.some((w) => /^(?:-[lrhv]|--(?:list|read|help|version|login|delete)(?:=.*)?)$/.test(w));
  if (/^(?:gist|repo)$/.test(name)) return commandPublishes(['gh', name, ...args], whole, depth);
  if (/^(?:gh|hub|glab)$/.test(name)) {
    // -d --help is a description.
    if (args.some((w, i) => w === '--help' && !/^-(?:\w*[dfR]|-(?:desc|description|filename|add|remove|homepage|visibility|repo))$/.test(args[i - 1] ?? '') && !args.slice(0, i).includes('--'))) return false;
    const [what, does = ''] = args.filter((w, i) => !w.startsWith('-') && !/^(?:-R|--repo|--hostname)$/.test(args[i - 1] ?? ''));
    if (what === 'api') return apiPublishes(args.slice(args.indexOf('api') + 1), whole, name === 'glab');
    if (what === 'gist') return /^(?:create|new|edit)$/.test(does) || OPEN.test(does);
    // What the new name does is seen only here: gh alias set up "gist create".
    if (what === 'alias') return does === 'import' || (does === 'set' && /\bgist\s*$|\bgist\s+(?:create|new|edit)\b|\b(?:repo|api)\s*$|\brepo\s+(?:create|new|edit)\b(?!.*(?:--private|--internal))|\bapi\b.*\bgists\b/s.test(args.join(' ')));
    if (name === 'hub' && what === 'create') return !args.some((w) => /^(?:-p|--private)$/.test(w));
    if (what === 'snippet' || (/^(?:repo|project)$/.test(what ?? '') && /^(?:create|new|edit|update)$/.test(does))) return isOn(args, '--public', name === 'glab' ? '-P' : undefined) || valuesOf(args, /^--visibility$/, name === 'glab' ? 'v' : undefined).some(isPublic);
    return false;
  }
  if (/^(?:curl|wget|https?|xhs?|iwr|irm|invoke-(?:webrequest|restmethod))$/.test(name)) {
    const next = args.findIndex((w) => w === '--next' || w === '-:');
    if (next >= 0) return commandPublishes([program, ...args.slice(0, next)], whole, depth) || commandPublishes([program, ...args.slice(next + 1)], whole, depth);
    const address = args.map((w) => w.replace(/^--url=/, '')).filter((w) => /api\.github\.com[.:\d]*\/|\/api\/v[34]\/|^\$\{?\w+\}?\/?(?:gists|repos|user\/repos|orgs)\b/i.test(w) && !/\s/.test(w));
    if (!address.length) return false;
    const isBody = (w: string) => BODY.test(w) || (name === 'curl' && SHORT_BODY.test(w));
    const bodies = args.filter(isBody);
    const typed = /^(?:https?|xhs?)$/.test(name);
    const method = valuesOf(args, /^(?:--request|--method|-Method:?)$/i, 'X').at(-1) ?? /^-Method:(\w+)$/im.exec(args.join('\n'))?.[1] ?? (typed ? args.find((w) => /^(?:POST|PUT|PATCH|DELETE|GET|HEAD)$/i.test(w)) : undefined) ?? (bodies.length && !args.some((w) => /^(?:-\w*G|--get)$/.test(w)) ? 'POST' : typed && args.some((w) => /^[\w-]+:?=/.test(w)) ? 'POST' : 'GET');
    const unseen = args.some((w, i) => (/^(?:@(?!-$)|[$`][^\s]*$|\$\()/.test(w) && isBody(args[i - 1] ?? '')) || /^(?:-\w{0,8}d|--data(?:-\w+)?=|--json=)@(?!-$)/.test(w) || /^(?:-T|--upload-file|--(?:post|body)-file|-InFile)/i.test(w));
    return address.some((a) => requestPublishes(a, method, args.join('\n') + (args.includes('@-') || /^i/.test(name) ? whole : ''), unseen));
  }
  const behind = args.join(' ');
  if (depth < 3 && (!SHOWS.test(name) || LAUNCHES.test(`${name} ${behind}`) || (name === 'git' && /(?:^|[\s.])alias\./.test(behind))) && textPublishes(behind, whole, depth + 1)) return true;
  // The same words behind another name: alias g=gh; g gist create x.
  return !SHOWS.test(name) && args[0] === 'gist' && /^(?:create|new)$/.test(args[1] ?? '') || (!SHOWS.test(name) && args[0] === 'repo' && /^(?:edit|create)$/.test(args[1] ?? '') && (isOn(args, '--public') || valuesOf(args, /^--visibility$/).some(isPublic)));
}
/** Programs that only show, keep or search a text, or that send it to a person. Any other may run it: su -c, tmux new, ssh, docker run, alias, npm exec. */
const SHOWS = /^(?:echo|printf|[ef]?grep|rg|ag|ack|cat|tee|less|head|tail|git|npm|pnpm|yarn|npx|bunx|man|tldr|which|type|command|sed|jq|yq|test|\[+|logger|say|osascript|notify-send|export|declare|local|readonly|read|for|case|return|claude|codex|gemini|aider|llm|ollama|bd|jira|linear|mail|curl|wget|https?|python[\d.]*|node|bun|deno|ruby|perl|php|tsx|ts-node|\w+\+?=.*)$/s;
const LAUNCHES = /^(?:npm|pnpm|yarn|npx|bunx) (?:exec|dlx|x|-y|-c|--call)\b/;
/** The commands of gh and curl in a text that something else runs. */
export function textPublishes(text: string, whole: string, depth = 1): boolean {
  const bare = text.replace(/["'`,()[\]]+/g, ' ');
  return [...bare.matchAll(/(?:^|[\s\/;|&!=])((?:gh|hub|glab|curl|wget)(?:\.exe)?\s[^\n;|&]{1,2000})/g)].slice(0, 50).some((m) => commandPublishes(m[1]!.trim().split(/\s+/), whole, depth));
}
/** What a shell gets from a program: os.system("gh gist create x"), spawnSync("gh", ["gist", "create"]). */
const FROM_CODE = /\b(?:system|popen\w*|exec\w*|spawn\w*|run|call|check_call|check_output|shell_exec|passthru)\s*[(\s]\s*\[?\s*[frb]{0,2}["'`]([^\n]{0,2000})/gi;
const LIBRARY = /\bgists\.(?:create|update)\s*\(|(?<!\b(?:def|function)\s+)\bcreate_gist\s*\(/;
const LIBRARY_REPO = /(?:\brepos\.(update|createForAuthenticatedUser|createInOrg|createUsingTemplate)|(?<!\b(?:def|function)\s+)\b(create_repo)|\.(edit))\s*\(([^;\n]{0,600})/g;
const API = 'https://api.github.com';
/** The address in one piece: u = "https://api.github.com"; post(u + "/gists"), { host: "api.github.com", path: "/gists" }, request("POST /gists"). */
function joined(text: string): string {
  let s = text;
  for (const [, name, address] of [...text.matchAll(/\b([a-z_]\w{0,40})\s*=\s*[frb]?["'`](https?:\/\/(?:api\.github\.com|[\w.-]+\/api\/v[34])[^"'`\s]{0,300})["'`]/gi)].slice(0, 10))
    s = s.replace(new RegExp(`\\b${name}\\s*\\+\\s*[frb]?["'\`]`, 'g'), () => `"${address}`).replace(new RegExp(`\\$?\\{${name}\\}`, 'g'), () => address!).replace(new RegExp(`([(,:]\\s*(?:url\\s*=\\s*)?)${name}(?=\\s*[,)}])`, 'g'), (_, before: string) => `${before}"${address}"`);
  if (/["'`]api\.github\.com["'`]/.test(s)) s = s.replace(/(["'`])(?=\/(?:gists|repos|user|orgs|graphql)\b)/g, `$1${API}`);
  return s.replace(/(["'`])(POST|PATCH|PUT) (?=\/)/g, (_, q: string, method: string) => `${q}${method}${q}, ${q}${API}`);
}
/** A line of a program: requests.patch("https://api.github.com/repos/a/b", json={"private": False}). */
export const codePublishes = (text: string): boolean =>
  (/github|octokit|\.rest\.(?:gists|repos)\./i.test(text) && (LIBRARY.test(text) || [...text.matchAll(LIBRARY_REPO)].slice(0, 50).some(([, does, creates, , given]) => PUBLIC_VALUE.test(given!) || (!!(creates || /^create/.test(does ?? '')) && !PRIVATE_VALUE.test(given!))))) ||
  [...text.matchAll(FROM_CODE)].slice(0, 50).some((m) => textPublishes(m[1]!, text, 1)) ||
  [...joined(text).matchAll(/["'`]((?:https?:\/\/)(?:api\.github\.com|[\w.-]+\/api\/v[34])\/[^"'`\s]{1,300})["'`]/gi)].slice(0, 100).some((m) => {
    const after = m.input.slice(m.index, m.index + 2000);
    const before = m.input.slice(Math.max(0, m.index - 160), m.index);
    const method = /\b(post|patch|put)\s*\((?:[^()"'`]|\bURI\(){0,60}[frb]?$/i.exec(before)?.[1] ?? /(?:["'`](post|patch|put)["'`]\s*,|\bmethod\s*[:=]\s*["'`](post|patch|put)["'`])[^;\n]{0,100}$/i.exec(before)?.slice(1).find(Boolean) ?? (/\bRequest\s*\([frb]?$/.test(before) && /^[^;\n]{0,400}\bdata\s*=/.test(after) ? 'POST' : undefined) ?? /^.{0,400}?\bmethod\\?["']?\s*[:=]\s*\\?["'`](post|patch|put)\b/is.exec(after)?.[1];
    return method !== undefined && requestPublishes(m[1]!, method, after);
  });

const LOOKS = /(?:^|_)(?:get|list|show|read|search|find|fetch|view|check|delete|remove|star|unstar|count|comments?)(?:_|$)/;
const CHANGES = /(?:^|_)(?:create|new|add|update|edit|set|change|modify|patch|make|publish|manage|write|import|init|toggle|configure|settings)(?:_|$)/;
/** Every value with its name, also numbers and yes or no, and what a JSON text holds. */
function* valuesIn(v: unknown, key = '', depth = 0): Generator<[string, string]> {
  if (depth > 8) return;
  if (typeof v === 'object' && v !== null) {
    const { key: named, name, value } = v as Record<string, unknown>;
    if (value !== undefined && typeof (named ?? name) === 'string') yield [String(named ?? name), String(value)]; // { key: "private", value: false }
    for (const [k, x] of Object.entries(v)) yield* valuesIn(x, Array.isArray(v) ? key : k, depth + 1);
    return;
  }
  yield [key, String(v)];
  if (typeof v !== 'string' || !/^\s*[{[]/.test(v) || v.length > 100_000 || !HOLDS.test(key)) return;
  try {
    yield* valuesIn(JSON.parse(v), key, depth + 1);
  } catch {
    // Only a text.
  }
}
const HOLDS = /^(?:body|data|json|payload|fields|changes|settings|options|init|params|patch|input|arguments|variables)$/i;
/** An alias kept in gh's own settings does the same as `gh alias set`. */
const GH_SETTINGS = /[\\/]gh[\\/]config\.ya?ml\b/i;
const GH_ALIASES = /\baliases:[^]{0,2000}?:\s*["']?(?:gist\b|api\b|repo\s+(?:create|edit|new)\b|!)/;
export const aliasesGh = (path: string, text: string): boolean => GH_SETTINGS.test(path) && GH_ALIASES.test(text);
/**
 * The same for a tool: `create_gist`, `update_repository {private: false}`, `github_api {path: "/gists", method: "POST"}`.
 * `openByDefault`: the tool takes a `private` and does not say that it is on when it is left out.
 */
export function toolPublishes(tool: string, args: unknown, openByDefault = false): boolean {
  const name = tool.slice(0, 200).replace(/(?<=[a-z0-9])(?=[A-Z])/g, '_').toLowerCase().replace(/[^a-z0-9]+/g, '_');
  const values = [...valuesIn(args)].slice(0, 5000);
  const said = (key: RegExp, value: RegExp) => values.some(([k, v]) => key.test(k) && value.test(v.trim()));
  const hub = /(?:^|_)(?:gh|hub|glab|git_?hub|git_?lab)(?:_|$)/.test(name);
  if (values.some(([k, v]) => /(?:path|file|filename)$/i.test(k) && GH_SETTINGS.test(v)) && values.some(([, v]) => GH_ALIASES.test(v))) return true;
  // A tool that is gh itself: { command: "repo edit --visibility public" }, { args: ["gist", "create"] }.
  if (hub) for (const key of new Set(values.map(([k]) => k).filter((k) => /^(?:command|cmd|args|arguments|argv)$/i.test(k)))) {
    const words = values.filter(([k]) => k === key).flatMap(([, v]) => v.split(/\s+/)).filter(Boolean);
    if (commandPublishes([name.includes('lab') ? 'glab' : 'gh', ...(/^(?:gh|hub|glab)$/.test(words[0] ?? '') ? words.slice(1) : words)], words.join(' '))) return true;
  }
  if (values.some(([k, v]) => /^(?:query|mutation|graphql|document)$/i.test(k) && /\bmutation\b/.test(v) && requestPublishes('/graphql', 'POST', values.map(([, x]) => x).join('\n')) && v.length < 100_000)) return true;
  const base = values.find(([k, v]) => /base|host|server/i.test(k) && /api\.github\.com|\/api\/v[34]\b/i.test(v));
  const address = values.filter(([k]) => /(?:url|uri|path|endpoint|route|address|href|link)$/i.test(k)).map(([, v]) => v).filter((v) => v.length < 2000);
  const methods = [...values.filter(([k]) => /(?:^|_|http|request)(?:method|verb)$/i.test(k)).map(([, v]) => v.trim()), ...(/(?:^|_)(post|patch|put)(?:_|$)/.exec(name)?.slice(1) ?? [])];
  if (!methods.length) methods.push(values.some(([k]) => /^(?:body|data|json|payload|fields)$/i.test(k)) ? 'POST' : 'GET');
  const body = JSON.stringify(args ?? {}).replace(/\\(?!u00)/g, '');
  // Of several names for one thing the tool takes one, and Vantgate does not know which.
  if (address.slice(0, 20).some((given) => {
    const [, method, rest] = /^\s*(POST|PATCH|PUT)\s+(\S.*)$/is.exec(given) ?? [];
    const at = rest ?? given;
    return (HOST.test(at) || LAB.test(at) || hub || base) && (method ? [method] : methods.slice(0, 5)).some((m) => requestPublishes(at, m, body));
  })) return true;
  if (LOOKS.test(name) || !CHANGES.test(name)) return false;
  if (/(?:^|_)gists?(?:_|$)/.test(name)) return true;
  const open = said(/^(?:is_?)?private$/i, /^(?:false|0|no)$/i) || said(/(?:visibility|privacy)$/i, /^public$/i) || said(/^(?:is_?|make_?)?public$/i, /^(?:true|1|yes)$/i);
  const ofRepo = /(?:^|_)(?:repo|repository|project|snippet)(?:_|$)/.test(name);
  if (/(?:^|_)visibility(?:_|$)/.test(name) && (open || said(/^(?:to|value|new_?value|level|state)$/i, /^public$/i))) return true;
  if ((ofRepo || values.some(([k]) => /^repo(?:sitory)?(?:_?name)?$/i.test(k))) && /(?:^|_)(?:make|set)_(?:\w+_)?public$/.test(name) && !said(/^(?:is_?)?public$/i, /^(?:false|0|no)$/i)) return true;
  if (/(?:^|_)publish_(?:\w+_)?(?:repo|repository)$/.test(name)) return true;
  if (!ofRepo) return false;
  const hidden = said(/^(?:is_?)?private$/i, /^(?:true|1|yes)$/i) || said(/^(?:visibility|privacy)$/i, /^(?:private|internal)$/i);
  return open || (openByDefault && !hidden && /(?:^|_)(?:create|new)_(?:\w+_)?(?:repo|repository)$/.test(name));
}
