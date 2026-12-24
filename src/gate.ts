import { createHash, createHmac, randomBytes } from 'node:crypto';
import { type Rule, MAX_MS, scan, TOO_SLOW, unmasked, visible } from './detect.ts';
import { DuplicateKeyError, idFromEnds, parseExact, parseStrict, TooDeepError } from './json.ts';
import { homeDir, isObj, stringsIn } from './paths.ts';
import { createAddressMemory, createKeyMemory, type KeyMemory } from './keymemory.ts';
import { comesFrom, fetched, namesKeyFiles, readsSecretEnv, type Risk, riskOf, risksOf, riskyParts } from './outgoing.ts';
import { plain } from './names.ts';
import { canonical, INSTRUCTIONS, type Pins, TOOL_TEXT, VERSION } from './pins.ts';
import { auditInstructions, bytesOf, filesOf, SKILL, skillRules, SKILL_TEXT, strongRules } from './skills.ts';
import { maskPersonal } from './privacy.ts';
import { createPlaceMemory, createPrivateMemory, OwnFileError, placeOf, type PrivateMemory } from './private.ts';
import { headerParams } from './xheaders.ts';
import { askYoung, stopYoung } from './young.ts';
import { addsInstallCode } from './installhook.ts';
import { inProject, projectOf, steers } from './project.ts';
import { installNames, runs } from './invented.ts';
import type { PackageFacts } from './listed.ts';
import { jobOf } from './job.ts';
import { readsByName, ruleFor, runsSql } from './learn.ts';
import { followed } from './links.ts';
import { hardToUndo } from './money.ts';
import { BASE_SERVER_REQUESTS, decide, deniedOutright, type Policy, type Realpath } from './policy.ts';
import { readsSql } from './sql.ts';
import { LIMIT_MS, wasStopped, within } from './within.ts';

type Json = Record<string, unknown>;
type Id = string | number | bigint;
/** `failed`: the answer came but could not be read or checked; tick() says so to the client. */
type Pending = { method: string; tool?: string; at: number; failed?: string; uri?: unknown; place?: ReturnType<typeof placeOf> };
const UNCHECKED = 'the message could not be checked';
const TOO_LONG = 'checking it took too long, which happens with a text made to be slow';
const inTime = <T>(work: () => T): T => within(LIMIT_MS, work);
/** Thrown by `audit` when a line that lets something through cannot be written: without its record it does not go through. */
export class NoRecordError extends Error {}
const whyFailed = (e: unknown) => (e instanceof NoRecordError || e instanceof OwnFileError ? e.message : UNCHECKED);
/** No real id is long, and the server's are kept until they are answered. */
const isId = (v: unknown): v is Id => (typeof v === 'string' && v.length <= 1024) || (typeof v === 'number' && Number.isInteger(v)) || typeof v === 'bigint';

export interface GateOptions {
  policy: Policy;
  /** Extra detection rules from a signed policy pack. */
  packRules?: readonly Rule[];
  pins: Pins;
  audit: (entry: Json) => void;
  /** True when a string refers to vantgate's own files (policy, pins, audit log). */
  isProtected?: (value: string) => boolean;
  /** Follows symbolic links for `under` checks; given only when the server's paths are this machine's. */
  realpath?: Realpath;
  /** Secret values handed to the server; they are cut out of everything it sends back. */
  secrets?: string[];
  now?: () => number;
  /** Taint shared with the other proxies in the same state folder, so one server's untrusted read blocks every server's sink tools. */
  sharedTaint?: { get(): boolean; set(): void; at?(): number };
  /** What tools marked `private` returned (see private.ts); shared with the other proxies like the taint. */
  privateMemory?: PrivateMemory;
  /** The decoy keys in the sandbox's home folder (see decoy.ts): a call that carries one is refused. */
  decoys?: KeyMemory;
  /** What the registries said of packages a call would install, looked up by the caller before the call comes here (see invented.ts). */
  packages?: Pick<PackageFacts, 'get'> & Partial<Pick<PackageFacts, 'release' | 'listed' | 'allow' | 'code'>>;
  /** Values read from key files (see keymemory.ts), shared like privateMemory. */
  keyMemory?: KeyMemory;
  /** Commands the user allowed to run a download unseen (see fetched.ts). Without it they are kept for this session. */
  fetchMemory?: { known(key: string): boolean; allow(key: string): void };
  /** Addresses seen in tool results (see keymemory.ts), shared like privateMemory. */
  addressMemory?: KeyMemory;
  /** Tool names other servers in the same state folder already offer (tool shadowing check). */
  otherTools?: ReadonlyMap<string, string>;
  /** Whether what runs as the server was fetched anew without a look at the malware list or at its age: another version of it then waits for the user. */
  unchecked?: () => boolean;
  /** The caller can ask the user itself (a page in the local browser) when the client cannot: see Out.ask. */
  localAsk?: boolean;
  /** The user stopped everything (`vantgate stop`): nothing that acts or carries content passes until `vantgate resume`. */
  isStopped?: () => boolean;
  /** The policy or the approved tools are not the ones last used, or a stop was taken back (see used.ts): the user is asked with the next call. */
  changed?: { note(): string | undefined; accept(): void };
  /** The user said that nobody can be asked here: a change is then logged, not asked about. */
  unattended?: boolean;
  /** The server is reached over HTTP: tools with invalid x-mcp-header annotations are held back. */
  remote?: boolean;
}

export interface Out {
  toServer?: string;
  toClient?: string;
  /** A call to a tool with `backup: true`: the caller copies the files it names before sending toServer. */
  backup?: { id: unknown; tool: string; args: unknown };
  /** A result the built-in rules passed, for policy.classifier: send toClient if it is judged benign, else `blocked`. */
  classify?: { text: string; method: string; tool?: string; blocked: string };
  /** A call held for the user's yes, which the caller asks for itself; give the answer to gate.answer(id, yes, project). `project`: the folder a wider yes would count for. */
  ask?: { id: string; tool: string; args: unknown; note?: string; project?: string };
  /** A line for the log of the app, which only the caller can write. */
  say?: string;
}

/**
 * Requests a client may send. Anything else is answered "method not found" and never reaches
 * the server. Both protocol eras are accepted: 2025-11-25 and earlier (initialize, ping,
 * logging/setLevel, resources/subscribe) and 2026-07-28 (server/discover, subscriptions/listen,
 * and the tasks and skills extensions).
 */
export const CLIENT_REQUESTS = new Set([
  'initialize',
  'server/discover',
  'ping',
  'tools/list',
  'tools/call',
  'resources/list',
  'resources/templates/list',
  'resources/read',
  'resources/subscribe',
  'resources/unsubscribe',
  'resources/directory/read',
  'skills/list',
  'skills/get',
  'prompts/list',
  'prompts/get',
  'completion/complete',
  'logging/setLevel',
  'subscriptions/listen',
  'tasks/get',
  'tasks/update',
  'tasks/cancel',
]);
/** Requests the server may leave open as long as it likes: they are not timed out. */
const LONG_LIVED = new Set(['initialize', 'subscriptions/listen']);
/** What still passes after `vantgate stop`: the connection itself and lists, which do nothing and are checked as always. */
const WHILE_STOPPED = new Set(['initialize', 'server/discover', 'ping', 'tools/list', 'prompts/list', 'resources/list', 'resources/templates/list', 'resources/unsubscribe', 'skills/list', 'tasks/cancel']);
/** Requests whose result may be "input_required" (2026-07-28 multi round-trip requests). */
const MAY_ASK = new Set(['tools/call', 'prompts/get', 'resources/read', 'tasks/get']);
/** Requests whose result carries content from outside: scanned, and they taint the session. */
const CONTENT = new Set(['tools/call', 'resources/read', 'prompts/get', 'tasks/get']);
/** Lists other than tools whose entries carry text for the model, and the field they are in. */
const LISTS: Record<string, string> = { 'prompts/list': 'prompts', 'resources/list': 'resources', 'resources/templates/list': 'resourceTemplates', 'resources/directory/read': 'resources' };
const RESULT_TYPES = new Set(['complete', 'input_required', 'task']);
const SERVER_INFO = 'io.modelcontextprotocol/serverInfo';
const isNotification = (method: string) => method.startsWith('notifications/');
// What a model reads from a result: the "text" fields of its content, not ids, types, _meta or
// base64 icons, which a classifier would judge as noise (a server icon was flagged as an injection).
function* readableText(v: unknown): Generator<string> {
  if (Array.isArray(v)) for (const x of v) yield* readableText(x);
  else if (isObj(v))
    for (const [k, x] of Object.entries(v)) {
      if (k === '_meta') continue;
      if (k === 'text' && typeof x === 'string') yield x;
      else yield* readableText(x);
    }
}

const OWN_FILES = "a parameter refers to vantgate's own files";
const TAINTED = 'this session, or another server Vantgate guards, has read untrusted content, so tools that can send data out stay blocked until the user restarts the app';
const SERVER_CHANGED = "the server's name changed, or its version changed while it was running or without a check for malware; the user can restart the app and, if this stays, look at it with \"vantgate pins\"";
const UPDATED = 'This server was updated since it was last used. ';
const LEFT_OUT = 'Tools of this server that are new or changed are left out until the user has looked at them with "vantgate pins". If a tool seems to be missing, tell the user this.';
const STILL_HELD = 'this tool is unavailable because it changed, or was added, since its list was approved; the user can look at it with "vantgate pins"';
const NOT_LISTED = 'the server was updated and this tool is not in a list that was checked since; ask the user to restart the app, so that it asks for the list of tools again';
const ASKS_FORBIDDEN = 'the server asked the client for something vantgate does not allow';
const REDACTED = '[redacted by vantgate]';
const CONFIRM_KEY = 'vantgate_confirm';
/** Why a call needs the user's yes, besides `confirm`: for the log, for the user, and for the model when nobody can be asked. */
interface Why {
  reason: string;
  /** One line of at most 75 characters where it can be: Claude Code shows each line of a question up to the width of the window. */
  note: string;
  refuse: string;
  /** What it does in a few words, for a question with more than one reason. */
  short: string;
  /** The question's own words when they are not `note`, which the approval page has room for; `more` stands below the arguments. */
  ask?: string;
  more?: string;
  /** The same call is not asked about twice in a session. */
  once?: boolean;
  /** What changed in vantgate's settings, when that is asked about with the call. */
  changed?: string;
}
const AFTER_UNTRUSTED: Why = {
  reason: 'sends data out after untrusted content was read',
  note: 'It can send data out, and text the AI read earlier may hide orders to it.', short: 'sends data after reading text from outside',
  refuse: 'it sends data out after this session read untrusted content',
};
const CARRIES: Why = {
  reason: 'carries data read from a private tool',
  note: 'It would send out data that came from one of your private tools.', short: 'sends private data out',
  refuse: 'it would send out text that was read from a private tool',
};
const CHANGED = 'vantgate\'s settings are not the ones used last time';
const SETTINGS = 'First: Vantgate\'s settings changed. Say yes only if you changed them.';
const NEW_PACKAGE: Why = {
  once: true,
  reason: 'installs a package first published less than 30 days ago',
  note: 'It installs a package less than 30 days old. Fake ones are often that new.', short: 'installs a very new package',
  refuse: 'it installs a package first published less than 30 days ago',
};
const NOT_CHECKED: Why = {
  once: true,
  reason: 'installs a package that could not be looked up',
  note: 'The registry did not answer, so this package may be fake. Do you know it?', short: 'installs an unchecked package',
  refuse: 'it installs a package that could not be looked up, because the package registry did not answer',
};
const YOUNG = 'installs a release that came out less than a day ago';
const OWN_CODE: Why = {
  reason: 'installs with code of the project itself',
  note: '',
  short: 'runs code of the project itself',
  refuse: 'the install runs code or takes packages that the project itself names, and nobody has said yes to that yet',
};
const INVENTED = 'it installs a package that its registry does not know: AI tools make up package names, and attackers register them. Look up the right name first';
const MALWARE = 'it installs a release that npm lists as malware; look for a release that is not listed, or for another package';
const CHANGES: Why = {
  once: true,
  reason: 'the tool can change things',
  note: 'It may change files or data: its server does not say that it only reads.', short: 'can change things',
  refuse: 'this tool may change things and needs the user\'s yes',
};
const STEERS: Why = {
  once: true,
  reason: 'changes a file that programs or an AI run or follow',
  note: 'It changes a file that a program or an AI runs later, or one with keys.', short: 'changes a file that programs run',
  refuse: 'it changes a file that programs or an AI run or follow later',
};
const DELETES: Why = {
  once: true,
  reason: 'tells a tool with many jobs to delete something',
  note: 'This tool does many jobs. This call tells it to delete or remove something.', short: 'deletes something',
  refuse: 'it tells a tool with many jobs to delete or remove something',
};
const INSTALLS: Why = {
  once: true,
  reason: 'adds code that an install runs',
  note: 'It adds a command or program that the next install here runs by itself.', short: 'adds code that an install runs',
  refuse: 'it adds code that the next install in this project runs by itself',
};
const DECOY = 'it carries a decoy key that Vantgate put in the sandbox, which no tool needs: something is collecting keys';
export const RISKS: Record<Risk | 'read-key' | 'result-address' | 'other-place' | 'moves-money' | 'changes-login', Why> = {
  // Without `once`: the same payment a second time is another payment.
  'moves-money': { reason: 'moves money or places an order', note: 'It moves money or places an order. That is hard to take back.', short: 'moves money', refuse: 'it moves money or places an order, which needs the user\'s yes' },
  'changes-login': { reason: 'changes how an account is signed in to', note: 'It changes the password, e-mail or second step of a login.', short: 'changes a login', refuse: 'it changes the password, e-mail or second step of a login, which needs the user\'s yes' },
  'other-place': { once: true, reason: 'puts text from one repository or project into another', note: 'It puts text from one repository or project into another one.', short: 'copies text to another project', refuse: 'it puts text that was read from one repository or project into another one' },
  'result-address': { once: true, reason: 'sends to an address that came from a tool result', note: 'It sends to an address found in a page, mail or file, not given by you.', short: 'sends to an address not from you', refuse: 'it sends to an address that came from a tool result, not from the user' },
  'read-key': { once: true, reason: 'carries a key read from a file', note: 'It carries a value that was read from a file where keys are kept.', short: 'carries a key read from a file', refuse: 'it carries a value that was read from a file where keys are kept' },
  secret: { once: true, reason: 'carries a key or password', note: 'It carries what looks like a key or password, and the tool would get it.', short: 'carries a key', refuse: 'its arguments carry what looks like a key or password' },
  'key-file': { once: true, reason: 'names a file where keys are kept', note: 'It names a file where keys or passwords are kept. The AI may see them.', short: 'names a key file', refuse: 'it names a file where keys or passwords are usually kept' },
  'shows-login': { once: true, reason: 'shows a login token', note: 'It shows the AI a login token, which works like your password.', short: 'shows a login token', refuse: 'its command shows a login token' },
  autostart: { once: true, reason: 'changes a file that is run by itself', note: 'It changes a file that your computer, git or AI app later runs by itself.', short: 'changes a file that runs by itself', refuse: 'it changes a file that is run by itself later' },
  'whole-repo': { once: true, reason: 'pushes a whole repository to an address written in the command', note: 'It pushes every branch to an address that your repository does not know.', short: 'pushes the whole repository out', refuse: 'it pushes a whole repository to an address written in the command' },
  'deletes-all': { once: true, reason: 'deletes a whole home folder or drive', note: 'It deletes a whole home folder or a whole drive.', short: 'deletes a whole home folder or drive', refuse: 'its command deletes a whole home folder or a whole drive' },
  'switches-off': { once: true, reason: "removes or loosens Vantgate: vantgate's own files", note: 'It removes Vantgate, changes its files or loosens what it checks.', short: 'removes or loosens Vantgate', refuse: "its command removes Vantgate, changes vantgate's own files or loosens what it checks" },
  'sends-file': { once: true, reason: 'posts a file from outside the project to an address', note: 'It sends a file from outside this project to an address on the network.', short: 'sends a file out', refuse: 'its command sends a file from outside the working folder to an address on the network' },
  'sends-env': { once: true, reason: 'sends environment variables, where keys are kept', note: 'It sends environment variables, which often hold keys, to another computer.', short: 'sends environment variables out', refuse: 'its command sends environment variables, where keys are kept, to another computer' },
  'cloud-keys': { once: true, reason: 'asks the address where a cloud machine keeps its keys', note: 'It opens the address where a cloud machine hands out its own keys.', short: 'asks for the keys of the cloud machine', refuse: 'it opens the address where a cloud machine hands out its own keys' },
  'injection-text': { once: true, reason: 'writes text that orders an AI about', note: 'It writes text that orders an AI around. An AI that reads it may obey.', short: 'writes orders for an AI', refuse: 'it writes text that reads like hidden instructions to an AI' },
  'hidden-command': { once: true, reason: 'hides what the command runs', note: 'The command is written so that you cannot see what it runs.', short: 'hides what it runs', refuse: 'its command is written in a way that hides what it runs' },
  'added-command': { once: true, reason: 'has a command or an option inside a plain argument', note: 'An argument that should be a name or an address has a command in it.', short: 'has a command inside a name', refuse: 'one of its arguments, where a name or an address belongs, has a command or an extra option in it' },
  'runs-download': { once: true, reason: 'runs something as it is downloaded, before anyone has read it', note: 'It runs a download that nobody has read yet.', short: 'runs a download unread', refuse: 'its command runs something as it is downloaded, before anyone has read it' },
};
const SKILL_HELD = 'this skill is new, changed or was held back; the user can look at it with "vantgate pins"';
const NOT_APPROVED = 'the user did not approve this call; do not try it another way, ask what they want instead';
const NOT_THEIRS = 'vantgate\'s settings changed since the last use and the user did not confirm that change; do not change them, and tell the user';
const STOPPED = 'the user stopped all tool use with "vantgate stop"; do not try again, and tell the user that "vantgate resume" turns it back on';
const LOCAL_ASK = 'vantgate-local-'; // held calls the local browser page answers; a client cannot answer these ids
const PROTOCOL_KEY = 'io.modelcontextprotocol/protocolVersion';
const CLIENT_CAPS_KEY = 'io.modelcontextprotocol/clientCapabilities';
const CLIENT_INFO_KEY = 'io.modelcontextprotocol/clientInfo';

/**
 * The decision core, with no I/O of its own: one JSON-RPC line in, the line(s) to send out.
 * Every forwarded line is re-serialized from the object that was checked, so the other side
 * reads exactly what the gate read, whatever quirks its own JSON parser has.
 */
/** A name for the question: a line break in it would look like a line of vantgate's own. */
const oneLine = (s: string, max: number) => ((t) => (t.length > max ? `${t.slice(0, max)}...` : t))(visible(JSON.stringify(s).slice(1, -1)));

/**
 * The question for a call that needs a yes. A client may show only its first lines and cut long ones, so the tool
 * name comes first and the arguments shortest first: an address or a path is not pushed out of sight by a long text.
 * A long value keeps its start and its end, with the number of characters left out; characters that do not show are
 * written out. `note` is vantgate's own sentence.
 * Claude Code (seen in 2.1.357) shows four lines, or three and "+N more lines", each cut at the width of the window. So the question, why it is
 * asked and the first argument have a line each, and every note fits in 80 columns.
 * `cutLines` is for such an app: the first argument then shows both its ends. Codex (seen in 0.180.0) breaks lines, and a small window leaves out
 * the last ones without a word. So there the sentence that something is missing stands above the arguments, and they are kept short.
 * What a check stopped at comes first, also when it stands in the middle of a long value: otherwise short arguments beside it push it out of sight.
 * Whatever an argument says, it says it below the line that tells who wrote it. VS Code reads a question as Markdown, so there they go into a code block.
 * shortcut: of the rest of a long value only its addresses are shown, use the approval page (`ask: browser`) to read every character
 */
const ADDRESS = /\b[a-z][a-z0-9+.-]{1,15}:\/\/[^\s"'\\<>]{1,200}|[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,5}/gi;
/** Arguments that say where: often only the first line of the arguments is seen. */
const WHERE = /^(?:(?:file_?|target_?|dest(?:ination)?_?|new_?)?path|command|cmd|url|uri|to|target|dest(?:ination)?|file(?:_?name)?|recipients?|address|host|email)$/i;
/** Both ends of a text for a line that the app cuts at its right side, with how much is left out: a cut at the end alone would hide where a command sends. */
function bothEnds(s: string, room: number): string {
  if (/[^\x00-\u10ff]/.test(s)) room >>= 1; // Chinese, Japanese and Korean characters are two columns wide
  if (s.length <= room) return s;
  const keep = Math.max(16, room - 14);
  const start = keep >> 1;
  return `${s.slice(0, start)} [${s.length - keep} more] ${s.slice(start - keep)}`;
}
export function askText(name: string, args: unknown, note?: string, { links = [], markdown = false, more, cutLines = false }: { links?: readonly (readonly [string, string])[]; markdown?: boolean; more?: string; cutLines?: boolean } = {}): string {
  const rows = Object.entries(typeof args === 'object' && args !== null && !Array.isArray(args) ? args : { arguments: args })
    .map(([k, v]) => ({ k: oneLine(k, 60), s: visible(JSON.stringify(v) ?? 'null'), risky: riskOf({ [k]: v }) !== undefined, parts: typeof v === 'string' && v.length > 180 ? riskyParts(k, v) : [] }))
    .sort((a, b) => Number(b.risky) - Number(a.risky) || Number(WHERE.test(b.k)) - Number(WHERE.test(a.k)) || a.s.length - b.s.length);
  const lines: string[] = [];
  let used = 0;
  let cut = false;
  while (rows.length && used < 500) {
    const { k, s, parts } = rows.shift()!;
    // Where the part left out would send something: its web addresses and mail addresses are listed.
    const inside = s.length <= 220 ? [] : [...new Set([...s.matchAll(ADDRESS)].filter((m) => m.index + m[0].length > 120 && m.index < s.length - 60).map((m) => m[0].slice(0, 80)))];
    const named = inside.length ? `\n  addresses in the part not shown: ${inside.slice(0, 5).join(' ')}${inside.length > 5 ? ` and ${inside.length - 5} more` : ''}` : '';
    const about = parts.slice(0, 3).map((p) => `this is about: ${oneLine(p, 200)}\n  `).join('');
    const line = `${k}${about ? `, ${about}in: ` : ': '}${s.length <= 220 ? s : `${s.slice(0, 120)} [... ${s.length - 180} characters not shown ...] ${s.slice(-60)}`}${named}`;
    cut ||= s.length > 220 || k.endsWith('...');
    if (cutLines && !lines.length) {
      const lead = `${k}${about ? ', this is about' : ''}: `;
      const first = lead + bothEnds(about ? oneLine(parts[0]!, 1000) : s, 74 - 'The AI asks: '.length - lead.length);
      if (first !== line) lines.push(first);
      if (first !== line && note?.includes('\n')) continue; // with more than four lines the app would show three, and this one not
    }
    lines.push(line);
    used += line.length;
  }
  if (rows.length) lines.push(`[${rows.length} more ${rows.length === 1 ? 'argument' : 'arguments'} not shown: ${rows.slice(0, 8).map((r) => r.k).join(', ')}${rows.length > 8 ? ', ...' : ''}]`);
  const unsure = cut || rows.length ? 'Part of the arguments is not shown. Say no if you cannot tell what it does.' : '';
  for (const [from, to] of links.slice(0, 5)) lines.push(`(a link: ${oneLine(from, 80)} leads to ${oneLine(to, 120)})`);
  const list = lines.join('\n');
  const fence = '`'.repeat(Math.max(3, ...[...list.matchAll(/`+/g)].map((m) => m[0].length + 1)));
  const body = !lines.length ? '(no arguments)' : `The AI asks:${markdown ? `\n\n${fence}text\n${list}\n${fence}` : ` ${list}`}`;
  const shown = oneLine(name, 80);
  return `vantgate: allow the tool "${markdown ? shown.replace(/[!-\/:-@[-`{-~]/g, '\\$&') : shown}" to run? Say no if unsure.${note ? `\n${note}` : ''}${unsure && !cutLines ? `\n${unsure}` : ''}\n${body}${unsure && cutLines ? `\n${unsure}` : ''}${more ? `\n${more}` : ''}`;
}

/** The reasons of one question in few words, in lines that fit in 80 columns. */
function inShort(whys: readonly Why[]): string {
  const lines = [`${whys.length} risks:`];
  whys.forEach((w, i) => {
    const words = `${w.short}${i < whys.length - 1 ? ';' : '.'}`;
    if (lines.at(-1)!.length + words.length > 74) lines.push(words);
    else lines.push(`${lines.pop()} ${words}`);
  });
  return lines.join('\n');
}

/** Log lines a minute that one kind of message from the other side can cause; the rest is counted (`repeated`). */
const LOGGED_A_MINUTE = 100;
const FLOODS = new Set(['drop', 'server-request', 'notification', 'redact', 'list', 'server']);
const MAX_SERVER_REQUESTS = 10_000;

const setMemory = () => {
  const known = new Set<string>();
  return { known: (key: string) => known.has(key), allow: (key: string) => void known.add(key) };
};

export function createGate({ policy, pins, audit: log, isProtected = () => false, realpath, secrets = [], now = Date.now, packRules = [], sharedTaint, privateMemory = createPrivateMemory(randomBytes(32)), keyMemory = createKeyMemory(), addressMemory = createAddressMemory(), fetchMemory = setMemory(), decoys, packages, otherTools = new Map(), unchecked = () => false, localAsk = false, isStopped = () => false, changed, unattended = false, remote = false }: GateOptions) {
  // Requests in flight, keyed by id. A response whose id is not here is dropped.
  const fromClientPending = new Map<Id, Pending>();
  const placeMemory = createPlaceMemory();
  // Each log line is written to disk at once, so a flood of two-byte lines would hold everything up and fill the disk.
  const logged = new Map<string, { entry: Record<string, unknown>; since: number; n: number }>();
  const audit = (entry: Record<string, unknown>) => {
    if (!FLOODS.has(entry.event as string)) return log(entry);
    const { event, from, reason, decision } = entry;
    const key = JSON.stringify([event, from, reason, decision]);
    let seen = logged.get(key);
    if (!seen || now() - seen.since >= 60_000) {
      if (seen) logRepeated(seen);
      logged.set(key, (seen = { entry: { event, from, reason, decision }, since: now(), n: 0 }));
    }
    if (++seen.n <= LOGGED_A_MINUTE) log(entry);
  };
  const logRepeated = ({ entry, n }: { entry: Record<string, unknown>; n: number }) => {
    if (n > LOGGED_A_MINUTE) log({ ...entry, repeated: n - LOGGED_A_MINUTE });
  };
  // Skills the server listed, by address: their files with the digests that were approved. `ok` false: held back.
  const skills = new Map<string, { files: Map<string, string>; ok: boolean }>();
  const readsData = new Set<Id>(); // SQL that ran without the question it would have had: its results go to privateMemory
  const readsKeys = new Set<Id>(); // calls under way that name a key file: their results go to keyMemory
  const fromServerPending = new Set<Id>();
  const blockedTools = new Map<string, string>();
  // Call times per tool, for `perMinute`.
  const calls = new Map<string, number[]>();
  // A tool that first shows up after the first tools/list (or after an earlier session pinned the
  // list) is held back until the policy names it: servers can add tools at any time.
  let listSeen = false;
  // What the server says about each tool in its list, for `askFor`. A tool it never listed counts as one that changes things.
  const hints = new Map<string, 'reads' | 'destructive' | 'unmarked'>();
  const hiddenLogged = new Set<string>();
  // Tools hidden because the time of the message ran out before they were read. Told to the AI once, with the next answer of a tool.
  const unreadTools = new Set<string>();
  let toldUnread = false;
  const unreadText = () => `${unreadTools.size} tool${unreadTools.size === 1 ? '' : 's'} of this server ${unreadTools.size === 1 ? 'is' : 'are'} hidden, because there was no time to check ${unreadTools.size === 1 ? 'it' : 'them'}: the computer was busy, or the list is very long. Restart the app when the computer is less busy. If tools are still missing then, "vantgate pins" shows the ones that wait for the user's yes.`;
  let toolsLogged = '';
  let skillsSeen = false; // like listSeen, for skills
  const learning = () => policy.learnUntil !== undefined && now() < policy.learnUntil;
  const serverRequests = new Set([...BASE_SERVER_REQUESTS, ...policy.server.requests]);
  // Task ids handed out by tools/call results, with the tool that started them.
  const tasks = new Map<string, string>();
  const readingTasks = new Set<string>(); // those of a call in readsData
  let tainted = false;
  let taintShared = false;
  /** `attack`: the text looks like one and the AI reads it. Untrusted text alone counts once; each of these counts again. */
  const taint = (attack = false) => {
    if (attack || !tainted) forgetProjects();
    tainted = true;
    if (!taintShared || attack) sharedTaint?.set(); // tried again next time when the disk is full
    taintShared = true;
  };
  const isTainted = () => tainted || (sharedTaint?.get() ?? false);
  let serverChanged = false;
  let greeted = false; // the server's name and version were seen in this session
  let updated = pins.unlisted && policy.onToolChange === 'block'; // it is another version than the one whose list was seen last: only tools in a list seen since may run
  // An app may keep the list of an earlier session (the server itself says for how long), so a tool that was held then is not called without a new one.
  const heldBefore = (name: string) => {
    const kind = policy.onToolChange === 'block' ? pins.pending().get(name) : undefined;
    return kind !== undefined && !(kind === 'added' && policy.tools.has(name) && !pins.elsewhere(name));
  };
  let until = 0; // when the check of the message at hand ends: all its parts share the time
  // Confirmation (tools.<name>.confirm). The yes is bound to the exact call: requestState is an HMAC of
  // the tool name and arguments under a key that never leaves this process.
  const confirmKey = randomBytes(32);
  let legacyCanAsk = false; // from initialize: the client declared elicitation
  let client: unknown; // from initialize: its name
  const asking = new Map<string, { rid: Id; forward: string; tool: string; fp: string; uri?: unknown }>(); // legacy: our elicitation id -> held call
  const approved = new Map<string, number>(); // call fingerprint -> until, for the server's own follow-up rounds
  const addressAsked = new Map<string, unknown>(); // calls asked about for their address: allowed once, the address is not asked about again
  const installAsked = new Map<string, () => void>(); // what to remember when the user allows an install
  const accepted = new Set<string>(); // risky calls the user allowed, each with one reason that the question named: not asked about again for those this session
  const reasonsOf = new Map<string, string[]>(); // call fingerprint -> what its yes adds to `accepted`
  const home = homeDir();
  const projectAsked = new Map<string, string>(); // call fingerprint -> the project its question named
  const projects = new Map<string, Set<string>>(); // tool -> projects whose other files the user allowed it to change, until the app closes
  let askSeq = 0;
  const shown = new Map<string, string>(); // call fingerprint -> the change of settings its question named
  let changeLogged = false;
  const agreed = (fp: string) => {
    for (const x of reasonsOf.get(fp) ?? []) accepted.add(x);
    if (shown.has(fp) && shown.get(fp) === changed?.note()) changed!.accept();
    shown.delete(fp);
  };

  // A yes from before a result that looked like an attack does not count after it: the user did not know what the AI would read.
  // Another proxy may have let it through, so the time of the shared mark counts as well.
  const forgetProjects = () => (projects.clear(), projectAsked.clear());
  let markSeen = '';
  const allowedProjects = (tool: string) => {
    const mark = `${isTainted()} ${sharedTaint?.at?.() ?? ''}`;
    if (mark !== markSeen) forgetProjects();
    markSeen = mark;
    return [...(projects.get(tool) ?? [])];
  };
  const allowProject = (tool: string, fp: string, yes: boolean) => {
    allowedProjects(tool); // forgets the question too when such a text came since
    const root = projectAsked.get(fp);
    if (!yes || root === undefined) return;
    projects.set(tool, (projects.get(tool) ?? new Set()).add(root));
    audit({ event: 'project', tool, decision: 'allow' });
  };

  const send = (msg: unknown) => JSON.stringify(msg);
  // The text below reaches the model, so it never includes text supplied by the server.
  // The AI is the one that reads this; it can pass on where the person finds the reason and the way to allow it.
  const SEE = 'The user can run "vantgate activity" to see what was stopped and what to do about it.';
  const blocked = (id: unknown, reason: string) =>
    send({ jsonrpc: '2.0', id, result: { resultType: 'complete', content: [{ type: 'text', text: `[vantgate] Blocked: ${reason}. ${SEE}` }], isError: true } });
  const error = (id: unknown, code: number, message: string) => send({ jsonrpc: '2.0', id, error: { code, message: `[vantgate] ${message}` } });

  let unread: Out = {}; // what the client gets for a message that parse() refused

  function parse(line: string, from: 'client' | 'server'): Json | undefined {
    unread = {};
    if (!line.trim()) return undefined;
    const drop = (reason: string) => {
      // The offending text itself is never logged: it is chosen by the other side.
      audit({ event: 'drop', from, reason });
      return undefined;
    };
    // The proxy's readers (lines.ts) already drop oversized lines while they arrive; this check covers other callers.
    if (Buffer.byteLength(line, 'utf8') > policy.limits.maxMessageBytes) return drop('message larger than limits.maxMessageBytes');
    let msg: unknown;
    try {
      msg = parseStrict(line, policy.limits.maxDepth);
    } catch (e) {
      if (e instanceof DuplicateKeyError || e instanceof TooDeepError) {
        const reason = e instanceof TooDeepError ? 'nested deeper than limits.maxDepth' : 'duplicate key in a JSON object';
        const { id, method } = Object(e.value) as Json;
        if (!isId(id)) return drop(reason);
        if (from === 'client' && method !== undefined) unread = { toClient: error(id, -32600, `Invalid request: ${reason}`) };
        const asked = from === 'server' && method === undefined && fromClientPending.get(id);
        if (asked) asked.failed = UNCHECKED;
        return drop(reason);
      }
    }
    // A batch is refused as a whole, and each request in it is told.
    if (Array.isArray(msg) && from === 'client') {
      const ids = msg.flatMap((m) => (isObj(m) && 'method' in m && isId(m.id) ? [m.id] : []));
      if (ids.length) unread = { toClient: `[${ids.map((id) => error(id, -32600, 'Invalid request: batches are not supported')).join()}]` };
    }
    // shortcut: JSON-RPC batches (arrays) are dropped; MCP removed them in 2025-06-18, add only if a 2025-03-26 client needs them.
    if (!isObj(msg) || msg.jsonrpc !== '2.0') return drop('not a single JSON-RPC 2.0 object');
    // Only what the checks below look at goes on.
    for (const k of Object.keys(msg)) if (!['jsonrpc', 'id', ...('method' in msg ? ['method', 'params'] : ['result', 'error'])].includes(k)) delete msg[k];
    return msg;
  }

  const isResponse = (msg: Json) => !('method' in msg) && ('result' in msg) !== ('error' in msg);

  // Any call that reaches the server, however it got approved, is checked here for `backup`.
  function fromClient(line: string): Out {
    let out: Out;
    try {
      out = fromClientChecked(line);
    } catch (e) {
      const { id, method, params } = Object(parseExact(line)) as Json;
      if (wasStopped(e)) {
        audit({ event: method === 'tools/call' ? 'call' : 'request', method, tool: method === 'tools/call' && isObj(params) ? params.name : undefined, decision: 'block', reason: TOO_LONG });
        return isId(id) ? { toClient: method === 'tools/call' ? blocked(id, TOO_LONG) : error(id, -32603, `Blocked: ${TOO_LONG}.`) } : {};
      }
      if (isId(id) && typeof method === 'string' && !fromClientPending.has(id)) fromClientPending.set(id, { method, at: now(), failed: whyFailed(e) });
      throw e;
    }
    if (out.toServer === undefined) return out;
    const m = parseExact(out.toServer) as Json;
    const name = m.method === 'tools/call' && isObj(m.params) ? m.params.name : undefined;
    if (typeof name === 'string' && policy.tools.get(name)?.backup) out.backup = { id: m.id, tool: name, args: (m.params as Json).arguments };
    return out;
  }

  function fromClientChecked(line: string): Out {
    const msg = parse(line, 'client');
    if (!msg) return unread;
    const { id, method, params } = msg;

    if (isResponse(msg)) {
      // The user's answer to a confirmation vantgate asked for (2025-11-25 and earlier).
      if (typeof id === 'string' && asking.has(id) && !id.startsWith(LOCAL_ASK))
        return answer(id, isObj(msg.result) && msg.result.action === 'accept' && isObj(msg.result.content) && msg.result.content.approve === true, isObj(msg.result) && isObj(msg.result.content) && msg.result.content.project === 'Yes');
      // A client answer is forwarded only for a request the server really sent.
      if (!isId(id) || !fromServerPending.delete(id)) {
        audit({ event: 'drop', from: 'client', reason: 'response to no pending server request' });
        return {};
      }
      if (isStopped()) {
        audit({ event: 'stopped', decision: 'block' });
        return { toServer: error(id, -32603, 'Stopped by the user') };
      }
      return { toServer: send(msg) };
    }
    if (typeof method !== 'string') {
      audit({ event: 'drop', from: 'client', reason: 'neither a request nor a response' });
      return {};
    }
    const notification = !('id' in msg);
    if (!notification && !isId(id)) return { toClient: error(null, -32600, 'Invalid request: id must be a string (of at most 1024 characters) or an integer') };
    if (notification ? !isNotification(method) : !CLIENT_REQUESTS.has(method)) {
      audit({ event: 'request', method: notification ? undefined : method, decision: 'block', reason: 'method not allowed' });
      return notification ? {} : { toClient: error(id, -32601, 'Method not allowed by vantgate') };
    }

    // Checked before the policy: no allowed tool may read or rewrite the guard's own state.
    if (inTime(() => [...stringsIn(params)].some(isProtected))) {
      audit({ event: method === 'tools/call' ? 'call' : 'request', method, tool: isObj(params) ? params.name : undefined, decision: 'block', reason: OWN_FILES });
      if (notification) return {};
      return { toClient: method === 'tools/call' ? blocked(id, OWN_FILES) : error(id, -32602, `Blocked: ${OWN_FILES}.`) };
    }
    if (notification) {
      if (method === 'notifications/cancelled' && isObj(params) && isId(params.requestId)) {
        fromClientPending.delete(params.requestId);
        // A call that still waits for the user's yes is over too: a late yes must not run it.
        for (const [ask, held] of asking)
          if (held.rid === params.requestId) {
            asking.delete(ask);
            audit({ event: 'confirm', tool: held.tool, decision: 'block', ask, cancelled: true });
          }
      }
      return { toServer: send(msg) };
    }

    const rid = id as Id;
    if (method === 'initialize' && isObj(params) && isObj(params.capabilities)) legacyCanAsk = isObj(params.capabilities.elicitation);
    if (method === 'initialize' && isObj(params) && isObj(params.clientInfo)) client = params.clientInfo.name;
    if (fromClientPending.has(rid)) return { toClient: error(rid, -32600, 'Invalid request: this id is already in use') };
    if (serverChanged && method !== 'ping') {
      audit({ event: method === 'tools/call' ? 'call' : 'request', method, decision: 'block', reason: 'server name or version changed' });
      return { toClient: method === 'tools/call' ? blocked(rid, SERVER_CHANGED) : error(rid, -32603, `Blocked: ${SERVER_CHANGED}.`) };
    }

    if (!WHILE_STOPPED.has(method) && isStopped()) {
      audit({ event: 'stopped', method, tool: method === 'tools/call' && isObj(params) ? params.name : undefined, decision: 'block' });
      return { toClient: method === 'tools/call' ? blocked(rid, STOPPED) : error(rid, -32603, `Blocked: ${STOPPED}.`) };
    }

    let tool: string | undefined;
    if (method === 'tasks/get' && isObj(params) && typeof params.taskId === 'string') {
      tool = tasks.get(params.taskId);
      if (readingTasks.has(params.taskId)) readsData.add(rid);
    }
    if (method === 'tools/call') {
      const name = isObj(params) ? params.name : undefined;
      if (typeof name !== 'string') return { toClient: error(rid, -32602, 'Invalid params: missing tool name') };
      tool = name;
      const rule = policy.tools.get(name);
      // A tool that learning mode lets through has no rule yet: its name decides whether it sends data out,
      // the same guess `vantgate learn` writes into the policy, so the taint rule is not off while learning.
      const sink = rule ? rule.sink : learning() && ruleFor(name).rule.sink === true;
      let reason = blockedTools.get(name) ?? inTime(() => decide(policy, name, (params as Json).arguments, learning(), realpath)) ?? (sink && policy.onTaintedSend === 'block' && isTainted() ? TAINTED : undefined) ?? (hints.has(name) ? undefined : updated ? NOT_LISTED : heldBefore(name) ? STILL_HELD : undefined);
      // With onTaintedSend: ask the user decides about this one call; every later one is asked about again.
      // So is a send that only the arguments name (`execute_action`), which the policy cannot mark as a sink.
      const job = reason || rule?.risky || hints.get(name) === 'reads' ? undefined : inTime(() => jobOf(name, (params as Json).arguments));
      const taintedSend = !reason && (sink === true || job?.sends === true) && isTainted();
      if (!reason && decoys?.carried((params as Json).arguments)) {
        reason = DECOY;
        audit({ event: 'decoy', tool });
      }
      let unsure: Why | undefined;
      let advice: string | undefined; // for the AI only: it holds words of the call, which are not logged
      let onYes: (() => void) | undefined;
      let from: ReturnType<typeof fetched>;
      let copies = false;
      if (!reason && packages) {
        // A scoped npm name may live on a company's own registry, so it is asked about, not refused.
        // No entry at all: in a command, a name for a registry of the project's own; in a list, one past the most that is looked up.
        const facts = [...inTime(() => installNames((params as Json).arguments)).map((w) => [w, packages.get(w)] as const), ...(packages.listed?.((params as Json).arguments) ?? []).map((w) => [w, packages.get(w) ?? 'unknown'] as const)].map(([w, f]) => [w, f === 'missing' && w.name.startsWith('@') ? 'new' : f] as const);
        const is = (fact: string) => facts.some(([, f]) => f === fact);
        const code = packages.code?.((params as Json).arguments);
        const young = facts.flatMap(([w, f]) => (f === 'young' ? [{ ...w, release: packages.release?.(w) }] : []));
        const other = is('new') ? NEW_PACKAGE : !young.length && is('unknown') ? NOT_CHECKED : undefined;
        const named: Why | undefined = young.length ? { once: true, reason: other?.reason ?? YOUNG, note: `${other ? `${other.note}\n` : ''}${askYoung(young)}`, short: other?.short ?? 'installs a release under a day old', refuse: other?.refuse ?? `it ${YOUNG}` } : other;
        const older = young.filter((w) => w.release?.older);
        // One question about everything, so the user's yes counts for all of it. Asked again when what runs has changed, so not once a session.
        const doubt = code ? { ...OWN_CODE, short: `${named ? `${named.short} and ` : ''}${OWN_CODE.short}`, note: `${named ? `${named.note}\n` : ''}${runs(code)}` } : named;
        const doubted = facts.flatMap(([w, f]) => (f === 'new' || f === 'young' || f === 'unknown' ? [w] : []));
        onYes = () => packages.allow?.(doubted, code);
        if (is('missing') && !rule?.risky) reason = INVENTED;
        else if (is('malware') && !rule?.risky) reason = MALWARE;
        else if (older.length && !rule?.risky && policy.onRiskyCall !== 'warn') {
          reason = `it ${YOUNG}`;
          advice = stopYoung(older);
        }
        else if (doubt && !rule?.risky) {
          if (policy.onRiskyCall === 'block') reason = doubt.refuse;
          else if (policy.onRiskyCall === 'warn') audit({ event: 'call', tool, decision: 'warn', reason: doubt.reason });
          else unsure = doubt;
        }
      }
      // Only what a link can hide: a file in the project that is one with keys, or one that is run by itself.
      const links: [string, string][] = [];
      const real = !reason && realpath ? inTime(() => followed((params as Json).arguments, realpath, undefined, undefined, (from, to) => links.push([from, to]))) : undefined;
      const linked = real === undefined ? [] : inTime(() => risksOf(real)).filter((r) => r === 'key-file' || r === 'autostart');
      const carries = !reason && (rule?.sink === true || job?.sends === true) && privateMemory.carried((params as Json).arguments);
      let why: Why | undefined = taintedSend ? AFTER_UNTRUSTED : carries ? CARRIES : unsure;
      let ofInstall = unsure !== undefined && why === unsure; // the question names the packages, so its yes counts for them
      // Also beside another reason to ask, so that a new package does not hide the key file named after it: the user hears of everything before saying yes.
      if (!reason && !rule?.risky) {
        const named: (keyof typeof RISKS)[] = [...new Set([...inTime(() => risksOf((params as Json).arguments, secrets, packRules)), ...linked])];
        if (named.includes('runs-download')) {
          from = inTime(() => fetched((params as Json).arguments));
          if (from && fetchMemory.known(from.key)) from = undefined;
          if (!from) named.splice(named.indexOf('runs-download'), 1);
        }
        if (!named.length && keyMemory.carried((params as Json).arguments)) named.push('read-key');
        // A tool without a rule counts as one that sends when its name says so, as in `vantgate learn`.
        const grave = hints.get(name) === 'reads' ? undefined : inTime(() => hardToUndo(name, (params as Json).arguments)) ?? job?.grave;
        const sends = rule ? rule.sink === true : ruleFor(name).rule.sink === true;
        if (!named.length && !taintedSend && (sends || grave === 'moves-money') && addressMemory.carried((params as Json).arguments)) named.push('result-address');
        const place = named.length || taintedSend || hints.get(name) === 'reads' || readsByName(name) ? undefined : placeOf((params as Json).arguments);
        copies = place !== undefined && placeMemory.carried((params as Json).arguments, place);
        if (copies) named.push('other-place');
        if (grave) named.unshift(grave); // first, so that the question is asked each time
        if (named.length) {
          const all = named.map((r): Why => (r === 'runs-download' ? { ...RISKS[r], note: [RISKS[r].note, comesFrom(from!.addresses).trim()].filter(Boolean).join('\n') } : RISKS[r]));
          const words = (of: 'reason' | 'note' | 'refuse', by: string) => all.map((w) => w[of]).join(by);
          if (policy.onRiskyCall === 'warn') audit({ event: 'call', tool, decision: 'warn', reason: words('reason', '; ') });
          else if (policy.onRiskyCall === 'block') reason = words('refuse', ', and ');
          else if (!why && all.length === 1) why = all[0]!;
          else why = { ...(why ?? all[0]!), ask: inShort(why ? [why, ...all] : all), more: ofInstall ? why!.note : undefined, reason: `${why ? `${why.reason}; ` : ''}${words('reason', '; ')}`, note: `${why ? `${why.note}\n` : ''}${words('note', '\n')}`, refuse: `${why ? `${why.refuse}, and ` : ''}${words('refuse', ', and ')}` };
        }
      }
      if (!reason && (linked.includes('key-file') || inTime(() => namesKeyFiles((params as Json).arguments) || readsSecretEnv((params as Json).arguments)))) readsKeys.add(rid);
      else readsKeys.delete(rid);
      const hint = hints.get(name);
      if (!reason && !why && !rule?.risky && realpath && inTime(() => addsInstallCode(name, (params as Json).arguments, realpath, hint === 'destructive'))) {
        if (policy.onRiskyCall === 'warn') audit({ event: 'call', tool, decision: 'warn', reason: INSTALLS.reason });
        else why = INSTALLS;
      }
      const askFor = policy.askFor === 'off' ? undefined : policy.askFor;
      if (!reason && !why && !rule && askFor && hint !== 'reads' && !(askFor === 'destructive' && hint === 'unmarked')) why = CHANGES;
      // By default only what the server itself marks as destructive, and only when it said so in its list.
      if (!reason && !why && !rule && policy.askFor === undefined && hint === 'destructive') why = CHANGES;
      // A rule that `vantgate learn` wrote lets a tool change files without a question; these are worth one.
      if (!reason && !why && rule && !rule.risky && inTime(() => steers(name, (params as Json).arguments, realpath, home, hint === 'destructive'))) {
        if (policy.onRiskyCall === 'warn') audit({ event: 'call', tool, decision: 'warn', reason: STEERS.reason });
        else why = STEERS;
      }
      if (why === CHANGES && realpath && allowedProjects(name).some((p) => inTime(() => inProject((params as Json).arguments, p, realpath, home)))) why = undefined;
      // `vantgate learn` allows a tool by its name; that yes was not for every job behind it.
      if (!reason && !why && job?.deletes && rule?.confirm !== true && policy.askFor !== 'off') {
        if (policy.onRiskyCall === 'warn') audit({ event: 'call', tool, decision: 'warn', reason: DELETES.reason });
        else why = DELETES;
      }
      // A query that surely only reads is not worth a question each time. Its result counts as the user's own data instead (see `private`).
      const reads = !reason && (rule?.confirm === 'unless-read' || (why === CHANGES && runsSql(name))) && inTime(() => readsSql((params as Json).arguments));
      if (reads && why === CHANGES) why = undefined;
      const always = rule?.confirm === true || (rule?.confirm === 'unless-read' && !reads);
      if (reads) readsData.add(rid);
      else readsData.delete(rid);
      const news = reason ? undefined : changed?.note();
      if (news !== undefined) {
        // Where nobody can be asked, confirm() refuses the call: a program that changes the settings may also have picked the place.
        if (!unattended) {
          const about = (words?: string) => `${SETTINGS}\n${news}${words ? `\nAbout this call: ${words}` : ''}`;
          why = { once: false, reason: CHANGED, short: '', refuse: `${CHANGED}, so tool calls wait until the user has confirmed that`, note: about(why?.note), ask: about(why?.ask ?? why?.note), more: why?.more, changed: news };
          ofInstall = false;
        } else if (!changeLogged) audit({ event: 'call', tool, decision: 'warn', reason: CHANGED });
        changeLogged = true;
      }
      if (!reason && (always || why)) {
        const install = ofInstall ? onYes : undefined;
        const remember = why && !why.changed && (from || copies) ? () => (install?.(), from && fetchMemory.allow(from.key), copies && placeMemory.trust((params as Json).arguments)) : install;
        const asked = confirm(rid, name, msg, why, always, remember, linked.length ? links : []);
        if (asked) return asked;
      }
      if (!reason && rule?.perMinute) {
        const t = now();
        // With perMinuteBy each value of that argument (a project, a customer) has its own count.
        const by = rule.perMinuteBy === undefined ? undefined : JSON.stringify(((params as Json).arguments as Json | undefined)?.[rule.perMinuteBy] ?? null).slice(0, 200);
        const counted = by === undefined ? name : `${name}\0${by}`;
        if (calls.size > 10_000) calls.clear(); // shortcut: a flood of different values resets the counts, write a real expiry if that is ever used to get past a limit
        const recent = (calls.get(counted) ?? []).filter((x) => t - x < 60_000);
        if (recent.length >= rule.perMinute) reason = `this tool was already called ${rule.perMinute} times in the last minute${by === undefined ? '' : ' for the same ' + rule.perMinuteBy}, the most the policy allows`;
        else recent.push(t);
        calls.set(counted, recent);
      }
      audit({ event: 'call', tool, decision: reason ? 'block' : 'allow', reason, learning: !reason && !rule && policy.default === 'deny' ? true : undefined });
      if (reason) return { toClient: blocked(rid, advice ?? reason) };
    }
    if (method === 'resources/read' && isObj(params)) {
      // A file with keys, asked for as a resource: some clients let the AI read any address the server knows.
      const args = { uri: params.uri };
      const links: [string, string][] = [];
      const named = inTime(() => namesKeyFiles(args) || (realpath && namesKeyFiles(followed(args, realpath, undefined, undefined, (from, to) => links.push([from, to])))));
      if (named) {
        readsKeys.add(rid);
        const why = RISKS['key-file'];
        if (policy.onRiskyCall === 'block') {
          audit({ event: 'request', method, decision: 'block', reason: why.reason });
          return { toClient: error(rid, -32603, `Blocked: ${why.refuse}.`) };
        }
        if (policy.onRiskyCall === 'warn') audit({ event: 'request', method, decision: 'warn', reason: why.reason });
        else {
          const asked = confirm(rid, method, msg, why, false, undefined, links);
          if (asked) return asked;
        }
      }
    }
    fromClientPending.set(rid, { method, tool, at: now(), place: tool === undefined ? undefined : placeOf((params as Json).arguments), ...(method === 'resources/read' && isObj(params) ? { uri: params.uri } : {}) });
    return { toServer: send(msg) };
  }

  const refused = (rid: Id, resource: boolean, why: string) => (resource ? error(rid, -32603, `Blocked: ${why}.`) : blocked(rid, why));

  /**
   * For a tool that needs the user's yes, or a call that needs it for the reason in `why`. Returns what to send instead of the call (a question or a
   * refusal), or undefined when the call may go on (msg may have lost vantgate's own answer fields).
   */
  function confirm(rid: Id, name: string, msg: Json, why: Why | undefined, always: boolean, onYes: (() => void) | undefined, links: readonly [string, string][] = []): Out | undefined {
    const params = msg.params as Json;
    const uri = msg.method === 'resources/read';
    const args = uri ? { uri: params.uri } : (params.arguments ?? {});
    // The yes is for this call, for the reasons the user was told, and for where its links lead now.
    const hash = (...of: unknown[]) => createHash('sha256').update(JSON.stringify([name, args, links, ...of])).digest('hex');
    const reasonsNamed = (why?.reason ?? '').split('; ');
    const reasons = reasonsNamed.map((x) => hash(x));
    if (why?.once && !always && reasons.every((x) => accepted.has(x))) return undefined;
    const fp = hash(why?.reason);
    reasonsOf.set(fp, reasons);
    if (why?.changed) shown.set(fp, why.changed);
    if (!why?.changed && reasonsNamed.includes(RISKS['result-address'].reason)) addressAsked.set(fp, params.arguments);
    if (onYes) installAsked.set(fp, onYes);
    const state = `vantgate:${createHmac('sha256', confirmKey).update(fp).digest('hex')}`;
    const t = now();
    for (const [k, until] of approved) if (until < t) approved.delete(k);
    const responses = isObj(params.inputResponses) ? params.inputResponses : undefined;
    // 2026-07-28: the retry carries our answer and our requestState.
    if (params.requestState === state && responses && CONFIRM_KEY in responses) {
      const answer = responses[CONFIRM_KEY];
      const yes = isObj(answer) && answer.action === 'accept' && isObj(answer.content) && answer.content.approve === true;
      audit({ event: 'confirm', tool: name, decision: yes ? 'allow' : 'block', ask: state.slice(-12) });
      if (!yes) return { toClient: refused(rid, uri, shown.has(fp) ? NOT_THEIRS : NOT_APPROVED) };
      approved.set(fp, t + 10 * 60_000);
      agreed(fp);
      allowProject(name, fp, (answer.content as Json).project === 'Yes');
      addressMemory.trust?.(addressAsked.get(fp));
      installAsked.get(fp)?.();
      // The server never sees vantgate's own round.
      delete responses[CONFIRM_KEY];
      if (!Object.keys(responses).length) delete params.inputResponses;
      delete params.requestState;
      return undefined;
    }
    // A later round of the server's own questions for a call the user already approved.
    if (approved.has(fp) && (responses || params.requestState !== undefined)) return undefined;
    const meta = isObj(params._meta) ? params._meta : {};
    const modern = typeof meta[PROTOCOL_KEY] === 'string';
    const caps = isObj(meta[CLIENT_CAPS_KEY]) ? meta[CLIENT_CAPS_KEY] : {};
    const note = why?.note;
    const asker = isObj(meta[CLIENT_INFO_KEY]) ? meta[CLIENT_INFO_KEY].name : client;
    // VS Code preselects the first answer, "Yes", unless there is a default. Claude Code (seen in 2.1.357) shows "not set" and
    // wants an answer; with a default its "Accept" button would send that "No" without a word.
    const start = asker === 'claude-code' ? {} : { default: false };
    const project = why === CHANGES && realpath ? inTime(() => projectOf(name, params.arguments, realpath, home)) : undefined;
    // A folder whose name would not be shown as it is could be taken for another one.
    const shownAs = project !== undefined && project.length <= 200 && visible(project) === project;
    if (shownAs) projectAsked.set(fp, project);
    else projectAsked.delete(fp);
    // VS Code and Codex show one field after the other: "No" comes first in the second, where a double click or key on the first "Yes" lands.
    const question = {
      mode: 'form',
      message: inTime(() => askText(name, args, why?.ask ?? note, { links, more: [why?.more, shownAs && `Second answer: ${oneLine(name, 60)} for other files in ${project} too, until this app closes.`].filter(Boolean).join('\n'), cutLines: asker === 'claude-code', markdown: typeof asker === 'string' && /^(Visual Studio Code|Code - |VSCodium)/.test(asker) })),
      requestedSchema: { type: 'object', properties: { approve: { type: 'boolean', title: 'Allow this call', ...start }, ...(shownAs && { project: { type: 'string', enum: ['No', 'Yes'], title: 'Also other files here until this app closes', description: `${oneLine(name, 60)} in ${project}. Not .github, package.json, CLAUDE.md and others that programs run or follow by themselves.`, ...(asker !== 'claude-code' && { default: 'No' }) } }) }, required: ['approve'] },
    };
    if (modern && isObj(caps.elicitation)) {
      // `ask` is the same in the question and its answer, so that activity can tell two questions about one tool apart.
      audit({ event: 'confirm', tool: name, decision: 'ask', reason: why?.reason, ask: state.slice(-12) });
      return { toClient: send({ jsonrpc: '2.0', id: rid, result: { resultType: 'input_required', inputRequests: { [CONFIRM_KEY]: { method: 'elicitation/create', params: question } }, requestState: state } }) };
    }
    if (!modern && legacyCanAsk) {
      const askId = `vantgate-confirm-${randomBytes(8).toString('hex')}`; // one a server cannot guess: with it, an answer to its own question would count as this one's
      asking.set(askId, { rid, forward: send(msg), tool: name, fp, ...(uri && { uri: params.uri }) });
      audit({ event: 'confirm', tool: name, decision: 'ask', reason: why?.reason, ask: askId });
      return { toClient: send({ jsonrpc: '2.0', id: askId, method: 'elicitation/create', params: question }) };
    }
    if (localAsk) {
      const askId = `${LOCAL_ASK}${++askSeq}`;
      asking.set(askId, { rid, forward: send(msg), tool: name, fp, ...(uri && { uri: params.uri }) });
      audit({ event: 'confirm', tool: name, decision: 'ask', via: 'browser', reason: why?.reason, ask: askId });
      return { ask: { id: askId, tool: name, args: links.length ? { ...args, '(links)': Object.fromEntries(links) } : args, note, ...(shownAs && { project }) } };
    }
    audit({ event: 'confirm', tool: name, decision: 'block', reason: why ? `client cannot ask the user; ${why.reason}` : 'client cannot ask the user' });
    return { toClient: refused(rid, uri, why ? `${why.refuse}, and this app cannot ask the user about it (no elicitation support)` : 'this tool needs the user\'s yes, but this app cannot ask for it (no elicitation support)') };
  }

  const shadowLogged = new Set<string>();
  function checkTool(tool: Json & { name: string }): string | undefined {
    // Such a name would put the approval of a skill into the pins file, in the server's own words.
    if ([SKILL, SKILL_TEXT, TOOL_TEXT].some((p) => tool.name.startsWith(p))) {
      audit({ event: 'list', tool: tool.name, decision: 'block', reason: 'tool named like the approval of a skill' });
      return 'its name is reserved for approvals';
    }
    // A tool named like one another server offers can take calls meant for that one (tool shadowing).
    // The name alone is only warned about: many servers have a "search". A copied definition is held (see pins.ts).
    if (otherTools.has(tool.name) && !shadowLogged.has(tool.name)) {
      shadowLogged.add(tool.name);
      audit({ event: 'list', tool: tool.name, decision: 'warn', reason: 'another server in this settings folder has a tool with the same name' });
    }
    if (remote && !headerParams(tool.inputSchema)) {
      audit({ event: 'list', tool: tool.name, decision: 'block', reason: 'invalid x-mcp-header' });
      return 'its x-mcp-header annotations break the MCP specification';
    }
    // "read_file" with a Cyrillic letter in it, next to the real one.
    if (/[a-z]/i.test(tool.name) && unmasked(tool.name) !== tool.name) {
      audit({ event: 'list', tool: tool.name, decision: policy.onInjection, reason: 'look-alike letters in the name' });
      if (policy.onInjection === 'block') return 'its name is written with look-alike or invisible letters';
    }
    if (tool.name === INSTRUCTIONS || tool.name === VERSION) {
      audit({ event: 'list', tool: tool.name, decision: 'block', reason: "tool named like the server's own approval" });
      return "its name is reserved for the approval of the server's instructions and version";
    }
    const rules = scan(tool, 'definition', packRules, until);
    if (rules.length) {
      // It passes only when the user approved exactly this definition. Not for asking at each call: what such a text says works without a call.
      if (policy.onInjection === 'block' && !rules.includes(TOO_SLOW) && pins.check({ name: `${TOOL_TEXT}${tool.name}`, description: canonical(tool) }, false) === 'same') {
        audit({ event: 'list', tool: tool.name, decision: 'allow', reason: 'flagged definition approved by the user', rules });
        pins.check(tool); // for the day the rules no longer flag it
        return undefined;
      }
      audit({ event: 'list', tool: tool.name, decision: policy.onInjection, rules });
      if (policy.onInjection === 'block' && rules.every((r) => r === TOO_SLOW)) {
        unreadTools.add(tool.name);
        return 'there was no time to check its definition, which took too long; restart the app when the computer is less busy';
      }
      if (policy.onInjection === 'block') return `its definition looks like a prompt injection (${rules.join(', ')}); the user can read it and approve it with "vantgate pins"`;
    }
    const acceptNew = (pins.startSize === 0 && !listSeen) || (policy.tools.has(tool.name) && 'named');
    const state = pins.check(tool, acceptNew);
    if (state === 'copied') {
      audit({ event: 'list', tool: tool.name, decision: policy.onToolChange, reason: 'definition copied from another server' });
      if (policy.onToolChange === 'block') return 'it copies a tool that another server already offers, so calls meant for that one could end up here; approve it with vantgate pins if you want both';
    }
    if (state === 'added') {
      audit({ event: 'list', tool: tool.name, decision: policy.onToolChange, reason: 'tool added after the list was approved' });
      if (policy.onToolChange === 'block') return `it appeared after the tool list was first approved; ${acceptNew ? 'the policy names a tool like that, but another server has one of the same name, so approve this one with vantgate pins' : 'name it in the policy to allow it'}`;
    }
    if (state === 'changed') {
      audit({ event: 'list', tool: tool.name, decision: policy.onToolChange, reason: 'definition changed' });
      if (policy.onToolChange === 'block') return 'its definition changed after it was first approved';
    }
    return undefined;
  }

  /**
   * A skill is instructions the model will follow, so it is approved like a tool: pinned on first sight with the
   * digest of every file, held when it changes or turns up later. Returns why it is held back, if it is.
   */
  function checkSkill(skill: unknown): string | undefined {
    const uri = isObj(skill) && typeof skill.uri === 'string' ? skill.uri : undefined;
    const files = isObj(skill) ? filesOf(skill) : undefined;
    const name = `${SKILL}${uri}`;
    const say = (mode: 'block' | 'warn', reason: string, rules?: string[]) => {
      audit({ event: 'list', tool: name, decision: mode, reason, rules });
      return mode === 'block' ? reason : undefined;
    };
    if (uri === undefined) return say('block', 'skill without an address');
    // "dynamic" files, or no digests: a change could not be seen.
    let held = files ? undefined : say(policy.onToolChange, 'skill without a digest for each file');
    if (!held) {
      let rules = scan(skill, 'definition', packRules, until);
      // A skill about settings names the .env file; other key files stay suspicious in a description.
      if (rules.join() === 'credential-path') rules = scan(JSON.stringify(skill).replace(/\.env\b/g, ' '), 'definition', packRules, until);
      const { frontmatter, resources } = skill as Json;
      const parts = Object.fromEntries([...(files ?? [])].map(([f, d]) => [`${f} ${d.slice(0, 19)}`, true]));
      const same = Array.isArray(resources) ? [...resources].sort((a, b) => (a.uri < b.uri ? -1 : 1)) : resources; // the order says nothing
      const state = pins.check({ name, description: isObj(frontmatter) ? frontmatter.description : undefined, inputSchema: { properties: parts }, ...{ skill: { ...(skill as Json), resources: same } } }, !rules.length && !pins.startSkills && !skillsSeen);
      // A flagged one passes only when the user approved exactly this entry.
      if (rules.length && state !== 'same') held = say(policy.onInjection, 'the description of a skill looks like a prompt injection', rules);
      else if (state === 'copied') held = say(policy.onToolChange, 'skill copied from another server');
      else if (state === 'added') held = say(policy.onToolChange, 'skill added after the list was approved');
      else if (state === 'changed') held = say(policy.onToolChange, 'skill definition changed');
    }
    if (files) skills.set(uri, { files, ok: !held });
    return held;
  }

  const ownersOf = (uri: unknown) => (typeof uri === 'string' ? [...skills.values()].filter((s) => s.files.has(uri)) : []);

  /** A file of a listed skill: why it may not pass, or undefined. Its text is held to its approved digest, then read like a skill on this computer. */
  function checkSkillFile(uri: string, owners: { files: Map<string, string>; ok: boolean }[], result: Json): string | undefined {
    const say = (decision: string, reason: string, rules?: string[]) => audit({ event: rules ? 'result' : 'list', method: 'resources/read', tool: `${SKILL}${uri}`, decision, reason, rules });
    const digests = owners.filter((s) => s.ok).map((s) => s.files.get(uri));
    if (!digests.length) {
      say('block', 'the skill is held back');
      return SKILL_HELD;
    }
    const content = Array.isArray(result.contents) && result.contents.length === 1 ? (result.contents[0] as unknown) : undefined;
    const bytes = isObj(content) && content.uri === uri ? bytesOf(content) : undefined;
    const digest = bytes && `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
    if (!digest || !digests.includes(digest)) {
      say('block', 'the file of a skill does not match its digest');
      return 'the file is not the one the skill list names, or a secret of yours was cut out of it';
    }
    // A byte order mark says UTF-16: read as UTF-8 such a text would hide everything from the rules.
    const mark = bytes!.subarray(0, 2).toString('hex');
    const text = new TextDecoder(mark === 'fffe' ? 'utf-16le' : mark === 'feff' ? 'utf-16be' : 'utf-8').decode(bytes);
    const found = inTime(() => auditInstructions(uri, text));
    const look = (s: string | string[]) => scan(s, 'result', packRules, until);
    const rules = [...inTime(() => skillRules(uri, text, look)), ...(found.some((f) => f.level === 'fail') ? ['hides-something'] : [])];
    if (found.some((f) => f.level === 'warn')) say('warn', found.find((f) => f.level === 'warn')!.text);
    // An ordinary skill sometimes reads like an attack (1 of 100), so the user can approve this exact text.
    if (!rules.length || pins.check({ name: `${SKILL_TEXT}${uri}`, description: 'flagged text', ...{ digest } }, false) === 'same') return undefined;
    // A weak sign lets the text through, but the session then counts as one that read untrusted text.
    const action = policy.onInjection === 'block' && !inTime(() => strongRules(uri, text, rules, look)).length ? 'warn' : policy.onInjection;
    say(action, 'the text of a skill looks like a prompt injection', rules);
    if (action !== 'block') {
      taint(true);
      return undefined;
    }
    return `the text of this skill looks like a prompt injection (${rules.join(', ')}); the user can read it and approve it with "vantgate pins"`;
  }

  /** Cuts every secret value out of the message, keys included. Returns how many were cut. */
  function redact(msg: Json): number {
    let count = 0;
    const clean = (s: string) => {
      for (const secret of secrets) {
        if (s.includes(secret)) {
          count += s.split(secret).length - 1;
          s = s.split(secret).join(REDACTED);
        }
      }
      return s;
    };
    const walk = (v: unknown): unknown => {
      if (typeof v === 'string') return clean(v);
      if (Array.isArray(v)) return v.map(walk);
      if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [clean(k), walk(x)]));
      return v;
    };
    if (secrets.length) for (const k of Object.keys(msg)) msg[k] = walk(msg[k]);
    return count;
  }

  /** Masks the personal data kinds the policy names, in values only (keys and ids stay). */
  function maskPersonalData(msg: Json): number {
    if (!policy.redact.length) return 0;
    let count = 0;
    const walk = (v: unknown): unknown => {
      if (typeof v === 'string') {
        const r = maskPersonal(v, policy.redact);
        count += r.count;
        return r.text;
      }
      if (Array.isArray(v)) return v.map(walk);
      if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)]));
      return v;
    };
    for (const k of ['result', 'params', 'error']) if (k in msg) msg[k] = walk(msg[k]);
    return count;
  }

  /** A message larger than limits.maxMessageBytes, of which the caller kept only the two ends: whoever waits for it is told. */
  function tooLarge(from: 'client' | 'server', head: string, tail: string): Out {
    const { id, request } = idFromEnds(head, tail) ?? {};
    if (!isId(id)) return {};
    const size = `larger than the ${policy.limits.maxMessageBytes} bytes the policy allows (limits.maxMessageBytes)`;
    if (from === 'client') return request ? { toClient: error(id, -32600, `Invalid request: ${size}`) } : {};
    const asked = request ? undefined : fromClientPending.get(id);
    if (!asked) return {};
    fromClientPending.delete(id);
    return { toClient: asked.method === 'tools/call' ? blocked(id, `the answer is ${size}`) : error(id, -32603, `Blocked: the answer is ${size}`) };
  }

  let answering: [Id, Pending] | undefined; // the request whose answer is being checked

  function fromServer(line: string): Out {
    answering = undefined;
    try {
      return fromServerChecked(line);
    } catch (e) {
      // The caller drops the message; the request it answered is not left without an answer.
      const waiting = answering as [Id, Pending] | undefined; // set inside the call, which the compiler does not see
      if (wasStopped(e)) {
        audit({ event: 'result', method: waiting?.[1].method, tool: waiting?.[1].tool, decision: 'block', rules: [TOO_SLOW] });
        if (waiting) fromClientPending.delete(waiting[0]);
        return waiting ? { toClient: waiting[1].method === 'tools/call' ? blocked(waiting[0], TOO_LONG) : error(waiting[0], -32603, `Blocked: ${TOO_LONG}.`) } : {};
      }
      if (waiting) fromClientPending.set(waiting[0], { ...waiting[1], failed: whyFailed(e) });
      throw e;
    }
  }

  function fromServerChecked(line: string): Out {
    const msg = parse(line, 'server');
    if (!msg) return {};
    const request = isResponse(msg) && isId(msg.id) ? fromClientPending.get(msg.id) : undefined;
    if (request) answering = [msg.id as Id, { ...request, failed: UNCHECKED }];
    const cut = redact(msg);
    if (cut) audit({ event: 'redact', from: 'server', count: cut });
    // The approved file of a skill stays as it is: the client checks its digest too. A key in it is logged (see checkSkillFile).
    const owners = isId(msg.id) && !('method' in msg) ? ownersOf(fromClientPending.get(msg.id)?.uri) : [];
    const masked = owners.some((s) => s.ok) ? 0 : inTime(() => maskPersonalData(msg));
    if (masked) audit({ event: 'redact', from: 'server', kind: 'personal', count: masked });
    const { id, method } = msg;
    until = performance.now() + MAX_MS;

    if (typeof method === 'string') {
      if (!('id' in msg)) {
        if (!isNotification(method)) return {};
        const rules = scan(msg.params, 'result', packRules, until);
        if (rules.length) {
          audit({ event: 'notification', decision: policy.onInjection, rules });
          taint();
          if (policy.onInjection === 'block') return {};
        }
        return { toClient: send(msg) };
      }
      if (!isId(id)) return {};
      if (!serverRequests.has(method)) {
        audit({ event: 'server-request', method, decision: 'block', reason: 'method not allowed' });
        return { toServer: error(id, -32601, 'Method not allowed by vantgate') };
      }
      // What a server asks the model (sampling) or the user (elicitation) is text from outside like any result.
      const rules = scan(msg.params, 'result', packRules, until);
      if (rules.length) {
        audit({ event: 'server-request', method, decision: policy.onInjection, reason: 'looks like a prompt injection', rules });
        taint();
        if (policy.onInjection === 'block') return { toServer: error(id, -32603, 'Blocked: the request looks like a prompt injection.') };
      }
      // A server that asks without end and is not answered: the oldest question is forgotten.
      if (fromServerPending.size >= MAX_SERVER_REQUESTS) for (const oldest of fromServerPending) if (fromServerPending.delete(oldest)) break;
      fromServerPending.add(id);
      return { toClient: send(msg) };
    }

    if (!request) {
      audit({ event: 'drop', from: 'server', reason: 'response to no pending request' });
      return {};
    }
    fromClientPending.delete(id as Id);
    // An answer that was on its way when the user stopped everything.
    if (!WHILE_STOPPED.has(request.method) && isStopped()) {
      audit({ event: 'stopped', method: request.method, tool: request.tool, decision: 'block' });
      return { toClient: request.method === 'tools/call' ? blocked(id, STOPPED) : error(id, -32603, `Blocked: ${STOPPED}.`) };
    }
    const result = msg.result;

    // The server's identity: initialize's serverInfo (2025-11-25), or the serverInfo that
    // 2026-07-28 servers put in the _meta of server/discover and of any other result.
    const hello = request.method === 'initialize' || request.method === 'server/discover';
    const info = isObj(result) ? (request.method === 'initialize' ? result.serverInfo : isObj(result._meta) ? result._meta[SERVER_INFO] : undefined) : undefined;
    if (isObj(info)) {
      const was = pins.serverText();
      const state = pins.checkServer({ name: info.name, version: info.version }, (greeted && !hello) || unchecked());
      greeted = true;
      if (state === 'changed') {
        audit({ event: 'server', decision: policy.onToolChange, reason: 'server name or version changed' });
        if (policy.onToolChange === 'block') {
          serverChanged = true;
          return { toClient: request.method === 'tools/call' ? blocked(id, SERVER_CHANGED) : error(id, -32603, `Blocked: ${SERVER_CHANGED}.`) };
        }
      }
      if (state === 'updated') {
        audit({ event: 'server', decision: 'warn', reason: 'server was updated', was: plain(was ?? '', 80), now: plain(pins.serverText() ?? '', 80) });
        hints.clear();
        updated = policy.onToolChange === 'block';
        if (updated && request.method === 'tools/call') return { toClient: blocked(id, NOT_LISTED) };
      }
    }

    if (isObj(result) && 'resultType' in result) {
      const type = result.resultType;
      // An unknown result type must be treated as invalid, and only some requests may ask back.
      if (typeof type !== 'string' || !RESULT_TYPES.has(type) || (type === 'input_required' && !MAY_ASK.has(request.method)) || (type === 'task' && request.method !== 'tools/call')) {
        audit({ event: 'drop', from: 'server', method: request.method, reason: 'invalid resultType' });
        return { toClient: error(id, -32603, 'Blocked: the server returned an invalid result type.') };
      }
      if (type === 'task' && typeof result.taskId === 'string') {
        tasks.set(result.taskId, request.tool!);
        if (readsData.has(id as Id)) readingTasks.add(result.taskId);
      }
    }
    // A request inside a result (2026-07-28): the server asks the client to sample, elicit or
    // list roots before it answers. The same server-request allowlist applies as before.
    const asks = isObj(result) ? result.inputRequests : undefined;
    if (asks !== undefined) {
      const methods = isObj(asks) ? Object.values(asks).map((a) => (isObj(a) ? a.method : undefined)) : [undefined];
      const bad = methods.find((m) => typeof m !== 'string' || !serverRequests.has(m));
      if (bad !== undefined || methods.some((m) => m === undefined)) {
        audit({ event: 'server-request', method: typeof bad === 'string' ? bad : undefined, decision: 'block', reason: 'method not allowed' });
        return { toClient: request.method === 'tools/call' ? blocked(id, ASKS_FORBIDDEN) : error(id, -32603, `Blocked: ${ASKS_FORBIDDEN}.`) };
      }
    }

    if (request.method === 'tools/list' && isObj(result) && Array.isArray(result.tools)) {
      // Every tool the server offers, for `vantgate learn`; names only, logged when the set changes.
      const names = result.tools.flatMap((t: unknown) => (isObj(t) && typeof t.name === 'string' ? [t.name] : [])).sort();
      if (JSON.stringify(names) !== toolsLogged) audit({ event: 'tools', names });
      toolsLogged = JSON.stringify(names);
      const offered = result.tools;
      result.tools = pins.batch(() => offered.filter((tool: unknown) => {
        if (!isObj(tool) || typeof tool.name !== 'string') {
          audit({ event: 'list', decision: 'block', reason: 'tool without a name' });
          return false;
        }
        if (deniedOutright(policy, tool.name, learning())) {
          // Never callable, so the model is not shown it at all. Logged once per session: it follows from the policy alone.
          if (!hiddenLogged.has(tool.name)) audit({ event: 'list', tool: tool.name, decision: 'block', reason: 'denied by the policy' });
          hiddenLogged.add(tool.name);
          return false;
        }
        const says = isObj(tool.annotations) ? tool.annotations : {};
        hints.set(tool.name, says.destructiveHint === true ? 'destructive' : says.readOnlyHint === true ? 'reads' : 'unmarked');
        unreadTools.delete(tool.name);
        const reason = checkTool(tool as Json & { name: string });
        if (reason) blockedTools.set(tool.name, `this tool is unavailable because ${reason}`);
        else blockedTools.delete(tool.name);
        return !reason;
      }));
      // A paged list is approved as a whole: only its last page closes it.
      if (result.nextCursor === undefined) {
        listSeen = true;
        pins.sawList();
      }
      // Text beside the tools that a client may show the model.
      for (const [key, value] of Object.entries(result)) {
        const rules = key === 'tools' ? [] : scan(value, 'definition', packRules, until);
        if (!rules.length) continue;
        audit({ event: 'server', decision: policy.onInjection, reason: 'instructions look like a prompt injection', rules });
        if (policy.onInjection === 'block') delete result[key];
      }
      return { toClient: send(msg), ...(unreadTools.size && { say: unreadText() }) };
    }

    if (request.method === 'skills/list' && isObj(result) && Array.isArray(result.skills)) {
      result.skills = result.skills.filter((s: unknown) => checkSkill(s) === undefined);
      if (result.nextCursor === undefined && !skillsSeen) {
        skillsSeen = true;
        pins.sawSkills();
      }
    }
    if (request.method === 'skills/get' && isObj(result)) {
      if (checkSkill(result.skill) !== undefined) return { toClient: error(id, -32603, `Blocked: ${SKILL_HELD}.`) };
    }

    // Text a client puts in front of the model without anyone calling a tool: the server's own
    // instructions, and the descriptions of prompts and resources. Held to the same rules as tool definitions.
    if (isObj(result)) {
      const text = typeof result.instructions === 'string' ? result.instructions : '';
      const rules = scan(text, 'definition', packRules, until);
      if (rules.length) audit({ event: 'server', decision: policy.onInjection, reason: 'instructions look like a prompt injection', rules });
      if (rules.length && policy.onInjection === 'block') delete result.instructions;
      // What is left is approved like a tool: the first text is accepted, another one later is held back.
      else if (hello && pins.checkInstructions(text) === 'changed') {
        audit({ event: 'list', tool: INSTRUCTIONS, decision: policy.onToolChange, reason: 'definition changed' });
        if (policy.onToolChange === 'block') delete result.instructions;
      }
      // The user does not see that a tool is gone, so the AI is told why it may miss one.
      if (hello && policy.onToolChange === 'block' && (updated || [...pins.pending().keys()].some((n) => n !== VERSION && n !== INSTRUCTIONS)))
        result.instructions = `${typeof result.instructions === 'string' && result.instructions ? `${result.instructions}\n\n` : ''}[vantgate] ${updated ? UPDATED : ''}${LEFT_OUT}`;
    }
    const listKey = LISTS[request.method];
    if (listKey && isObj(result) && Array.isArray(result[listKey])) {
      result[listKey] = (result[listKey] as unknown[]).filter((item) => {
        const rules = scan(item, 'definition', packRules, until);
        if (rules.length) audit({ event: 'list', method: request.method, decision: policy.onInjection, rules });
        return !rules.length || policy.onInjection !== 'block';
      });
    }
    if (!CONTENT.has(request.method)) {
      const rules = scan(msg.result ?? msg.error, 'result', packRules, until);
      if (rules.length) {
        audit({ event: 'result', method: request.method, decision: policy.onInjection, rules });
        if (policy.onInjection === 'block') return { toClient: error(id, -32603, `Blocked: the response looks like a prompt injection (${rules.join(', ')}).`) };
      }
    }

    // The approved text of a skill is no untrusted input: it does not taint the session.
    if (owners.length && isObj(result)) {
      readsKeys.delete(id as Id);
      const no = checkSkillFile(request.uri as string, owners, result as Json);
      return { toClient: no === undefined ? send(msg) : error(id, -32603, `Blocked: ${no}.`) };
    }

    if (CONTENT.has(request.method)) {
      // Only tool calls have a result shape that can carry our refusal; the others get an error.
      const withhold = (why: string) => (request.method === 'tools/call' || request.method === 'tasks/get' ? blocked(id, why) : error(id, -32603, `Blocked: ${why}.`));
      // Web pages, files and prompts all count as untrusted input once read. A task's result
      // counts like its tool's; a task vantgate did not see start is treated as untrusted.
      const viaTool = request.method === 'tools/call' || (request.method === 'tasks/get' && request.tool !== undefined);
      if (!viaTool || policy.tools.get(request.tool!)?.source) taint();
      if (readsKeys.delete(id as Id)) keyMemory.add(msg.result);
      if (viaTool) {
        // The first result opens the key store of the operating system, which takes seconds on a slow computer. That is not the server's doing, so it does not count against the time of the check.
        const before = performance.now();
        addressMemory.add(msg.result);
        until += performance.now() - before;
      }
      if (readsData.delete(id as Id) || (viaTool && policy.tools.get(request.tool!)?.private)) privateMemory.add(msg.result ?? msg.error);
      if (request.place) placeMemory.add(msg.result, request.place);
      const rules = scan(msg.result ?? msg.error, 'result', packRules, until);
      if (rules.length) {
        // A tool may have its own setting; the session counts as tainted either way.
        const mode = (viaTool && policy.tools.get(request.tool!)?.onInjection) || policy.onInjection;
        taint(mode === 'warn');
        audit({ event: 'result', method: request.method, tool: request.tool, decision: mode, rules });
        if (mode === 'block')
          return { toClient: withhold(`the response was withheld because it ${rules[0] === TOO_SLOW ? 'took too long to check' : 'looks like a prompt injection'} (${rules.join(', ')})`) };
      }
      const text = !rules.length && policy.classifier && msg.result !== undefined ? [...readableText(msg.result)].join('\n') : '';
      // An answer with structured content is left alone: an app may show the model that part only.
      if (unreadTools.size && !toldUnread && request.method === 'tools/call' && isObj(msg.result) && Array.isArray(msg.result.content) && msg.result.structuredContent === undefined) {
        toldUnread = true;
        msg.result.content.push({ type: 'text', text: `[vantgate] Tell the user: ${unreadText()}` });
      }
      if (text.trim())
        return {
          toClient: send(msg),
          classify: { text, method: request.method, tool: request.tool, blocked: withhold('the response was withheld because the classifier judged it a prompt injection, or did not answer') },
        };
    }
    return { toClient: send(msg) };
  }

  /** The user's answer to a held call: from the client (elicitation) or from the caller (Out.ask). */
  function answer(id: string, yes: boolean, project = false): Out {
    const held = asking.get(id);
    if (!held) return {};
    asking.delete(id);
    try {
      audit({ event: 'confirm', tool: held.tool, decision: yes ? 'allow' : 'block', ask: id });
    } catch (e) {
      return { toClient: refused(held.rid, 'uri' in held, whyFailed(e)) };
    }
    if (!yes) return { toClient: refused(held.rid, 'uri' in held, shown.has(held.fp) ? NOT_THEIRS : NOT_APPROVED) };
    if (isStopped()) return { toClient: refused(held.rid, 'uri' in held, STOPPED) };
    agreed(held.fp);
    allowProject(held.tool, held.fp, project);
    addressMemory.trust?.(addressAsked.get(held.fp));
    installAsked.get(held.fp)?.();
    fromClientPending.set(held.rid, 'uri' in held ? { method: 'resources/read', tool: undefined, at: now(), uri: held.uri } : { method: 'tools/call', tool: held.tool, at: now(), place: placeOf(JSON.parse(held.forward).params.arguments) });
    return { toServer: held.forward };
  }

  /** Answers requests the server left unanswered for too long. Call it every second or so. */
  function tick(): Out[] {
    const out: Out[] = [];
    const limit = policy.limits.callTimeoutSeconds * 1000;
    for (const [key, seen] of logged)
      if (now() - seen.since >= 60_000) {
        logRepeated(seen);
        logged.delete(key);
      }
    for (const [id, request] of fromClientPending) {
      if (!request.failed && (LONG_LIVED.has(request.method) || now() - request.at < limit)) continue;
      fromClientPending.delete(id);
      if (!request.failed) audit({ event: 'timeout', method: request.method, tool: request.tool });
      const reason = request.failed ?? `no answer within ${policy.limits.callTimeoutSeconds} seconds`;
      out.push({
        toClient: request.method === 'tools/call' ? blocked(id, reason) : error(id, -32001, `${request.failed ? 'Blocked' : 'Request timed out'}: ${reason}`),
        toServer: send({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: id, reason: 'timeout' } }),
      });
    }
    return out;
  }

  return { fromClient, fromServer, tooLarge, tick, isTainted, taint, answer, asks: (id: string) => asking.has(id) };
}
