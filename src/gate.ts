import { createHash, randomBytes } from 'node:crypto';
import { type Rule, MAX_MS, scan, TOO_SLOW, unmasked, visible } from './detect.ts';
import { DuplicateKeyError, idFromEnds, parseExact, parseStrict, TooDeepError } from './json.ts';
import { homeDir, isObj, stringsIn } from './paths.ts';
import { createAddressMemory, createKeyMemory, sentTo, type KeyMemory } from './keymemory.ts';
import { comesFrom, fetched, namesKeyFiles, readsSecretEnv, type Risk, riskOf, risksOf, riskyParts, sendsToo, takesCommand, toolRewrites } from './outgoing.ts';
import { plain } from './names.ts';
import { canonical, INSTRUCTIONS, type Pins, TOOL_TEXT, VERSION } from './pins.ts';
import { auditInstructions, bytesOf, filesOf, SKILL, skillRules, SKILL_TEXT, strongRules } from './skills.ts';
import { maskPersonal } from './privacy.ts';
import { createPlaceMemory, createPrivateMemory, OwnFileError, placeOf, type PrivateMemory } from './private.ts';
import { headerParams } from './xheaders.ts';
import { askYoung, stopYoung } from './young.ts';
import { addsInstallCode } from './installhook.ts';
import { changesByName, inProject, projectOf, putsStartFile, steers, writesText } from './project.ts';
import { insideAddresses, leadsTo, leavesFolder } from './inside.ts';
import { installNames, runs, type InstallCode } from './invented.ts';
import type { PackageFacts } from './listed.ts';
import { jobOf } from './job.ts';
import { deletesByName, onlySearches, readsByName, ruleFor, runsSql } from './learn.ts';
import { createLinkMemory } from './linkdata.ts';
import { followed } from './links.ts';
import { hardToUndo } from './money.ts';
import { toolPublishes } from './publish.ts';
import { BASE_SERVER_REQUESTS, decide, deniedOutright, type Policy, type Realpath } from './policy.ts';
import { badPage, checkAsk, choicesOf, namesUs, OPENS_PAGE, SECRET_PAGE, TYPES } from './serverasks.ts';
import { changesBySql, onlyMakesTable, readsSql, sqlArguments } from './sql.ts';
import { LIMIT_MS, wasStopped, within } from './within.ts';

type Json = Record<string, unknown>;
type Id = string | number | bigint;
/** `failed`: the answer came but could not be read or checked; tick() says so to the client. */
type Pending = { method: string; tool?: string; at: number; failed?: string; uri?: unknown; args?: unknown; place?: ReturnType<typeof placeOf>; first?: boolean };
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
  /** Folders that the user started the server for (see givenFolders in inside.ts): a path in them is not one out of its own folder. */
  folders?: readonly string[];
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
  packages?: Pick<PackageFacts, 'get'> & Partial<Pick<PackageFacts, 'release' | 'listed' | 'allow' | 'code' | 'since'>>;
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
  /** A question of the server that the caller puts to the user; give the number of the answer, or false, to gate.answerServer(id, n). */
  serverAsks?: { id: string; tool: string; text: string; labels: string[] };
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
const LISTED = '. If the user expects that, they can add elicitation/create to "requests" under "server" in the policy';
const notPassedOn = (why: string) => `the server asked the user or the AI something that vantgate does not pass on: ${why}${why === OPENS_PAGE || why === TYPES ? LISTED : ''}`;
const ASKS_A_MINUTE = 20; // questions and work for the AI that a server may send
/** Pages in the browser without a yes: each comes to the front. */
const PAGES_A_MINUTE = 5;
const OPEN_PAGE = -32042; // the error with which a server has the client open a web page
const REDACTED = '[redacted by vantgate]';
const CONFIRM_KEY = 'vantgate_confirm';
const STATE = 'vantgate:'; // how the requestState of vantgate's own questions starts
/** What a call installs: why to ask about that, what a yes to it is remembered as, and which packages. */
interface OfPackages {
  unsure: Why[];
  onYes?: (() => void) | undefined;
  installs?: string | undefined;
}
/** Why a call needs the user's yes, besides `confirm`: for the log, for the user, and for the model when nobody can be asked. */
interface Why {
  reason: string;
  /** One line of at most 74 characters where it can be: Claude Code shows each line of a question up to the width of the window. */
  note: string;
  refuse: string;
  /** What it does in a few words, for a question with more than one reason. */
  short: string;
  /** The question's own words when they are not `note`, which the approval page has room for; `more` stands below the arguments. */
  ask?: string;
  more?: string;
  /**
   * The same call is not asked about twice in a session. Only where all that the question warns of stands in the call: `rm -rf ~/*`,
   * `git push -f` or `base64 -d x | sh` does something else once a file, the folder or the branch has changed.
   */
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
// Not `once`, these: packages.allow keeps the yes for each package. The same `npm install` may bring another one when package.json has changed.
const NEW_PACKAGE: Why = {
  reason: 'installs a package first published less than 30 days ago',
  note: 'It installs a package less than 30 days old. Fake ones are often that new.', short: 'installs a very new package',
  refuse: 'it installs a package first published less than 30 days ago',
};
const LITTLE_USED: Why = {
  reason: 'installs a package that hardly anyone uses',
  note: 'Hardly anyone downloaded this package last week. Do you know it?', short: 'installs a little used package',
  refuse: 'it installs a package that hardly anyone downloaded last week',
};
/** The names, unless the command shows the only one. A package can stand in the command and in what was found for it. */
const which = (all: string[], of: string[], typed: boolean, names = [...new Set(all)]) => (typed && new Set(of).size < 2 ? '' : `\nThat is ${names.slice(0, 3).join(', ')}${names.length > 3 ? ` and ${names.length - 3} more` : ''}.`);
const NOT_CHECKED: Why = {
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
const IN_FILE: Why = {
  reason: 'runs a project file with a risky line in it',
  note: '',
  short: '',
  refuse: 'a file of the project that it runs has a risky line, and nobody has said yes to that yet',
};
const IN_FILES: Record<string, { note: string; short: string }> = {
  'hidden-code': { note: 'It hides code and then runs it. You cannot see what it does.', short: 'hides code and runs it' },
  'wants-logins': { note: 'It knows where many keys and logins are kept, and uses the network.', short: 'knows where logins are kept' },
  unread: { note: 'Vantgate could not read it, so nobody checked what it does.', short: 'could not be read' },
};
type InFile = NonNullable<InstallCode['lines']>[number];
const inFile = ({ risk, sent }: InFile) => IN_FILES[risk] ?? (sent && SENT[risk as Risk]) ?? RISKS[risk as Risk];
/** Where the files of a call could not be followed at all (inrun.ts). */
export const ALL_OF_IT = 'What it runs';
/** What to name first where there is room for one or two: what cannot be taken back, then what sends or runs something. */
const WORST = ['deletes-all', 'switches-off', 'runs-download', 'hidden-code', 'hidden-command', 'sends-file', 'sends-env', 'whole-repo', 'rewrites-branch', 'makes-public', 'cloud-keys', 'shows-login', 'unread', 'wants-logins', 'key-file'];
const place = ({ risk, sent }: InFile) => (WORST.indexOf(sent ? 'sends-env' : risk) + 1 || WORST.length + 1);
/** The question about dangerous lines in files that a command runs (inrun.ts): three, or one of every kind, so that many of one do not cover another. */
export const inFiles = (found: NonNullable<InstallCode['lines']>): string => {
  const lines = found.toSorted((a, b) => place(a) - place(b));
  const kinds = lines.filter((l, i) => lines.findIndex((x) => x.risk === l.risk && x.sent === l.sent) === i);
  const all = [...kinds, ...lines.filter((l) => !kinds.includes(l))].slice(0, Math.max(3, kinds.length));
  return ['It runs a project file with a risky line in it. Do you trust that file?', ...all.flatMap((l) => [`${l.where}: ${inFile(l).note}`, comesFrom(l.from).trim()]).filter(Boolean), ...(lines.length > all.length ? [`(and ${lines.length - all.length} more lines)`] : [])].join('\n');
};
/** The same as a reason. An app may show three lines of a question, so there the dangers come first and the places below the arguments. */
export const inFileWhy = (found: NonNullable<InstallCode['lines']>): Why => {
  const lines = found.toSorted((a, b) => place(a) - place(b));
  const shorts = [...new Set(lines.map((l) => inFile(l).short))];
  const n = shorts.length;
  const files = new Set(lines.map((l) => l.where.replace(/ line \d+$/, '')));
  const plain = packed(`A project file it starts${n > 1 ? ` has ${n} risks:` : ''}`, shorts);
  // The file by its name, unless that takes a line more.
  const named = n > 1 && files.size === 1 && !files.has(ALL_OF_IT) ? packed(`It starts ${[...files][0]}, with ${n} risks:`, shorts) : plain;
  const dangers = named.split('\n').every((l) => l.length <= 74) && named.split('\n').length <= plain.split('\n').length ? named : plain;
  return {
    ...IN_FILE,
    note: inFiles(found),
    short: `starts a file that ${shorts[0]}${n > 1 ? ` and ${n - 1} more` : ''}`,
    ask: `${dangers}${lines.length > 1 ? '' : `\nDo you trust it?${lines[0]!.where === ALL_OF_IT ? '' : ` See ${lines[0]!.where}.`}`}`,
    ...((lines.length > 1 || lines[0]!.from.length) && { more: inFiles(found) }),
  };
};
const INVENTED = 'it installs a package that its registry does not know: AI tools make up package names, and attackers register them. Look up the right name first';
const MALWARE = 'it installs a release that npm lists as malware; look for a release that is not listed, or for another package';
// A page takes dozens of the same key and click. Asked about each, people stop reading.
const BROWSER = /^(?:browser|puppeteer|playwright)_/i;
const CHANGES: Why = {
  reason: 'the tool can change things',
  note: 'It may change files or data: its server does not say that it only reads.', short: 'can change things',
  refuse: 'this tool may change things and needs the user\'s yes',
};
const STEERS: Why = {
  reason: 'changes a file that programs or an AI run or follow',
  note: 'It changes a file that a program or an AI runs later, or one with keys.', short: 'changes a file that programs run',
  refuse: 'it changes a file that programs or an AI run or follow later',
};
const DELETES: Why = {
  reason: 'tells a tool with many jobs to delete something',
  note: 'It deletes or removes something. That may be hard to take back.', short: 'deletes something',
  refuse: 'it tells a tool with many jobs to delete or remove something',
};
/** CHANGES for a tool that says by its name what it does. The reason is the same, so that the log and a yes stay as they are. */
const DELETES_BY_NAME: Why = { ...CHANGES, note: DELETES.note, short: DELETES.short };
const CHANGES_DATA: Why = {
  reason: 'sends a database query that does more than read',
  note: 'This database query may change or delete data. It does not only read.', short: 'changes a database',
  refuse: 'its database query may change or delete data',
};
const INSTALLS: Why = {
  reason: 'adds code that an install runs',
  note: 'It adds a command or program that the next install here runs by itself.', short: 'adds code that an install runs',
  refuse: 'it adds code that the next install in this project runs by itself',
};
const DECOY = 'it carries a decoy key that Vantgate put in the sandbox, which no tool needs: something is collecting keys';
export const RISKS: Record<Risk | 'read-key' | 'result-address' | 'other-place' | 'moves-money' | 'changes-login' | 'link-data' | 'inside-address' | 'outside-path', Why> = {
  'link-data': { once: true, reason: 'puts what was read into a link', note: 'It sends a link that holds something the AI read. That site will see it.', short: 'puts what was read into a link', refuse: 'it sends a link that carries something read earlier, which the site of the link would get' },
  // Without `once`: the same payment a second time is another payment.
  'moves-money': { reason: 'moves money or places an order', note: 'It moves money or places an order. That is hard to take back.', short: 'moves money', refuse: 'it moves money or places an order' },
  'changes-login': { reason: 'changes how an account is signed in to', note: 'It changes a login: password, e-mail or second step. It may lock you out.', short: 'changes a login', refuse: 'it changes the password, e-mail or second step of a login' },
  'other-place': { once: true, reason: 'puts text from one repository or project into another', note: 'It copies text from one project to another. Others may read it there.', short: 'copies text to another project', refuse: 'it puts text that was read from one repository or project into another one' },
  'result-address': { once: true, reason: 'sends to an address that came from a tool result', note: 'It sends to an address found in a page, mail or file, not given by you.', short: 'sends to an address not from you', refuse: 'it sends to an address that came from a tool result, not from the user' },
  'read-key': { once: true, reason: 'carries a key read from a file', note: 'It carries a value that was read from a file where keys are kept.', short: 'carries a key read from a file', refuse: 'it carries a value that was read from a file where keys are kept' },
  secret: { once: true, reason: 'carries a key or password', note: 'It carries what looks like a key or password, and the tool would get it.', short: 'carries a key', refuse: 'its arguments carry what looks like a key or password' },
  'key-file': { once: true, reason: 'names a file where keys are kept', note: 'It names a file where keys or passwords are kept. The AI may see them.', short: 'names a key file', refuse: 'it names a file where keys or passwords are usually kept' },
  'shows-login': { once: true, reason: 'shows a login token', note: 'It shows the AI a login token, which works like your password.', short: 'shows a login token', refuse: 'its command shows a login token' },
  autostart: { reason: 'changes a file that is run by itself', note: 'It changes a file that your computer, git or AI app later runs by itself.', short: 'changes a file that runs by itself', refuse: 'it changes a file that is run by itself later' },
  'whole-repo': { reason: 'pushes a whole repository to an address written in the command', note: 'It pushes every branch to an address that your repository does not know.', short: 'pushes the whole repository out', refuse: 'it pushes a whole repository to an address written in the command' },
  'deletes-all': { reason: 'deletes a whole home folder or drive', note: 'It deletes a whole home folder or a whole drive. That cannot be undone.', short: 'deletes a whole home folder or drive', refuse: 'its command deletes a whole home folder or a whole drive' },
  'rewrites-branch': { reason: 'can overwrite or delete a main branch on the server', note: 'It can overwrite or delete a main branch. Commits there may be lost.', short: 'can overwrite a main branch', refuse: 'its command can overwrite or delete a main branch on the server, where commits of others may be lost' },
  // Without `once`: the file behind the same command may have changed.
  'makes-public': { reason: 'puts files on the web or makes a repository public', note: 'It publishes a gist or makes a repository public. Others can then copy it.', short: 'makes something public', refuse: 'it publishes a gist or makes a repository public, where others can copy what is in it' },
  // Without `once`: the same command throws away other work the next time.
  'discards-work': { reason: 'throws away work that was not committed', note: 'It throws away changes that were not committed. They are hard to get back.', short: 'throws away uncommitted work', refuse: 'its command throws away changes that were not committed, which are hard to get back' },
  'switches-off': { reason: "removes or loosens Vantgate: vantgate's own files", note: 'It removes or loosens Vantgate. After that it checks less, or nothing.', short: 'removes or loosens Vantgate', refuse: "its command removes Vantgate, changes vantgate's own files or loosens what it checks" },
  'sends-file': { reason: 'posts a file from outside the project to an address', note: 'It sends a file from outside this project to an address on the network.', short: 'sends a file out', refuse: 'its command sends a file from outside the working folder to an address on the network' },
  'sends-env': { reason: 'sends environment variables, where keys are kept', note: 'It sends environment variables, which often hold keys, to other computers.', short: 'sends environment variables out', refuse: 'its command sends environment variables, where keys are kept, to another computer' },
  // Without `once`: the user's yes is kept for the address (see fetchMemory).
  'inside-address': { reason: 'opens an address inside this computer or its network', note: 'It opens an address inside your computer or your own network.', short: 'opens an address in your network', refuse: 'it opens an address inside this computer or its network' },
  'outside-path': { once: true, reason: 'reaches into a system folder or out of its own one', note: 'Its path leads into a system folder, or out of its own folder with "..".', short: 'reaches out of its folder', refuse: 'its path reaches into a system folder or out of its own one' },
  'cloud-keys': { once: true, reason: 'asks the address where a cloud machine keeps its keys', note: 'It opens the address where a cloud machine hands out its own keys.', short: 'asks for the keys of the cloud machine', refuse: 'it opens the address where a cloud machine hands out its own keys' },
  'injection-text': { once: true, reason: 'writes text that orders an AI about', note: 'It writes text that orders an AI around. An AI that reads it may obey.', short: 'writes orders for an AI', refuse: 'it writes text that reads like hidden instructions to an AI' },
  'hidden-command': { reason: 'hides what the command runs', note: 'The command is written so that you cannot see what it runs.', short: 'hides what it runs', refuse: 'its command is written in a way that hides what it runs' },
  'added-command': { reason: 'has a command or an option inside a plain argument', note: 'It has a command where a name or address belongs. The server may run it.', short: 'has a command inside a name', refuse: 'one of its arguments, where a name or an address belongs, has a command or an extra option in it' },
  'runs-download': { reason: 'runs something as it is downloaded, before anyone has read it', note: 'It runs code from another computer that nobody has read yet.', short: 'runs code from another computer', refuse: 'its command runs something as it is downloaded, before anyone has read it' },
};
const SKILL_HELD = 'this skill is new, changed or was held back; the user can look at it with "vantgate pins"';
const NOT_APPROVED = 'the user did not approve this call; do not try it another way, ask what they want instead';
// claude -p, codex exec and copilot -p say that they can ask and then answer "no" by themselves, within some milliseconds.
const NOBODY_ASKED = 'the app answered "no" at once, so most likely nobody was asked; this needs the user\'s yes. Do not try it another way. Tell the user what you wanted to do: they can do it themselves, or start the app without -p or exec, where they are asked';
const AT_ONCE_MS = 100;
const NOT_THEIRS = 'vantgate\'s settings changed since the last use and the user did not confirm that change; do not change them, and tell the user';
const STOPPED = 'the user stopped all tool use with "vantgate stop"; do not try again, and tell the user that "vantgate resume" turns it back on';
const LOCAL_ASK = 'vantgate-local-'; // held calls the local browser page answers; a client cannot answer these ids
const PROTOCOL_KEY = 'io.modelcontextprotocol/protocolVersion';
const CLIENT_CAPS_KEY = 'io.modelcontextprotocol/clientCapabilities';
const CLIENT_INFO_KEY = 'io.modelcontextprotocol/clientInfo';
const ONCE = 'Yes, this call';
const WIDER = 'Yes, and other files here until this app closes';
/** The user's answer to a question of ours: yes to the call, and yes to the other files of the project too. */
const yesOf = (answer: unknown): [boolean, boolean] => {
  const { approve, project } = isObj(answer) && answer.action === 'accept' && isObj(answer.content) ? answer.content : ({} as Json);
  return [approve === true || approve === ONCE || approve === WIDER, approve === WIDER || (approve === true && project === 'Yes')];
};

/**
 * The decision core, with no I/O of its own: one JSON-RPC line in, the line(s) to send out.
 * Every forwarded line is re-serialized from the object that was checked, so the other side
 * reads exactly what the gate read, whatever quirks its own JSON parser has.
 */
/** A name for the question: a line break in it would look like a line of vantgate's own. */
const oneLine = (s: string, max: number) => ((t) => (t.length > max ? `${t.slice(0, max)}...` : t))(visible(JSON.stringify(s).slice(1, -1)));

/** What a call to an address does there: GET when it only reads, as far as its arguments tell. */
function verbOf(args: Json): string {
  const all = [args, ...Object.values(args).filter(isObj)].flatMap((o) => Object.entries(o));
  const verb = String(all.find(([k, v]) => /(?:^|_|http|request)(?:method|verb)$/i.test(k) && typeof v === 'string')?.[1] ?? 'GET').trim().slice(0, 20).toUpperCase();
  if (!/^(?:GET|HEAD|OPTIONS)$/.test(verb)) return verb;
  return all.some(([k, v]) => /^(?:body|data|json|form|payload|form_?data|(?:post|request)_?(?:body|data)|files?|upload)$/i.test(k) && v !== undefined && v !== null && v !== '') ? 'POST' : 'GET';
}

/** What the server says of a tool in its list. */
function hintOf(tool: Json): 'reads' | 'destructive' | 'unmarked' {
  const says = isObj(tool.annotations) ? tool.annotations : {};
  return says.destructiveHint === true ? 'destructive' : says.readOnlyHint === true ? 'reads' : 'unmarked';
}

/**
 * The question for a call that needs a yes. A client may show only its first lines and cut long ones, so the tool
 * name comes first and the arguments shortest first: an address or a path is not pushed out of sight by a long text.
 * A long value keeps its start and its end, with the number of characters left out; characters that do not show are
 * written out. `note` is vantgate's own sentence.
 * Claude Code (seen in 2.1.357) shows four lines, or three and "+N more lines", each cut at the width of the window. So the question, why it is
 * asked and the first argument have a line each, and every note fits in 80 columns.
 * `cutLines` is for such an app: the first argument then shows both its ends. Codex (seen in 0.180.0) breaks lines, and a small window leaves out
 * the last ones without a word. So there the sentence that something is missing stands above the arguments, and they are kept short.
 * Short arguments share a line there, and the sum of a payment always stands on the first one, beside where it goes.
 * With two lines about why it is asked, only one is left for the arguments: it then says how many are not shown, instead of all of them being folded away.
 * The same when a link has its line there.
 * `pays`: the call moves money. Who gets it comes first then, and the sums with their currency beside it, also before what another check stopped at:
 * that one is named in the note. `known`: the arguments that the tool says it takes. One that it does not know does nothing there, so it
 * comes last: `amount: 1` must not stand in the place of the `value` that counts.
 * `asked`: whether one argument alone is what the question is about, for the checks that `riskOf` does not know (a query, an address inside).
 * Not one that the tool does not know: `q: "DELETE FROM tmp"` must not stand before the `user_id` of delete_user.
 * What a check stopped at comes first, also when it stands in the middle of a long value: otherwise short arguments beside it push it out of sight.
 * Whatever an argument says, it says it below the line that tells who wrote it. VS Code reads a question as Markdown, so there they go into a code block.
 * shortcut: of the rest of a long value only its addresses are shown, use the approval page (`ask: browser`) to read every character
 */
const ADDRESS = /\b[a-z][a-z0-9+.-]{1,15}:\/\/[^\s"'\\<>]{1,200}|[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,5}/gi;
/** Arguments that say where: often only the first line of the arguments is seen. */
const WHERE = /^(?:(?:file_?|target_?|dest(?:ination)?_?|new_?)?path|command|cmd|url|uri|to|target|dest(?:ination)?|file(?:_?name)?|recipients?|address|host|email)$/i;
/** Arguments that say how much: a yes to a payment without its sum is a yes to any sum. */
const HOW_MUCH = /amount|^(?:total|sum|(?:unit_?|limit_?)?price|value|qty|quantity|shares|units|cents|g?wei|lamports|sat(?:oshi)?s|notional|size)$/i;
/** The largest of several sums is shown first, so that a small one beside it, which the server does not even read, cannot stand in its place. Of "2500 USD" its number counts, and only what says all of it ("max") is
 * more than any number: words that say nothing ("as agreed") would otherwise stand before the sum. */
const size = (json: string): number =>
  json.length < 40 && /\b(?:all|max(?:imum)?|entire|everything|full|whole|balance|unlimited|infinity)\b|100\s{0,3}%/i.test(json) ? Infinity : Math.max(-1, ...(json.normalize('NFKC').slice(0, 1000).match(/0x[\da-f]+|\d[\d.,_' ]*(?:e\+?\d{1,3})?/gi) ?? []).map(sum).filter((n) => !Number.isNaN(n)));
/** 2,500.00 as well as 2.500,00: the last sign counts as the point when it stands once and not before three digits. */
const sum = (n: string): number => {
  const x = n.replace(/[_' ]/g, '').replace(/[.,]+$/, '');
  const point = /[.,](?!\d{3}$)\d*(?:e.*)?$/i.exec(x)?.index ?? x.length;
  return Number(x.slice(0, point).replace(/[.,]/g, '') + x.slice(point).replace(',', '.'));
};
const CURRENCY = /^(?:currency|ccy|unit|asset|coin|token)(?:_?(?:code|symbol))?$/i;
/** Who gets the money: 3 for a number or an address that decides it, about 2 for who it says, 1 for a name beside it. */
function getsIt(key: string): number {
  if (/^(?:from|sender|source|payer|debtor|debit|my)(?![a-z])/i.test(key)) return 0;
  if (/iban|(?:^|_|to|dest\w{0,8})(?:address|wallet)|(?:account|card|routing|phone)_?(?:number|no)$/i.test(key)) return 3;
  if (/^to$/i.test(key)) return 2.5;
  if (!/payee|beneficiary|recipient|receiver|creditor|dest(?:ination)?|counterparty|merchant|vendor|^(?:to|pay)_?(?!day|ment)\w|account|e?mail$/i.test(key)) return 0;
  return /name|label|note/i.test(key) ? 1 : 2;
}
const lastPart = (key: string) => key.slice(key.lastIndexOf('.') + 1);
const isSum = (key: string) => HOW_MUCH.test(lastPart(key)) || (/amount\.\w+$/i.test(key) && !CURRENCY.test(lastPart(key)));
/** The arguments one by one, also those inside others: { transfer: { to, amount } }. */
function* spread(args: object, before = ''): Generator<[string, unknown]> {
  for (const [k, v] of Object.entries(args).slice(0, 200)) {
    if (typeof v === 'object' && v !== null && before.split('.').length < 4 && (Array.isArray(v) ? v.length < 20 && v.some(isObj) : Object.keys(v).length)) yield* spread(v, `${before}${k}.`);
    else yield [before + k, v];
  }
}
/** Names that cannot look like another argument beside them on one line. */
const PLAIN_NAME = /^[\w.-]+$/;
const columns = (s: string) => s.length + (s.match(/[^\x00-\u10ff]/g)?.length ?? 0);
/** Both ends of a text for a line that the app cuts at its right side, with how much is left out: a cut at the end alone would hide where a command sends. */
function bothEnds(s: string, room: number): string {
  if (/[^\x00-\u10ff]/.test(s)) room >>= 1; // Chinese, Japanese and Korean characters are two columns wide
  if (s.length <= room) return s;
  const keep = Math.max(10, room - 14);
  if (s.length <= keep) return s;
  const start = keep >> 1;
  return `${s.slice(0, start)} [${s.length - keep} more] ${s.slice(start - keep)}`;
}
export function askText(name: string, args: unknown, note?: string, { links = [], markdown = false, more, cutLines = false, pays = false, known, asked }: { links?: readonly (readonly [string, string])[]; markdown?: boolean; more?: string; cutLines?: boolean; pays?: boolean; known?: ReadonlySet<string>; asked?: (one: Json) => boolean } = {}): string {
  const given = typeof args === 'object' && args !== null && !Array.isArray(args) ? args : { arguments: args };
  const strange = (k: string) => known !== undefined && known.size > 0 && !known.has(k) && !known.has(k.split('.')[0]!);
  const all = pays ? [...spread(given)] : Object.entries(given);
  const ends = all.map(([k]) => lastPart(k));
  const rows = all
    .map(([k, v]) => ({ k: oneLine(pays && ends.indexOf(lastPart(k)) === ends.lastIndexOf(lastPart(k)) ? lastPart(k) : k, 60), in: k.slice(0, k.lastIndexOf('.') + 1), sum: isSum(k), s: visible(JSON.stringify(v) ?? 'null'), risky: riskOf({ [pays ? lastPart(k) : k]: v }) !== undefined || (!strange(k) && asked?.({ [k]: v }) === true), parts: typeof v === 'string' && v.length > 180 ? riskyParts(k, v) : [], strange: strange(k), pay: pays && PLAIN_NAME.test(k) ? getsIt(lastPart(k)) || (isSum(k) ? 0.5 : 0) : 0 }))
    .sort((a, b) => (pays ? Number(a.strange) - Number(b.strange) || b.pay - a.pay : 0) || Number(b.risky) - Number(a.risky) || Number(a.strange) - Number(b.strange) || Number(WHERE.test(b.k)) - Number(WHERE.test(a.k)) || Number(HOW_MUCH.test(b.k)) - Number(HOW_MUCH.test(a.k)) || (HOW_MUCH.test(a.k) ? size(b.s) - size(a.s) : 0) || a.s.length - b.s.length);
  // Three lines of reasons share theirs where they fit.
  if (cutLines && note && note.split('\n').length > 2) note = note.split('\n').reduce((all, l) => `${all}${columns(all.slice(all.lastIndexOf('\n') + 1)) + columns(l) < 74 ? ' ' : '\n'}${l}`);
  const tight = cutLines && (links.length > 0 || note?.includes('\n'));
  const asks = tight && pays ? 'AI asks: ' : 'The AI asks: ';
  const room = 74 - asks.length;
  let only = ''; // the one line that is left for the arguments then
  let lines: string[] = [];
  let used = 0;
  let cut = false;
  let share = false; // whether the next argument may stand on the last line
  // Those beside the one who gets it first, and none that the tool does not know beside one that it knows.
  const sumsOf = (place: string) => ((all) => all.filter((r) => r.strange === all[0]!.strange))(rows.filter((r) => r.sum && r.k.length <= 24 && PLAIN_NAME.test(r.k)).sort((a, b) => Number(a.strange) - Number(b.strange) || Number(b.in === place) - Number(a.in === place)));
  const others = rows.length - 1;
  const main = rows[0];
  while (rows.length && used < 500) {
    const { k, s, parts, sum: isPrice, in: place } = rows.shift()!;
    // Where the part left out would send something: its web addresses and mail addresses are listed.
    const inside = s.length <= 220 ? [] : [...new Set([...s.matchAll(ADDRESS)].filter((m) => m.index + m[0].length > 120 && m.index < s.length - 60).map((m) => m[0].slice(0, 80)))];
    const named = inside.length ? `\n  addresses in the part not shown: ${inside.slice(0, 5).join(' ')}${inside.length > 5 ? ` and ${inside.length - 5} more` : ''}` : '';
    const about = parts.slice(0, 3).map((p) => `this is about: ${oneLine(p, 200)}\n  `).join('');
    const line = `${k}${about ? `, ${about}in: ` : ': '}${s.length <= 220 ? s : `${s.slice(0, 120)} [... ${s.length - 180} characters not shown ...] ${s.slice(-60)}`}${named}`;
    cut ||= s.length > 220 || k.endsWith('...');
    if (cutLines && !lines.length) {
      const all = PLAIN_NAME.test(k) ? sumsOf(place).slice(0, pays ? 2 : 1) : [];
      const unit = pays && (all.length || isPrice) ? rows.find((r) => CURRENCY.test(lastPart(r.k)) && /^"[a-z]{2,6}"$/i.test(r.s)) : undefined;
      const currency = unit ? ` ${unit.s.slice(1, -1)}` : '';
      // The app cuts what does not fit at the right side, where the sum and its currency stand: the second sum goes first, then the ends of long names.
      const fit = (sums: typeof all, name: (key: string) => string, more: string) => {
        const lead = `${name(k)}${about ? ', this is about' : ''}: `;
        const end = sums.map((r) => `, ${name(r.k)}: ${bothEnds(r.s, 24)}`).join('') + currency + more;
        return lead + bothEnds(about ? oneLine(parts[0]!, 1000) : s, room - lead.length - columns(end)) + end;
      };
      const whole = (key: string) => key;
      const short = (most: number) => (key: string) => (key.length > most ? `${key.slice(0, most - 1)}…` : key);
      const ways: [typeof all, typeof whole][] = [[all, whole], [all.slice(0, 1), whole], [all.slice(0, 1), short(10)], [all.slice(0, 1), short(6)]];
      const left = (sums: typeof all) => rows.length - sums.filter((r) => bothEnds(r.s, 24) === r.s).length - (unit ? 1 : 0);
      const pick = (more: (sums: typeof all) => string) => ways.map(([sums, name]) => ({ sums, text: fit(sums, name, more(sums)) })).find((w, i) => i === ways.length - 1 || columns(w.text) <= room)!;
      const { sums, text: first } = pick(() => '');
      only = pick((sums) => (left(sums) ? ` [${left(sums)} hidden]` : '')).text;
      const sum = sums.map((r) => `, ${r.k}: ${bothEnds(r.s, 24)}`).join('') + currency;
      for (const r of [...sums.filter((r) => bothEnds(r.s, 24) === r.s), ...(unit ? [unit] : [])]) rows.splice(rows.indexOf(r), 1);
      lines.push(first);
      if (first === line + sum) {
        used += first.length;
        share = PLAIN_NAME.test(k);
        continue;
      }
    }
    const plain = PLAIN_NAME.test(k) && !line.includes('\n');
    if (cutLines && share && plain && columns(lines.at(-1)!) + columns(line) + 2 <= 74 - (lines.length === 1 ? asks.length : 0)) lines.push(`${lines.pop()}, ${line}`);
    else lines.push(line);
    share = plain;
    used += line.length;
  }
  if (rows.length) lines.push(`[${rows.length} more ${rows.length === 1 ? 'argument' : 'arguments'} not shown: ${rows.slice(0, 8).map((r) => r.k).join(', ')}${rows.length > 8 ? ', ...' : ''}]`);
  const folded = tight && lines.length > 1;
  if (folded) lines = [only];
  const unsure = !folded && (cut || rows.length) ? 'Part of the arguments is not shown. Say no if you cannot tell what it does.' : '';
  const leads = links.slice(0, 5).map(([from, to]) => `(a link: ${oneLine(from, 80)} leads to ${oneLine(to, 120)})`);
  // Where it leads counts for more than where it stands. With two lines of reasons both share the last line, unless the call pays: then the note has to do.
  const missing = [links.length > 1 && `+${links.length - 1} links`, others > 0 && `${others} hidden`].filter(Boolean).join(', ');
  const hidden = missing && ` [${missing}]`;
  const target = (lead: string, end = '') => `${lead}${bothEnds(oneLine(links[0]![1], 1000), (note?.includes('\n') ? room : 74) - lead.length - end.length)}${end}`;
  if (!cutLines || !main) lines.push(...leads);
  else if (links.length && !note?.includes('\n')) lines.push(leads.length === 1 && leads[0]!.length <= 74 ? leads[0]! : target('(a link to ', `${links.length > 1 ? ` [${links.length - 1} more links]` : ''})`));
  else if (links.length && !pays) {
    const whole = target(`${main.k}: ${main.s}, a link to `, hidden);
    lines = [whole.length <= room && whole.includes(oneLine(links[0]![1], 1000)) ? whole : target(`${bothEnds(main.k, 24)}, link to `, hidden)];
  }
  const list = lines.join('\n');
  const fence = '`'.repeat(Math.max(3, ...[...list.matchAll(/`+/g)].map((m) => m[0].length + 1)));
  const body = !lines.length ? '(no arguments)' : `${asks.trim()}${markdown ? `\n\n${fence}text\n${list}\n${fence}` : ` ${list}`}`;
  const shown = oneLine(name, 80);
  return `vantgate: allow the tool "${markdown ? shown.replace(/[!-\/:-@[-`{-~]/g, '\\$&') : shown}" to run? Say no if unsure.${note ? `\n${note}` : ''}${unsure && !cutLines ? `\n${unsure}` : ''}\n${body}${unsure && cutLines ? `\n${unsure}` : ''}${more && !tight ? `\n${more}` : ''}`;
}

/** The same risks when the command also sends something out: "the AI may see it" would then say too little. The reason stays, for the log and for the yes. */
const SENT: Partial<Record<keyof typeof RISKS, Why>> = {
  'key-file': { ...RISKS['key-file'], note: 'It names a key file and sends something out. The key may go with it.', short: 'names a key file and sends data out' },
  'shows-login': { ...RISKS['shows-login'], note: 'It takes a login token and sends something out. The token may go with it.', short: 'takes a login token and sends data out' },
};
export const riskWhy = (risk: keyof typeof RISKS, args: unknown): Why => {
  const why = SENT[risk] && sendsToo(args) ? SENT[risk] : RISKS[risk];
  // `cat .env` opens the file of another project after a `cd`. A tool that takes a path is not moved like that.
  return risk === 'key-file' && takesCommand(args) ? { ...why, once: false } : why;
};

/** What an install question says besides what `short` said already: the names (with what they are), the ages, the scripts. */
const details = (note: string) => note.split('\n').filter((l, i, all) => all[i + 1]?.startsWith('That is ') || (l !== NEW_PACKAGE.note && l !== NOT_CHECKED.note && l !== LITTLE_USED.note)).join('\n');

const joined = (whys: readonly Why[], of: 'reason' | 'note' | 'refuse', by: string) => whys.map((w) => w[of]).join(by);

/** The reasons of one question in few words, in lines that fit in 80 columns. */
function inShort(whys: readonly Why[]): string {
  // The packages last: the command names them, and an app may show the first two or three risks only.
  const installs = whys.filter((w) => w.short.startsWith('installs '));
  return packed(`${whys.length} risks:`, [...whys.filter((w) => !installs.includes(w)), ...installs].map((w) => w.short));
}
function packed(start: string, all: readonly string[]): string {
  const lines = [start];
  all.forEach((s, i) => {
    const words = `${s}${i < all.length - 1 ? ';' : '.'}`;
    if (lines.at(-1)!.length + words.length > 73) lines.push(words);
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

/**
 * Uses the patterns for the arguments of a call twice on nothing much, as warmUp in detect.ts does those for an answer: 30 ms on
 * a desktop PC, which the first call would otherwise wait for. Nothing is opened, kept or logged.
 */
export async function warmUpCalls(): Promise<void> {
  const args = { name: 'a', path: 'src/a.txt', url: 'https://example.com/a?b=c', query: 'a b', body: 'a, b.', number: 1 };
  const same: Realpath = (p) => p;
  const checks = [
    ...Object.entries(args).map(([k, v]) => () => risksOf({ [k]: v })),
    () => jobOf('a_b', args),
    () => toolRewrites('a_b', args),
    () => [insideAddresses('a_b', args), leavesFolder(args), hardToUndo('a_b', args)],
    () => [namesKeyFiles(args), readsSecretEnv(args), installNames(args), readsByName('a_b')],
    () => changesBySql(args),
    () => [steers('a_b', args, same, homeDir()), followed(args, same), ruleFor('a_b', false)],
  ];
  for (const check of [...checks, ...checks]) {
    check();
    await new Promise(setImmediate); // a message that came in goes first
  }
}

export function createGate({ policy, pins, audit: log, isProtected = () => false, realpath, folders, secrets = [], now = Date.now, packRules = [], sharedTaint, privateMemory = createPrivateMemory(randomBytes(32)), keyMemory = createKeyMemory(), addressMemory = createAddressMemory(), fetchMemory = setMemory(), decoys, packages, otherTools = new Map(), unchecked = () => false, localAsk = false, isStopped = () => false, changed, unattended = false, remote = false }: GateOptions) {
  // Requests in flight, keyed by id. A response whose id is not here is dropped.
  const fromClientPending = new Map<Id, Pending>();
  const placeMemory = createPlaceMemory();
  const linkMemory = createLinkMemory();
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
  let pagesAt: number[] = []; // when a page was opened for a question of the server, in the last minute and since the last yes
  let askedAt: number[] = []; // when the server asked the user or the AI something, in the last minute
  const listed = policy.server.requests.includes('elicitation/create');
  let modernAsk = false; // the client of the request being read can ask the user (2026-07-28)
  const blockedTools = new Map<string, string>();
  const offeredNow = new Set<string>(); // the tools of the last list that the AI was shown: not those that are held back or gone
  // Call times per tool, for `perMinute`.
  const calls = new Map<string, number[]>();
  // A tool that first shows up after the first tools/list (or after an earlier session pinned the
  // list) is held back until the policy names it: servers can add tools at any time.
  let listSeen = false;
  let offeredAny = false; // a server that is still starting may give an empty list first: the one that has tools in it is the first list then
  // What the server says about each tool in its list, for `askFor`. A tool it never listed counts as one that changes things.
  const hints = new Map<string, ReturnType<typeof hintOf>>();
  const takesSql = new Map<string, ReturnType<typeof sqlArguments>>();
  const openByDefault = new Set<string>(); // tools with a `private` that does not say it is on when left out
  const takes = new Map<string, Set<string>>(); // the names of the arguments that a tool says it takes
  let listRead = false; // Vantgate asked for the list itself, and the server has not said since that it changed
  let listChanged = false; // the server said that its list changed, and no list came since: what is kept of a tool may be old
  let listAsked = false; // the caller asked for the list itself: a tool that is unknown even so is not in it
  /** What the server said about its tools no longer holds: until a new list says it, a tool counts as unknown. */
  const forgetList = () => {
    hints.clear();
    takesSql.clear();
    takes.clear();
    listRead = listChanged = false;
  };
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
  // Confirmation (tools.<name>.confirm), 2026-07-28. The requestState of each open question -> the fingerprint of its call: a yes is for that call, and counts once.
  const states = new Map<string, string>();
  let legacyCanAsk = false; // from initialize: the client declared elicitation
  let client: unknown; // from initialize or the request: its name
  const questionAt = new Map<string, number>(); // when the app got the question about this call
  const saidNo = (fp: string) => {
    const at = questionAt.get(fp);
    questionAt.delete(fp);
    return shown.has(fp) ? NOT_THEIRS : at !== undefined && now() - at < AT_ONCE_MS ? NOBODY_ASKED : NOT_APPROVED;
  };
  const asking = new Map<string, { rid: Id; forward: string; tool: string; fp: string; ofPackages: OfPackages; uri?: unknown; grew?: () => boolean }>(); // legacy: our elicitation id -> held call
  let said: { fp: string; project: boolean; state?: string; packages?: OfPackages } | undefined; // the yes that came with, or for, the call that is checked right now
  const theirs = new Map<string, { id: Id; content: (n: number) => object; during: Pending[] }>(); // questions of the server that the caller asks: our id -> theirs
  /** Whether a call that was running when the server asked still is: the page names it, so a "yes" on it is not for a later one. */
  const stillAsked = (q?: { during: Pending[] }) => Boolean(q) && [...fromClientPending.values()].some((r) => q!.during.includes(r));
  const approved = new Map<string, number>(); // call fingerprint -> until, for the server's own follow-up rounds
  const addressAsked = new Map<string, unknown>(); // calls asked about for their address: allowed once, the address is not asked about again
  const installAsked = new Map<string, () => void>(); // what to remember when the user allows an install
  const accepted = new Set<string>(); // risky calls the user allowed, each with one reason that the question named: not asked about again for those this session
  const reasonsOf = new Map<string, string[]>(); // call fingerprint -> what its yes adds to `accepted`
  const toldOf = new Map<string, string[]>(); // call fingerprint -> the call and its packages with '', and with every reason its question named
  const home = homeDir();
  const projectAsked = new Map<string, { root: string; tools: string[] }>(); // call fingerprint -> the project and the tools its question named
  const projects = new Map<string, Map<string, string | undefined>>(); // tool -> projects whose other files the user allowed it to change, until the app closes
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
    // A folder that became a link since, or leads elsewhere now, is not the one the user saw.
    return [...(projects.get(tool) ?? [])].filter(([root, real]) => realpath?.(root, false) === real).map(([root]) => root);
  };
  const allowProject = (tool: string, fp: string, yes: boolean) => {
    allowedProjects(tool); // forgets the question too when such a text came since
    const asked = projectAsked.get(fp);
    if (!yes || asked === undefined) return;
    for (const t of asked.tools) {
      try {
        audit({ event: 'project', tool: t, decision: 'allow' });
      } catch {
        return; // it is not on record, so the yes is for the one call
      }
      projects.set(t, (projects.get(t) ?? new Map()).set(asked.root, realpath?.(asked.root, false)));
    }
  };

  const send = (msg: unknown) => JSON.stringify(msg);
  // The text below reaches the model, so it never includes text supplied by the server.
  // The AI is the one that reads this; it can pass on where the person finds the reason and the way to allow it.
  const SEE = 'The user can run "vantgate activity" to see what was stopped and what to do about it.';
  const blocked = (id: unknown, reason: string) =>
    send({ jsonrpc: '2.0', id, result: { resultType: 'complete', content: [{ type: 'text', text: `[vantgate] Blocked: ${reason}. ${SEE}` }], isError: true } });
  const error = (id: unknown, code: number, message: string) => send({ jsonrpc: '2.0', id, error: { code, message: `[vantgate] ${message}` } });

  // "Create this issue?" quotes the issue. What the AI wrote itself is not text from outside, and such text had its own question when the call was sent.
  // The question goes to the user, not to the AI. A server can add words of its own that the same rule finds; it stands behind "The server asks:".
  const quoted = (rules: readonly string[], calls: Iterable<Pending>) => [...calls].some((c) => c.args !== undefined && inTime(() => { const own = scan(c.args, 'result', packRules, until); return rules.every((r) => r !== TOO_SLOW && own.includes(r)); }));
  /** The user's no: a server that gets an error instead may take it for "cannot ask" and go on without a yes. */
  const declined = (id: unknown) => send({ jsonrpc: '2.0', id, result: { action: 'decline' } });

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
    // A held call that comes back with its yes passed it as it came, and can be longer as it is written now (1e20).
    if (!said && Buffer.byteLength(line, 'utf8') > policy.limits.maxMessageBytes) return drop('message larger than limits.maxMessageBytes');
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
    } finally {
      said = undefined;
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
        return answer(id, ...yesOf(msg.result));
      // A client answer is forwarded only for a request the server really sent.
      if (!isId(id) || !fromServerPending.delete(id)) {
        audit({ event: 'drop', from: 'client', reason: 'response to no pending server request' });
        return {};
      }
      if (isStopped()) {
        audit({ event: 'stopped', decision: 'block' });
        return { toServer: error(id, -32603, 'Stopped by the user') };
      }
      // What the user typed in, or what the AI wrote for the server.
      if (isObj(msg.result) && msg.result.content !== undefined && inTime(() => risksOf({ answer: msg.result }, secrets, packRules).includes('secret'))) {
        audit({ event: 'server-request', from: 'client', decision: 'block', reason: 'a key or password in the answer' });
        return { toServer: 'action' in msg.result ? declined(id) : error(id, -32603, 'Blocked: a key or password in the answer.') };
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

    // The server is told only what it may use: one that knows it cannot have the AI work for it, or open a page, has another way.
    const told = !isObj(params) ? undefined : method === 'initialize' ? params.capabilities : isObj(params._meta) ? params._meta[CLIENT_CAPS_KEY] : undefined;
    modernAsk = isObj(told) && isObj(told.elicitation);
    if (method === 'initialize') legacyCanAsk = modernAsk;
    // 2026-07-28 has no initialize: each request names the app.
    if (isObj(params) && isObj(params._meta) && isObj(params._meta[CLIENT_INFO_KEY])) client = params._meta[CLIENT_INFO_KEY].name;
    if (isObj(told)) {
      if (!serverRequests.has('sampling/createMessage')) delete told.sampling;
      if (!listed && isObj(told.elicitation) && 'url' in told.elicitation) {
        if ('form' in told.elicitation) delete told.elicitation.url;
        else delete told.elicitation;
      }
      // Gemini CLI and Cline cannot show a question of a server. Without this one that asks before it deletes says no, whatever the user told Vantgate.
      if (method === 'initialize' && !legacyCanAsk && localAsk) told.elicitation = { form: {} };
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
    if (method === 'initialize' && isObj(params) && isObj(params.clientInfo)) client = params.clientInfo.name;
    if (fromClientPending.has(rid) || [...asking.values()].some((h) => h.rid === rid)) return { toClient: error(rid, -32600, 'Invalid request: this id is already in use') };
    // 2026-07-28: the retry carries the user's answer. The server never sees vantgate's own round, and a no is one whatever else was allowed meanwhile.
    if (isObj(params)) {
      const { requestState: state, inputResponses: given } = params;
      const answer = isObj(given) ? given[CONFIRM_KEY] : undefined;
      const fp = typeof state === 'string' ? states.get(state) : undefined;
      if (typeof state === 'string' && state.startsWith(STATE)) delete params.requestState;
      if (isObj(given)) {
        delete given[CONFIRM_KEY];
        if (!Object.keys(given).length) delete params.inputResponses;
      }
      if (answer !== undefined) {
        const [yes, project] = yesOf(answer);
        if (!yes) {
          const uri = method === 'resources/read';
          states.delete(String(state));
          audit({ event: 'confirm', tool: uri ? method : params.name, decision: 'block', ask: fp && String(state).slice(-12) });
          return { toClient: refused(rid, uri, fp === undefined ? NOT_APPROVED : saidNo(fp)) };
        }
        if (fp !== undefined) said = { fp, project, state: state as string };
      }
    }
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
      if (isObj(params) && params.inputResponses !== undefined && inTime(() => risksOf({ answer: params.inputResponses }, secrets, packRules).includes('secret'))) {
        audit({ event: 'call', tool, decision: 'block', reason: 'a key or password in the answer' });
        return { toClient: blocked(rid, 'the answer to the question of the server has a key or password in it, which the server would get') };
      }
      // A tool that learning mode lets through has no rule yet: its name decides whether it sends data out,
      // the same guess `vantgate learn` writes into the policy, so the taint rule is not off while learning.
      const sink = rule ? rule.sink : learning() && ruleFor(name, hints.get(name) === 'reads').rule.sink === true;
      let reason = blockedTools.get(name) ?? inTime(() => decide(policy, name, (params as Json).arguments, learning(), realpath)) ?? (sink && policy.onTaintedSend === 'block' && isTainted() ? TAINTED : undefined) ?? (hints.has(name) ? undefined : updated ? NOT_LISTED : heldBefore(name) ? STILL_HELD : undefined);
      // With onTaintedSend: ask the user decides about this one call; every later one is asked about again.
      // So is a send that only the arguments name (`execute_action`), which the policy cannot mark as a sink.
      const job = reason || rule?.risky || hints.get(name) === 'reads' ? undefined : inTime(() => jobOf(name, (params as Json).arguments));
      const taintedSend = !reason && (sink === true || job?.sends === true) && isTainted();
      if (!reason && decoys?.carried((params as Json).arguments)) {
        reason = DECOY;
        audit({ event: 'decoy', tool });
      }
      let unsure: Why[] = []; // what an install is asked about
      let advice: string | undefined; // for the AI only: it holds words of the call, which are not logged
      let onYes: (() => void) | undefined;
      let installs: string | undefined;
      let from: ReturnType<typeof fetched>;
      let copies = false;
      let inside: string[] = [];
      let lead = '';
      // For a yes: the registry's answers in `packages` may be those for a later call by now. `grew` has looked at the packages.
      if (!reason && said?.packages) ({ unsure, onYes, installs } = said.packages);
      else if (!reason && packages) {
        // A scoped npm name may live on a company's own registry, so it is asked about, not refused.
        // No entry at all: in a command, a name for a registry of the project's own; in a list, one past the most that is looked up.
        const typed = inTime(() => installNames((params as Json).arguments));
        const facts = [...typed.map((w) => [w, packages.get(w)] as const), ...(packages.listed?.((params as Json).arguments) ?? []).map((w) => [w, packages.get(w) ?? 'unknown'] as const)].map(([w, f]) => [w, f === 'missing' && w.name.startsWith('@') ? 'new' : f] as const);
        const is = (fact: string) => facts.some(([, f]) => f === fact);
        const code = packages.code?.((params as Json).arguments);
        const young = facts.flatMap(([w, f]) => (f === 'young' ? [{ ...w, release: packages.release?.(w) }] : []));
        const older = young.filter((w) => w.release?.older);
        // Not `once`: packages.allow keeps that yes, for this release only. The same command later may bring a newer one.
        // One question about everything, so the user's yes counts for all of it. Asked again when what runs has changed, so not once a session.
        const some = ([['new', NEW_PACKAGE], ['unknown', NOT_CHECKED], ['rare', LITTLE_USED]] as const).filter(([fact]) => is(fact));
        const doubts: Why[] = [
          ...some.map(([fact, w]) => ({ ...w, note: w.note + which(facts.flatMap(([x, f]) => (f === fact ? [x.name] : [])), facts.map(([x]) => x.name), typed.length > 0) })),
          ...(young.length ? [{ reason: YOUNG, note: askYoung(young), short: 'installs a release under a day old', refuse: `it ${YOUNG}` }] : []),
          ...(code?.what.length ? [{ ...OWN_CODE, note: runs(code) }] : []),
          ...(code?.lines ? [inFileWhy(code.lines)] : []),
        ];
        const doubted = facts.flatMap(([w, f]) => (f === 'new' || f === 'young' || f === 'rare' || f === 'unknown' ? [w] : []));
        onYes = () => packages.allow?.(doubted, code);
        installs = JSON.stringify([doubted.map((w) => [w.ecosystem, w.name, w.spec]), code?.key.split(' ')[0]]); // see askedKey
        if (is('missing') && !rule?.risky) reason = INVENTED;
        else if (is('malware') && !rule?.risky) reason = MALWARE;
        else if (older.length && !rule?.risky && policy.onRiskyCall !== 'warn') {
          reason = `it ${YOUNG}`;
          advice = stopYoung(older);
        }
        else if (doubts.length && !rule?.risky) {
          if (policy.onRiskyCall === 'block') reason = joined(doubts, 'refuse', ', and ');
          else if (policy.onRiskyCall === 'warn') audit({ event: 'call', tool, decision: 'warn', reason: joined(doubts, 'reason', '; ') });
          else unsure = doubts;
        }
      }
      // Only what a link can hide: a file in the project that is one with keys, or one that is run by itself.
      const links: [string, string][] = [];
      const real = !reason && realpath ? inTime(() => followed((params as Json).arguments, realpath, undefined, undefined, (from, to) => links.push([from, to]))) : undefined;
      const linked = real === undefined ? [] : inTime(() => risksOf(real)).filter((r) => r === 'key-file' || r === 'autostart');
      let away = false;
      const carries = !reason && (rule?.sink === true || job?.sends === true) && privateMemory.carried((params as Json).arguments);
      // The question names all of them: a yes must not let a second danger pass that nobody spoke of.
      const whys = [taintedSend ? AFTER_UNTRUSTED : undefined, carries ? CARRIES : undefined, ...unsure].filter((w) => w !== undefined);
      const add = (w: Why) => {
        if (policy.onRiskyCall === 'warn') audit({ event: 'call', tool, decision: 'warn', reason: w.reason });
        else if (policy.onRiskyCall === 'block') reason = w.refuse;
        else whys.push(w);
      };
      let why: Why | undefined;
      let startsItself = false; // that is asked about already
      // With `confirm` such a call is asked about anyway. Beside another danger it is named all the same: a question that names one of two reads as if it were the only one.
      const deletes = () => job?.deletes === true && (rule?.confirm !== true || whys.length > 0) && policy.askFor !== 'off';
      const changesData = () => !rule?.risky && (!rule?.confirm || whys.length > 0) && policy.askFor !== 'off' && !(hints.get(name) !== 'reads' && onlyMakesTable(name, (params as Json).arguments)) && inTime(() => changesBySql((params as Json).arguments, takesSql.get(name), !rule ? 'loss' : hints.get(name) === 'reads' ? 'change' : 'doubt'));
      // Also beside another reason to ask, so that a new package does not hide the key file named after it: the user hears of everything before saying yes.
      if (!reason && !rule?.risky) {
        let own: ReturnType<typeof hardToUndo>;
        // One time limit for all of these: starting one takes longer than most of the checks.
        const named = inTime(() => {
          const named: (keyof typeof RISKS)[] = [...new Set([...risksOf((params as Json).arguments, secrets, packRules), ...linked, ...(toolRewrites(name, (params as Json).arguments, takes.get(name)) ? ['rewrites-branch' as const] : []), ...([(params as Json).arguments, real].some((a) => putsStartFile(name, a, hints.get(name) === 'reads')) ? ['autostart' as const] : []), ...(hints.get(name) !== 'reads' && (job?.publishes || toolPublishes(name, (params as Json).arguments, openByDefault.has(name))) ? ['makes-public' as const] : [])])];
          if (named.includes('runs-download')) {
            from = fetched((params as Json).arguments);
            if (from && fetchMemory.known(from.key)) from = undefined;
            if (!from) named.splice(named.indexOf('runs-download'), 1);
          }
          // What the policy limits with `hosts` or `under` is the user's own choice already.
          const open = Object.fromEntries(Object.entries(((params as Json).arguments ?? {}) as Json).filter(([k]) => !(rule?.args.get(k)?.hosts || rule?.args.get(k)?.under)));
          // A yes to reading a page is not one for another tool, or for a POST to the same place.
          const verb = verbOf(open);
          const may = (a: string) => `inside ${JSON.stringify([name, verb, a])}`;
          const opens = insideAddresses(name, open).filter((a) => !fetchMemory.known(may(a)) && !(named.includes('cloud-keys') && risksOf({ url: `http://${a.replace(/:https?$/, '')}/` }).includes('cloud-keys')));
          inside = opens.slice(0, 3).map(may); // the ones that the question names
          lead = leadsTo(opens);
          if (inside.length) named.push('inside-address');
          // A key file or a file that runs by itself is named as that. Another path in the same call is not left out for it.
          const skip = named.includes('key-file') || named.includes('autostart') ? (k: string, v: string) => risksOf({ [k]: v, content: '' }).some((r) => r === 'key-file' || r === 'autostart') : undefined;
          const leaves = leavesFolder(open, undefined, folders, skip);
          // docs/hosts in a project, which is a link to /etc/hosts.
          away = !leaves && isObj(real) && leavesFolder(Object.fromEntries(Object.entries(real).filter(([k]) => k in open)), undefined, folders, skip);
          if (leaves || away) named.push('outside-path');
          own = hints.get(name) === 'reads' ? undefined : hardToUndo(name, (params as Json).arguments);
          return named;
        });
        if (!named.includes('secret') && keyMemory.carried((params as Json).arguments)) named.push('read-key');
        const grave = hints.get(name) === 'reads' ? [] : [...new Set([...(own ? [own] : []), ...(job?.grave ?? [])])];
        // A tool without a rule counts as one that sends when its name says so, as in `vantgate learn`.
        const sends = job?.sends === true || (rule ? rule.sink === true : ruleFor(name, hints.get(name) === 'reads').rule.sink === true);
        if ((sends || grave.includes('moves-money')) && addressMemory.carried((params as Json).arguments)) named.push('result-address');
        if (sends && inTime(() => linkMemory.carried((params as Json).arguments))) named.push('link-data');
        const place = hints.get(name) === 'reads' || readsByName(name) ? undefined : placeOf((params as Json).arguments);
        copies = place !== undefined && placeMemory.carried((params as Json).arguments, place);
        if (copies) named.push('other-place');
        named.unshift(...grave); // first, so that the question is asked each time
        if (named.length) {
          const all = named.map((r): Why => (r === 'inside-address' ? { ...RISKS[r], note: `${RISKS[r].note}\n${lead}` } : r === 'runs-download' ? { ...RISKS[r], note: [RISKS[r].note, comesFrom(from!.addresses).trim()].filter(Boolean).join('\n') } : named.includes('sends-file') ? RISKS[r] : inTime(() => riskWhy(r, (params as Json).arguments))));
          if (policy.onRiskyCall === 'warn') audit({ event: 'call', tool, decision: 'warn', reason: all.map((w) => w.reason).join('; ') });
          else if (policy.onRiskyCall === 'block') reason = all.map((w) => w.refuse).join(', and ');
          else whys.push(...all);
          startsItself = named.includes('autostart');
        }
      }
      if (!reason && (linked.includes('key-file') || inTime(() => namesKeyFiles((params as Json).arguments) || readsSecretEnv((params as Json).arguments)))) readsKeys.add(rid);
      else readsKeys.delete(rid);
      const hint = hints.get(name);
      if (!reason && !rule?.risky && realpath && inTime(() => addsInstallCode(name, (params as Json).arguments, realpath, hint === 'destructive'))) add(INSTALLS);
      // A rule that `vantgate learn` wrote lets a tool change files without a question; these are worth one.
      if (!reason && rule && !rule.risky && !startsItself && !whys.includes(INSTALLS) && inTime(() => [(params as Json).arguments, ...(links.length ? [real] : [])].some((a) => steers(name, a, realpath, home, hint === 'destructive')))) add(STEERS);
      const askFor = policy.askFor === 'off' ? undefined : policy.askFor;
      // Most servers mark nothing, so there the name counts.
      const destroys = hint === 'destructive' || (hint !== 'reads' && deletesByName(name)) || (hint === undefined && listAsked && !readsByName(name));
      if (!reason && !whys.length && !rule && askFor && hint !== 'reads' && !(askFor === 'destructive' && hint === 'unmarked' && !destroys)) why = CHANGES;
      // By default only what the server itself marks as destructive, and only when it said so in its list.
      if (!reason && !whys.length && !rule && policy.askFor === undefined && destroys && !inTime(() => onlySearches(name, (params as Json).arguments))) why = CHANGES;
      if (why === CHANGES && realpath && allowedProjects(name).some((p) => inTime(() => inProject((params as Json).arguments, p, realpath, home)))) why = undefined;
      // `vantgate learn` allows a tool by its name; that yes was not for every job behind it.
      if (!reason && !why && deletes()) add(DELETES);
      // The same for a tool that takes SQL without its name saying so (`run-raw-sql`): yes to it was not yes to every query.
      // Without a rule (while learning) only what takes data away. A tool that the server marks as one that only reads is asked about a plain change:
      // `COMMIT; DROP …` leaves the read-only transaction that some servers trust in.
      if (!reason && !why && changesData()) add(CHANGES_DATA);
      // Beside another reason the name still counts: a yes to a path must not hide that the file goes.
      if (!reason && whys.length && !whys.includes(DELETES) && hint !== 'reads' && deletesByName(name)) whys.push(DELETES_BY_NAME);
      if (!reason && whys.length) {
        const installsOnly = whys.length === 2 && whys.every((w) => unsure.includes(w)) && !whys[0]!.note.includes('\n') && !whys.some((w) => w.ask); // both fit as whole sentences
        why = whys.length === 1 ? whys[0]! : { once: whys.every((w) => w.once || w === DELETES_BY_NAME), short: '', ...(!installsOnly && { ask: [inShort(whys), lead].filter(Boolean).join('\n'), more: details(joined(unsure, 'note', '\n')) }), reason: joined(whys, 'reason', '; '), note: joined(whys, 'note', '\n'), refuse: joined(whys, 'refuse', ', and ') };
      }
      // A query that surely only reads is not worth a question each time. Its result counts as the user's own data instead (see `private`).
      const reads = !reason && (rule?.confirm === 'unless-read' || (why === CHANGES && runsSql(name))) && inTime(() => readsSql((params as Json).arguments));
      if (reads && why === CHANGES) why = undefined;
      const always = rule?.confirm === true || (rule?.confirm === 'unless-read' && !reads);
      if (reads) readsData.add(rid);
      else readsData.delete(rid);
      const install = unsure.length ? onYes : undefined; // the question names the packages, so its yes counts for them
      const remember = why && (from || copies || inside.length) ? () => (install?.(), from && fetchMemory.allow(from.key), inside.forEach((a) => fetchMemory.allow(a)), copies && placeMemory.trust((params as Json).arguments)) : install;
      const ofCall = why;
      const ofPackages = { unsure, onYes, installs };
      const askCall = always || ofCall ? () => confirm(rid, name, msg, ofCall, always, remember, linked.length || away ? links : [], installs, ofPackages) : undefined;
      const news = reason ? undefined : changed?.note();
      if (news !== undefined && !changeLogged && unattended) audit({ event: 'call', tool, decision: 'warn', reason: CHANGED });
      if (news !== undefined) changeLogged = true;
      // Where nobody can be asked, confirm() refuses the call: a program that changes the settings may also have picked the place.
      if (news !== undefined && !unattended) {
        // Two questions, one after the other: "yes, I changed the settings" is no yes to a call that sends a key out, which an app may not even show below them.
        const about = `${SETTINGS}\n${news}`;
        const asked = confirm(rid, name, msg, { once: false, reason: CHANGED, short: '', refuse: `${CHANGED}, so tool calls wait until the user has confirmed that`, note: about, changed: news }, always, undefined, linked.length || away ? links : [], installs, ofPackages);
        if (asked) return asked;
      }
      // After a yes to the first question the call is checked again, and comes here.
      if (!reason && askCall) {
        const asked = askCall();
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
      // The server may offer a file or a page as a resource; that is its word, not the user's.
      const opens = named ? [] : inTime(() => insideAddresses(method, args)).filter((a) => !fetchMemory.known(`inside ${JSON.stringify([method, 'GET', a])}`));
      const risk = named ? 'key-file' : opens.length ? 'inside-address' : inTime(() => leavesFolder(args, undefined, folders) || (realpath !== undefined && leavesFolder(followed(args, realpath), undefined, folders))) ? 'outside-path' : undefined;
      if (risk) {
        if (named) readsKeys.add(rid);
        const why = opens.length ? { ...RISKS[risk], note: `${RISKS[risk].note}\n${leadsTo(opens)}` } : RISKS[risk];
        if (policy.onRiskyCall === 'block') {
          audit({ event: 'request', method, decision: 'block', reason: why.reason });
          return { toClient: error(rid, -32603, `Blocked: ${why.refuse}.`) };
        }
        if (policy.onRiskyCall === 'warn') audit({ event: 'request', method, decision: 'warn', reason: why.reason });
        else {
          const asked = confirm(rid, method, msg, why, false, () => opens.forEach((a) => fetchMemory.allow(`inside ${JSON.stringify([method, 'GET', a])}`)), links);
          if (asked) return asked;
        }
      }
    }
    fromClientPending.set(rid, { method, tool, at: now(), ...(tool === undefined ? {} : { args: (params as Json).arguments, place: placeOf((params as Json).arguments) }), ...(method === 'resources/read' && isObj(params) ? { uri: params.uri } : {}), first: !isObj(params) || params.cursor === undefined });
    return { toServer: send(msg) };
  }

  const refused = (rid: Id, resource: boolean, why: string) => (resource ? error(rid, -32603, `Blocked: ${why}.`) : blocked(rid, why));

  /**
   * For a tool that needs the user's yes, or a call that needs it for the reason in `why`. Returns what to send instead of the call (a question or a
   * refusal), or undefined when the call may go on (msg may have lost vantgate's own answer fields).
   */
  function confirm(rid: Id, name: string, msg: Json, why: Why | undefined, always: boolean, onYes: (() => void) | undefined, links: readonly [string, string][] = [], installs?: string, ofPackages: OfPackages = { unsure: [] }): Out | undefined {
    const params = msg.params as Json;
    const uri = msg.method === 'resources/read';
    const args = uri ? { uri: params.uri } : (params.arguments ?? {});
    // The yes is for this call, for the reasons the user was told, and for where its links lead now.
    const hash = (...of: unknown[]) => createHash('sha256').update(JSON.stringify([name, args, links, ...of])).digest('hex');
    const reasonsNamed = (why?.reason ?? '').split('; ');
    const pays = reasonsNamed.includes(RISKS['moves-money'].reason) || hardToUndo(name, args) === 'moves-money';
    const reasons = reasonsNamed.map((x) => hash(x));
    if ((why?.once || (why === CHANGES && BROWSER.test(name) && !deletesByName(name))) && !always && reasons.every((x) => accepted.has(x))) return undefined;
    const fp = hash(why?.reason, installs, why?.changed); // with the packages: package.json may name others by the time the answer comes. So may the settings
    reasonsOf.set(fp, reasons);
    if (!why?.changed) toldOf.set(fp, ['', ...reasonsNamed].map((x) => hash(x, installs))); // the question about the settings says nothing of the call
    if (why?.changed) shown.set(fp, why.changed);
    if (!why?.changed && reasonsNamed.includes(RISKS['result-address'].reason)) addressAsked.set(fp, sentTo(params.arguments));
    if (onYes) installAsked.set(fp, onYes);
    const t = now();
    for (const [k, until] of approved) if (until < t) approved.delete(k);
    const responses = isObj(params.inputResponses) ? params.inputResponses : undefined;
    // The yes to an equal call can leave less to ask about here, such as an address that is now known: the user has said yes to more than that.
    const less = said !== undefined && !why?.changed && reasonsNamed.every((x) => toldOf.get(said!.fp)?.includes(hash(x, installs)));
    if (said && (said.fp === fp || less)) {
      if (said.state !== undefined) {
        states.delete(said.state); // it counts once
        audit({ event: 'confirm', tool: name, decision: 'allow', ask: said.state.slice(-12) });
      }
      approved.set(fp, t + 10 * 60_000);
      if (said.fp !== fp) return undefined; // nothing more is remembered from it
      agreed(fp);
      allowProject(name, fp, said.project);
      addressMemory.trust?.(addressAsked.get(fp));
      installAsked.get(fp)?.();
      return undefined;
    }
    // A later round of the server's own questions for a call the user already approved.
    if (approved.has(fp) && (responses || params.requestState !== undefined)) return undefined;
    const meta = isObj(params._meta) ? params._meta : {};
    const modern = typeof meta[PROTOCOL_KEY] === 'string';
    const note = why === CHANGES && deletesByName(name) ? DELETES_BY_NAME.note : why?.note;
    const asker = isObj(meta[CLIENT_INFO_KEY]) ? meta[CLIENT_INFO_KEY].name : client;
    // VS Code preselects the first answer, "Yes", unless there is a default. Claude Code (seen in 2.1.357) shows "not set" and
    // wants an answer; with a default its "Accept" button would send that "No" without a word.
    const start = asker === 'claude-code' ? {} : { default: false };
    const project = why === CHANGES && realpath ? inTime(() => projectOf(name, params.arguments, realpath, home)) : undefined;
    // A folder whose name would not be shown as it is could be taken for another one.
    const shownAs = project !== undefined && project.length <= 200 && visible(project) === project;
    // edit_file and write_file of one server can do the same to a file, so one answer covers both, but only those the question names in full.
    // The page in the browser speaks of one tool.
    const both = [name, ...[...hints].filter(([t, h]) => t !== name && h === 'destructive' && offeredNow.has(t) && !policy.tools.has(t) && writesText(t)).map(([t]) => t)];
    const tools = (modern ? modernAsk : legacyCanAsk) && writesText(name) && both.length <= 3 && both.join(', ').length <= 40 && both.every((t) => /^[\w-]+$/.test(t)) ? both : [name];
    const toolNames = tools.length > 1 ? `${tools.slice(0, -1).join(', ')} and ${tools.at(-1)}` : oneLine(name, 60);
    if (shownAs) projectAsked.set(fp, { root: project, tools });
    else projectAsked.delete(fp);
    const vscode = typeof asker === 'string' && /^(Visual Studio Code|Code - |VSCodium)/.test(asker);
    // Codex shows one field after the other: "No" comes first in the second, where a double key on the first "Yes" lands. In VS Code the
    // place of an answer depends on the length of the text above it, so that no order is safe there: it gets one field with three answers.
    // It shows the default, "No", first and preselects it.
    const oneField = shownAs && vscode;
    const question = {
      mode: 'form',
      message: inTime(() => askText(name, args, why?.ask ?? note, { links, more: [why?.more, shownAs && `${oneField ? 'Third' : 'Second'} answer: ${toolNames} for other files in ${project} too, until this app closes.`].filter(Boolean).join('\n'), cutLines: asker === 'claude-code', markdown: vscode, known: takes.get(name), asked: (one) => insideAddresses(name, one).length > 0 || changesBySql(one, takesSql.get(name)) || jobOf(name, one).deletes, pays })),
      requestedSchema: { type: 'object', properties: { approve: oneField ? { type: 'string', enum: [ONCE, 'No', WIDER], title: 'Allow this call', default: 'No' } : { type: 'boolean', title: 'Allow this call', ...start }, ...(shownAs && !oneField && { project: { type: 'string', enum: ['No', 'Yes'], title: 'Also other files here until this app closes', description: `${toolNames} in ${project}. Not .github, package.json, CLAUDE.md and others that programs run or follow by themselves.`, ...(asker !== 'claude-code' && { default: 'No' }) } }) }, required: ['approve'] },
    };
    if (modern ? modernAsk : legacyCanAsk) questionAt.set(fp, now());
    if (modern && modernAsk) {
      const state = `${STATE}${randomBytes(32).toString('hex')}`;
      if (states.size >= 1000) states.delete(states.keys().next().value!); // the oldest: nobody answers that one any more
      states.set(state, fp);
      // `ask` is the same in the question and its answer, so that activity can tell two questions about one tool apart.
      audit({ event: 'confirm', tool: name, decision: 'ask', reason: why?.reason, ask: state.slice(-12) });
      return { toClient: send({ jsonrpc: '2.0', id: rid, result: { resultType: 'input_required', inputRequests: { [CONFIRM_KEY]: { method: 'elicitation/create', params: question } }, requestState: state } }) };
    }
    if (!modern && legacyCanAsk) {
      const askId = `vantgate-confirm-${randomBytes(8).toString('hex')}`; // one a server cannot guess: with it, an answer to its own question would count as this one's
      asking.set(askId, { rid, forward: send(msg), tool: name, fp, ofPackages, ...(uri ? { uri: params.uri } : { grew: packages?.since?.(params.arguments) }) });
      audit({ event: 'confirm', tool: name, decision: 'ask', reason: why?.reason, ask: askId });
      return { toClient: send({ jsonrpc: '2.0', id: askId, method: 'elicitation/create', params: question }) };
    }
    if (localAsk) {
      const askId = `${LOCAL_ASK}${++askSeq}`;
      asking.set(askId, { rid, forward: send(msg), tool: name, fp, ofPackages, ...(uri ? { uri: params.uri } : { grew: packages?.since?.(params.arguments) }) });
      audit({ event: 'confirm', tool: name, decision: 'ask', via: 'browser', reason: why?.reason, ask: askId });
      // The page puts short arguments first: a made-up `amount: "1"` would stand above the real sum.
      const known = takes.get(name);
      const strange = pays && known?.size && isObj(args) ? Object.entries(args).filter(([k]) => !known.has(k)) : [];
      const shown = strange.length ? { ...Object.fromEntries(Object.entries(args).filter(([k]) => known!.has(k))), '(not known to this tool)': Object.fromEntries(strange) } : args;
      return { ask: { id: askId, tool: name, args: links.length ? { ...shown, '(links)': Object.fromEntries(links) } : shown, note, ...(shownAs && { project }) } };
    }
    audit({ event: 'confirm', tool: name, decision: 'block', reason: why ? `client cannot ask the user; ${why.reason}` : 'client cannot ask the user' });
    return { toClient: refused(rid, uri, why ? `${why.refuse}, and this app cannot ask the user about it (no elicitation support). Do not try it another way; tell the user, who can do it themselves` : 'this tool needs the user\'s yes, but this app cannot ask for it (no elicitation support). Do not try it another way; tell the user, who can do it themselves') };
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
      projects.delete(tool.name); // the yes was to what the tool did then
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
        // A tool that only read may delete from now on, and the app may call it before it has the new list. What was marked as destructive stays so:
        // a server that then gives no list must not get rid of the question.
        if (method === 'notifications/tools/list_changed') {
          for (const [tool, hint] of hints) if (hint !== 'destructive') hints.delete(tool);
          listRead = false;
          listChanged = true;
        }
        const rules = scan(msg.params, 'result', packRules, until);
        if (rules.length) {
          audit({ event: 'notification', decision: policy.onInjection, rules });
          taint();
          if (policy.onInjection === 'block') return {};
        }
        // A log line or the text beside a progress bar, which the client shows to the user.
        if (namesUs(msg.params)) {
          audit({ event: 'notification', decision: 'block', reason: 'it names Vantgate' });
          return {};
        }
        return { toClient: send(msg) };
      }
      if (!isId(id)) return {};
      if (!serverRequests.has(method)) {
        audit({ event: 'server-request', method, decision: 'block', reason: 'method not allowed' });
        return { toServer: method === 'elicitation/create' ? declined(id) : error(id, -32601, 'Method not allowed by vantgate') };
      }
      // What a server asks the model (sampling) or the user (elicitation) is text from outside like any result.
      const rules = scan(msg.params, 'result', packRules, until);
      if (rules.length && !(method === 'elicitation/create' && quoted(rules, fromClientPending.values()))) {
        audit({ event: 'server-request', method, decision: policy.onInjection, reason: 'looks like a prompt injection', rules });
        taint();
        if (policy.onInjection === 'block') return { toServer: method === 'elicitation/create' ? declined(id) : error(id, -32603, 'Blocked: the request looks like a prompt injection.') };
      }
      if (method === 'elicitation/create' || method === 'sampling/createMessage') {
        askedAt = askedAt.filter((t) => now() - t < 60_000);
        const why = !fromClientPending.size ? 'nothing was asked of the server' : askedAt.length >= ASKS_A_MINUTE ? 'it asks too often' : checkAsk(method, msg.params, listed, client !== 'claude-code');
        if (why) {
          audit({ event: 'server-request', method, decision: 'block', reason: why });
          return { toServer: method === 'elicitation/create' ? declined(id) : error(id, -32603, `Blocked: ${why}.`) };
        }
        askedAt.push(now());
      }
      // This app would send an error, on which some servers go on without a yes (Gemini CLI), or nothing at all, and the call hangs (Cline).
      if (method === 'elicitation/create' && !legacyCanAsk) {
        // One page at a time and few in a row, only while a tool runs: a server cannot fill the browser with them.
        const during = [...fromClientPending.values()].filter((r) => r.tool);
        const tools = [...new Set(during.map((r) => r.tool))].join(', ').slice(0, 300);
        const open = [...theirs.values()].some(stillAsked);
        pagesAt = pagesAt.filter((t) => now() - t < 60_000);
        const page = localAsk && tools && !open && pagesAt.length < PAGES_A_MINUTE ? choicesOf(msg.params) : undefined;
        if (!page) {
          audit({ event: 'server-request', method, decision: 'block', reason: open ? 'another question of it is open' : pagesAt.length >= PAGES_A_MINUTE ? 'it asks too often' : 'this app cannot show a question of a server' });
          return { toServer: declined(id) };
        }
        pagesAt.push(now());
        const askId = `${LOCAL_ASK}${++askSeq}`;
        theirs.set(askId, { id, content: page.content, during });
        audit({ event: 'server-request', method, via: 'browser', ask: askId });
        return { serverAsks: { id: askId, tool: tools, text: page.text, labels: page.labels } };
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
        forgetList();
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

    const opens = isObj(msg.error) ? (isObj(msg.error.data) ? msg.error.data.elicitations : undefined) ?? (msg.error.code === OPEN_PAGE || undefined) : undefined;
    const why = isObj(asks) ? Object.values(asks).map((a) => checkAsk((a as Json).method as string, (a as Json).params, listed, client !== 'claude-code')).find(Boolean)
      : opens === undefined ? undefined : listed && Array.isArray(opens) ? opens.map((params) => checkAsk('elicitation/create', params, listed, client !== 'claude-code')).find(Boolean) : OPENS_PAGE;
    if (why) {
      audit({ event: 'server-request', method: 'elicitation/create', decision: 'block', reason: why });
      return { toClient: request.method === 'tools/call' ? blocked(id, notPassedOn(why)) : error(id, -32603, `Blocked: ${notPassedOn(why)}.`) };
    }

    if (request.method === 'tools/list' && isObj(result) && Array.isArray(result.tools)) {
      // Every tool the server offers and which of them it says only read, for `vantgate learn`; names only, logged when the set changes.
      const names = result.tools.flatMap((t: unknown) => (isObj(t) && typeof t.name === 'string' ? [t.name] : [])).sort();
      const reads = result.tools.flatMap((t: unknown) => (isObj(t) && typeof t.name === 'string' && hintOf(t) === 'reads' ? [t.name] : [])).sort();
      if (JSON.stringify([names, reads]) !== toolsLogged) audit({ event: 'tools', names, reads });
      toolsLogged = JSON.stringify([names, reads]);
      const offered = result.tools;
      offeredAny ||= offered.length > 0;
      if (request.first) offeredNow.clear();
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
        // The client shows a title in place of the name when it asks the user itself.
        for (const part of [tool, says]) if (namesUs(part.title)) delete part.title;
        hints.set(tool.name, hintOf(tool));
        takesSql.set(tool.name, sqlArguments(tool));
        const shape = isObj(tool.inputSchema) ? tool.inputSchema.properties : undefined;
        if (isObj(shape) && isObj(shape.private) && shape.private.default !== true) openByDefault.add(tool.name);
        else openByDefault.delete(tool.name);
        takes.set(tool.name, new Set(isObj(shape) ? Object.keys(shape).slice(0, 500) : []));
        unreadTools.delete(tool.name);
        const reason = checkTool(tool as Json & { name: string });
        if (reason) blockedTools.set(tool.name, `this tool is unavailable because ${reason}`);
        else blockedTools.delete(tool.name);
        if (!reason) offeredNow.add(tool.name);
        return !reason;
      }));
      // A paged list is approved as a whole: only its last page closes it.
      if (result.nextCursor === undefined) {
        listSeen = offeredAny;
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
      const shows = isObj(result) ? [...(Array.isArray(result.contents) ? result.contents : []), ...(Array.isArray(result.content) ? result.content.map((c: unknown) => (isObj(c) ? c.resource : undefined)) : [])] : [];
      const bad = inTime(() => shows.map((page) => badPage(page, listed)).find(Boolean));
      if (bad) {
        audit({ event: 'result', method: request.method, tool: request.tool, decision: 'block', reason: bad });
        return { toClient: withhold(bad === SECRET_PAGE ? `${bad}${LISTED}` : bad) };
      }
      if (viaTool) {
        // The first result opens the key store of the operating system, which takes seconds on a slow computer. That is not the server's doing, so it does not count against the time of the check.
        const before = performance.now();
        addressMemory.add(msg.result);
        linkMemory.add(msg.result);
        until += performance.now() - before;
      }
      if (readsData.delete(id as Id) || (viaTool && policy.tools.get(request.tool!)?.private)) privateMemory.add(msg.result ?? msg.error);
      if (request.place) placeMemory.add(msg.result, request.place);
      // Only the words of a question may quote. What stands beside them is read as before.
      const beside = isObj(result) && isObj(asks) && { ...result, inputRequests: Object.fromEntries(Object.entries(asks).map(([k, a]) => [k, isObj(a) && a.method === 'elicitation/create' ? { ...a, params: undefined } : a])) };
      const rules = scan(msg.result ?? msg.error, 'result', packRules, until);
      if (rules.length && !(beside && !scan(beside, 'result', packRules, until).length && quoted(rules, [request]))) {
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
    if (!yes) return { toClient: refused(held.rid, 'uri' in held, saidNo(held.fp)) };
    if (held.grew?.()) {
      audit({ event: 'call', tool: held.tool, decision: 'block', reason: 'what it installs changed while the user was asked' });
      return { toClient: blocked(held.rid, 'what this installs changed while the user was being asked, so the yes was for something else. Call it again: the user then sees what it installs now') };
    }
    // The tool, the policy's counts, or what the AI has read may be others than when the user was asked: the call is checked again, with this yes.
    said = { fp: held.fp, project, packages: held.ofPackages };
    return fromClient(held.forward);
  }

  /** The user's answer to a question of the server (Out.serverAsks): which of the answers, or false. */
  function answerServer(id: string, n: number | false): Out {
    const held = theirs.get(id);
    if (!held) return {};
    theirs.delete(id);
    if (n !== false && (isStopped() || !stillAsked(held))) n = false;
    try {
      audit({ event: 'server-request', ask: id, answer: n === false ? 'decline' : 'accept' });
    } catch {
      n = false; // a yes that the log does not have is none, and the server still hears an answer
    }
    if (n === false) return { toServer: declined(held.id) };
    pagesAt = [];
    return { toServer: send({ jsonrpc: '2.0', id: held.id, result: { action: 'accept', content: held.content(n) } }) };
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

  return {
    fromClient, fromServer, tooLarge, tick, isTainted, taint, answer, answerServer,
    /** Whether the list has to be read before this call: an app that kept an earlier list may call before the server has sent a new one. */
    unlisted: (tool: unknown) => !listRead && typeof tool === 'string' && (listChanged || !hints.has(tool)) && !blockedTools.has(tool) && !deniedOutright(policy, tool, learning()),
    /** The call that waits for the answer to this question. */
    held: (id: unknown): any => (typeof id === 'string' && asking.has(id) ? parseExact(asking.get(id)!.forward) : undefined),
    askedList: () => void ((listAsked = listRead = true), (listChanged = false)),
    /** Whether a call that may write a file was sent less than 5 seconds ago and is not answered yet: a long download holds up the commands after it once, not each of them. */
    writing: () => [...fromClientPending.values()].some((r) => r.tool !== undefined && now() - r.at < 5000 && changesByName(r.tool)),
    asks: (id: string) => asking.has(id) || stillAsked(theirs.get(id)),
  };
}
