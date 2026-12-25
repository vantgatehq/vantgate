import { readFileSync } from 'node:fs';
import { posix, win32 } from 'node:path';
import { isMap, parse, parseDocument } from 'yaml';
import { elsewhere, isObj, undotted } from './paths.ts';
import type { Sandbox } from './sandbox.ts';
import { PERSONAL_KINDS, type PersonalKind } from './privacy.ts';

export type Mode = 'block' | 'warn';

/** Conditions on one argument; every one given must hold. */
export interface ArgRule {
  /** A regular expression the value (as written and with "." and ".." resolved) must match. */
  pattern?: RegExp;
  /** The value must be an absolute path inside one of these folders, after "." and ".." are resolved. */
  under?: string[];
  /** The value must be an http(s) URL whose host is one of these (exact, or "*.example.com" for subdomains). */
  hosts?: string[];
  /** The value may start with "-". Off by default for path-, ref- and name-like arguments (see OPTION_LIKE_ARG). */
  options?: boolean;
}

export interface ToolRule {
  action: 'allow' | 'deny';
  args: Map<string, ArgRule>;
  /** Its results are untrusted text (web pages, issues, mail): reading them taints the session. */
  source: boolean;
  /** It can send data out (mail, HTTP, posting): refused once the session is tainted. */
  sink: boolean;
  /** Its results are the user's own data: a `sink` call that carries a piece of them needs the user's yes. */
  private: boolean;
  /** At most this many calls in any 60 seconds; 0 means no limit. */
  perMinute: number;
  /** Count `perMinute` separately for each value of this argument (a project, a customer). */
  perMinuteBy?: string;
  /**
   * Every call needs the user's yes, asked through the client (elicitation), bound to the exact arguments.
   * 'unless-read' (`confirm: true # unless-read`): except one whose arguments hold SQL that surely only reads (sql.ts).
   */
  confirm: boolean | 'unless-read';
  /** Files named in its arguments are copied before the call, so `vantgate rollback` can put them back. */
  backup: boolean;
  /** Its calls are meant to handle keys or key files: onRiskyCall does not apply. */
  risky: boolean;
  /** For this tool's results in place of the policy's onInjection, for a tool whose harmless results keep being held back. */
  onInjection?: Mode;
}

export interface Policy {
  default: 'allow' | 'deny';
  /**
   * Learning mode: until this time (ms since epoch), tools the policy does not list are allowed
   * and logged, so `vantgate learn` can suggest rules from real use. Afterwards they are denied again.
   */
  learnUntil: number | undefined;
  onInjection: Mode;
  onToolChange: Mode;
  /** A call that carries a key, names a file where keys are kept, or hides what it runs (see outgoing.ts): ask the user, block, or only log. */
  onRiskyCall: 'ask' | Mode;
  /** A tool that sends data out, called after the session read untrusted content: refused (the default), or the user is asked about that one call. */
  onTaintedSend: 'block' | 'ask';
  /** Tools the policy does not list, by what the server says about them: ask before the ones marked destructive, or before all not marked read-only. */
  /** Unset: only tools the server marks as destructive, or without a mark though they delete by their name. 'off': never. */
  askFor?: 'destructive' | 'changes' | 'off';
  /** Kinds of personal data masked in everything the server sends back. */
  redact: PersonalKind[];
  server: {
    /** Environment variables passed through from vantgate's own environment. */
    env: string[];
    /** Secrets from <state>/secrets.env, given to the server and redacted from what it sends back. */
    secrets: string[];
    /** Requests the server may send to the client besides ping and roots/list. */
    requests: string[];
    /** For a remote server: the secret sent as `Authorization: Bearer <value>`. Must also be in `secrets`. */
    bearer: string | undefined;
    /** A remote server may resolve to a private network address (10/8, 192.168/16, ...). Cloud metadata addresses stay blocked. */
    allowPrivateNetwork: boolean;
    /** Refuse to start a package runner (npx, uvx, docker run, ...) whose package is not pinned to one exact release. */
    requirePinned: boolean;
    /** Ask the public malware list about a package runner's package before starting it. Sends its name and version. */
    malwareCheck: boolean;
    /** Ask the public registries whether a package a call installs exists. Off: no package name leaves this computer for that. */
    packageCheck: boolean;
    /** Run the server in the system's sandbox (see sandbox.ts). */
    sandbox: Sandbox | undefined;
    /** The same for one program each, by the name the audit log has for it (`npm:@playwright/mcp`): used in place of `sandbox`. */
    sandboxes: Record<string, Sandbox | undefined>;
  };
  limits: { maxMessageBytes: number; maxDepth: number; callTimeoutSeconds: number };
  /** An outside program that judges tool results after the built-in rules pass them (see classifier.ts). */
  classifier: { command: string[]; timeoutSeconds: number } | undefined;
  tools: Map<string, ToolRule>;
}

/**
 * Requests a server may always send to the client. Of the questions to the user (elicitation) only those that are answered
 * with a choice: most are a server's own "Delete this file?", and a server that cannot ask often does nothing. See checkAsk().
 */
export const BASE_SERVER_REQUESTS = ['ping', 'roots/list', 'elicitation/create'];
/** Requests a server may be allowed to send with `server.requests`. */
const OPTIONAL_SERVER_REQUESTS = ['sampling/createMessage', 'elicitation/create'];

type Rec = Record<string, unknown>;

// A typo such as `acton: deny` must stop startup, not silently allow the tool.
function rec(v: unknown, where: string, keys: string[]): Rec {
  if (!isObj(v)) throw new Error(`policy: ${where} must be a mapping`);
  for (const k of Object.keys(v)) {
    if (!keys.includes(k)) throw new Error(`policy: unknown key "${k}" in ${where} (a typo, or a setting of a newer vantgate)`);
  }
  return v;
}

function oneOf<T extends string>(v: unknown, allowed: readonly T[], where: string): T {
  if (!allowed.includes(v as T)) throw new Error(`policy: ${where} must be one of ${allowed.join(', ')}`);
  return v as T;
}

function bool(v: unknown, where: string): boolean {
  if (v === undefined) return false;
  if (typeof v !== 'boolean') throw new Error(`policy: ${where} must be true or false`);
  return v;
}

function names(v: unknown, where: string, allowed?: string[]): string[] {
  if (v === undefined) return [];
  if (!Array.isArray(v) || !v.every((x) => typeof x === 'string')) throw new Error(`policy: ${where} must be a list of names`);
  for (const x of v) {
    if (allowed ? !allowed.includes(x) : !/^[A-Za-z_][A-Za-z0-9_]*$/.test(x))
      throw new Error(`policy: ${where} cannot contain "${x}"${allowed ? `; allowed: ${allowed.join(', ')}` : ''}`);
  }
  return v;
}

function int(v: unknown, fallback: number, min: number, where: string): number {
  if (v === undefined) return fallback;
  if (!Number.isInteger(v) || (v as number) < min) throw new Error(`policy: ${where} must be an integer of at least ${min}`);
  return v as number;
}

function learnUntil(v: unknown): number | undefined {
  if (v === undefined) return undefined;
  const t = typeof v === 'string' || v instanceof Date ? new Date(v).getTime() : NaN;
  if (Number.isNaN(t)) throw new Error('policy: learnUntil must be a date and time, such as 2026-12-23T09:00:00Z');
  return t;
}

function bearer(v: unknown, secrets: string[]): string | undefined {
  if (v === undefined) return undefined;
  if (typeof v !== 'string' || !secrets.includes(v)) throw new Error('policy: server.bearer must name one of server.secrets (so it is also masked in replies)');
  return v;
}

function sandbox(v: unknown, at = 'server.sandbox'): Sandbox | undefined {
  if (v === undefined || v === false) return undefined;
  const s = rec(v === true ? {} : v, at, ['read', 'write', 'network']);
  const folders = (list: unknown, where: string): string[] => {
    if (list === undefined) return [];
    if (!Array.isArray(list) || !list.every((d) => typeof d === 'string' && isAbsolutePath(d))) throw new Error(`policy: ${where} must be a list of absolute paths`);
    return list;
  };
  return { read: folders(s.read, `${at}.read`), write: folders(s.write, `${at}.write`), network: bool(s.network, `${at}.network`) };
}

/**
 * The tools with `# unless-read` behind their `confirm: true`. It is a comment because a release before 0.1.19 does not start with a value it does
 * not know. This way it loads the file and asks about every call, and so does a file that lost its comments.
 */
function unlessRead(text: string): Set<string> {
  const found = new Set<string>();
  if (!/#[ \t]*unless-read/.test(text)) return found;
  const tools = parseDocument(text).get('tools');
  for (const { key, value } of isMap(tools) ? tools.items : []) {
    if (!isMap(value)) continue;
    // Behind `confirm: true`, or behind the braces of a tool that is written on one line.
    const said = [(value.get('confirm', true) as { comment?: string | null } | undefined)?.comment, value.flow && value.comment];
    if (said.some((c) => c && /^[ \t]*unless-read\b/.test(c))) found.add(String(key));
  }
  return found;
}

/** The policy file format this program reads. It goes up only when an older program would read a file wrongly. */
export const POLICY_VERSION = 1;

/** `program`: the server it is for (Setup.program), when it has settings of its own. */
export function parsePolicy(text: string, program = ''): Policy {
  const raw = rec(parse(text) ?? {}, 'top level', ['version', 'default', 'learnUntil', 'onInjection', 'onToolChange', 'onRiskyCall', 'onTaintedSend', 'askFor', 'redact', 'server', 'limits', 'classifier', 'tools']);
  // A file without the line is version 1. A newer file may hold settings this program would read wrongly, so it is refused.
  if (raw.version !== undefined && raw.version !== POLICY_VERSION) {
    throw new Error(
      Number.isInteger(raw.version) && (raw.version as number) > POLICY_VERSION
        ? `policy: this file is version ${raw.version}, written for a newer vantgate than this one (which reads version ${POLICY_VERSION}); update vantgate`
        : `policy: version must be ${POLICY_VERSION}`,
    );
  }
  const exceptReads = unlessRead(text);
  const tools: Policy['tools'] = new Map();
  for (const [name, t] of Object.entries(rec(raw.tools ?? {}, 'tools', Object.keys(raw.tools ?? {})))) {
    const tool = rec(t ?? {}, `tools.${name}`, ['action', 'args', 'source', 'sink', 'private', 'perMinute', 'perMinuteBy', 'confirm', 'backup', 'risky', 'onInjection']);
    const args = new Map<string, ArgRule>();
    for (const [arg, a] of Object.entries(rec(tool.args ?? {}, `tools.${name}.args`, Object.keys(tool.args ?? {})))) {
      const where = `tools.${name}.args.${arg}`;
      const { pattern, under, hosts, options } = rec(a, where, ['pattern', 'under', 'hosts', 'options']);
      const r: ArgRule = {};
      if (pattern !== undefined) {
        if (typeof pattern !== 'string') throw new Error(`policy: ${where}.pattern must be a string`);
        try {
          r.pattern = new RegExp(pattern);
        } catch {
          throw new Error(`policy: ${where}.pattern is not a valid regular expression`);
        }
      }
      if (under !== undefined) {
        if (!Array.isArray(under) || !under.length || !under.every((d) => typeof d === 'string' && isAbsolutePath(d)))
          throw new Error(`policy: ${where}.under must be a list of absolute folder paths`);
        r.under = under.map((d) => normalizePath(d));
      }
      if (hosts !== undefined) {
        if (!Array.isArray(hosts) || !hosts.length || !hosts.every((h) => typeof h === 'string' && /^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*$/i.test(h)))
          throw new Error(`policy: ${where}.hosts must be a list of host names, such as api.github.com or *.example.com`);
        r.hosts = hosts.map((h) => h.toLowerCase());
      }
      if (options !== undefined) r.options = bool(options, `${where}.options`);
      if (!r.pattern && !r.under && !r.hosts && r.options === undefined) throw new Error(`policy: ${where} needs pattern, under, hosts or options`);
      args.set(arg, r);
    }
    tools.set(name, {
      action: oneOf(tool.action ?? 'allow', ['allow', 'deny'], `tools.${name}.action`),
      args,
      source: bool(tool.source, `tools.${name}.source`),
      sink: bool(tool.sink, `tools.${name}.sink`),
      private: bool(tool.private, `tools.${name}.private`),
      perMinute: int(tool.perMinute, 0, 1, `tools.${name}.perMinute`),
      ...(tool.perMinuteBy !== undefined && { perMinuteBy: String(tool.perMinuteBy) }),
      confirm: bool(tool.confirm, `tools.${name}.confirm`) && (exceptReads.has(name) ? 'unless-read' : true),
      backup: bool(tool.backup, `tools.${name}.backup`),
      risky: bool(tool.risky, `tools.${name}.risky`),
      ...(tool.onInjection !== undefined && { onInjection: oneOf<Mode>(tool.onInjection, ['block', 'warn'], `tools.${name}.onInjection`) }),
    });
  }
  const server = rec(raw.server ?? {}, 'server', ['env', 'secrets', 'requests', 'bearer', 'allowPrivateNetwork', 'requirePinned', 'malwareCheck', 'packageCheck', 'sandbox', 'sandboxes']);
  if (server.sandboxes !== undefined && !isObj(server.sandboxes)) throw new Error('policy: server.sandboxes must be a mapping');
  const sandboxes = Object.fromEntries(Object.entries(server.sandboxes ?? {}).map(([name, v]) => [name, sandbox(v, `server.sandboxes.${name}`)]));
  const limits = rec(raw.limits ?? {}, 'limits', ['maxMessageBytes', 'maxDepth', 'callTimeoutSeconds']);
  return {
    default: oneOf(raw.default ?? 'deny', ['allow', 'deny'], 'default'),
    learnUntil: learnUntil(raw.learnUntil),
    onInjection: oneOf(raw.onInjection ?? 'block', ['block', 'warn'], 'onInjection'),
    // Credentials in known formats are masked unless the policy sets `redact` itself.
    redact: (raw.redact === undefined ? ['credentials'] : names(raw.redact, 'redact', [...PERSONAL_KINDS])) as PersonalKind[],
    onToolChange: oneOf(raw.onToolChange ?? 'block', ['block', 'warn'], 'onToolChange'),
    onRiskyCall: oneOf(raw.onRiskyCall ?? 'ask', ['ask', 'block', 'warn'], 'onRiskyCall'),
    onTaintedSend: oneOf(raw.onTaintedSend ?? 'block', ['block', 'ask'], 'onTaintedSend'),
    askFor: raw.askFor === undefined ? undefined : oneOf(raw.askFor, ['destructive', 'changes', 'off'] as const, 'askFor'),
    server: {
      env: names(server.env, 'server.env'),
      secrets: names(server.secrets, 'server.secrets'),
      requests: names(server.requests, 'server.requests', OPTIONAL_SERVER_REQUESTS),
      bearer: bearer(server.bearer, names(server.secrets, 'server.secrets')),
      allowPrivateNetwork: bool(server.allowPrivateNetwork, 'server.allowPrivateNetwork'),
      requirePinned: bool(server.requirePinned, 'server.requirePinned'),
      malwareCheck: bool(server.malwareCheck ?? true, 'server.malwareCheck'),
      packageCheck: bool(server.packageCheck ?? true, 'server.packageCheck'),
      sandbox: Object.hasOwn(sandboxes, program) ? sandboxes[program] : sandbox(server.sandbox),
      sandboxes,
    },
    limits: {
      maxMessageBytes: int(limits.maxMessageBytes, 4 * 1024 * 1024, 1024, 'limits.maxMessageBytes'),
      maxDepth: int(limits.maxDepth, 64, 4, 'limits.maxDepth'),
      callTimeoutSeconds: int(limits.callTimeoutSeconds, 120, 1, 'limits.callTimeoutSeconds'),
    },
    classifier: classifier(raw.classifier),
    tools,
  };
}

function classifier(v: unknown): Policy['classifier'] {
  if (v === undefined) return undefined;
  const c = rec(v, 'classifier', ['command', 'timeoutSeconds']);
  if (!Array.isArray(c.command) || !c.command.length || !c.command.every((x) => typeof x === 'string' && x))
    throw new Error('policy: classifier.command must be a list of strings, such as [python, prompt-guard.py]');
  return { command: c.command as string[], timeoutSeconds: int(c.timeoutSeconds, 10, 1, 'classifier.timeoutSeconds') };
}

/** Whether the policy can never allow this tool, whatever its arguments. Such tools are left out of tools/list. */
export function deniedOutright(policy: Policy, tool: string, learning = false): boolean {
  const rule = policy.tools.get(tool);
  return rule ? rule.action === 'deny' : policy.default === 'deny' && !learning;
}

/** What to say to someone who has not set vantgate up yet. */
export const noPolicy = (file: string): string => `no policy file at ${file}; run "vantgate setup" to put the servers of your clients behind vantgate (it writes one), or "vantgate init" to write one by hand`;
export const loadPolicy = (file: string, program?: string): Policy => parsePolicy(readFileSync(file, 'utf8'), program);

/** Returns the reason a call is denied, or undefined when it is allowed. */
/**
 * A value with "." or ".." path segments, as the server will resolve it. The pattern must match
 * both forms: "/srv/data/../../etc/passwd" passes "^/srv/data/" as written, but not as resolved.
 */
export function resolvedPath(v: string): string {
  if (!/(^|[\\/])\.{1,2}([\\/]|$)/.test(v)) return v;
  return (v.includes('\\') ? win32 : posix).normalize(v);
}

const isAbsolutePath = (p: string) => posix.isAbsolute(p) || /^[a-z]:[\\/]/i.test(p) || /^\\\\[^\\]/.test(p);
const isWindowsPath = (p: string) => /^[a-z]:[\\/]/i.test(p) || p.startsWith('\\\\');
/** "." and ".." resolved, one separator, no trailing separator; Windows paths lower-cased (case-insensitive there). */
export function normalizePath(p: string): string {
  if (isWindowsPath(p)) return win32.normalize(p).replace(/(?<!\\)\\+$/, '').toLowerCase();
  return posix.normalize(p).replace(/(?<!\/)\/+$/, '') || '/';
}

/**
 * Follows symbolic links on this machine: the real path of `p` (through its deepest existing
 * folder when `p` itself does not exist yet), or undefined when nothing of it exists here.
 */
export type Realpath = (p: string, mustExist: boolean) => string | undefined;

const lexicallyUnder = (value: string, folder: string) => {
  const p = normalizePath(value);
  const sep = isWindowsPath(value) ? '\\' : '/';
  return isWindowsPath(folder) === isWindowsPath(value) && (p === folder || p.startsWith(folder.endsWith(sep) ? folder : folder + sep));
};

/**
 * Whether a path argument is an absolute path inside one of the folders. With `realpath`, a folder
 * that exists on this machine must also contain the path once symbolic links are followed, so a
 * link inside the folder that points outside it does not let a call out.
 * shortcut: checked at call time; a link the server creates between the check and its own open is not seen.
 */
export function pathUnder(value: string, folders: readonly string[], realpath?: Realpath): boolean {
  if (!isAbsolutePath(value) || value.includes('\0')) return false;
  const bare = isWindowsPath(value) ? undotted(value, true) : value;
  if (bare !== value && !pathUnder(bare, folders, realpath)) return false;
  return folders.some((f) => {
    if (!lexicallyUnder(value, f)) return false;
    const realFolder = realpath?.(f, true);
    if (realFolder === undefined) return true; // not on this machine (a container or remote path): lexical check only
    // As the system reads "gone/../link", and as a server does that takes ".." out first.
    return [...new Set([value, resolvedPath(value)])].every((v) => {
      if (elsewhere(v, [f])) return false; // a link in the folder that leads to another computer; it is not followed there
      const real = realpath!(v, false);
      return real !== undefined && lexicallyUnder(real, normalizePath(realFolder));
    });
  });
}

/** Whether a URL argument is http(s), carries no user name or password, and points at one of the hosts. */
export function urlHostAllowed(value: string, hosts: readonly string[]): boolean {
  // URL parsers disagree on backslashes, spaces and stray characters: "http://good.com\\@evil.com" is
  // good.com to the WHATWG parser here but evil.com to Python's httpx and urllib. So only a plainly
  // written URL passes, and the host as written must be the host the WHATWG parser reads.
  const plain = /^https?:\/\/([^/?#\\@\s%]+)(?:[/?#][^\\\s]*)?$/i.exec(value);
  if (!plain) return false;
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    return false;
  }
  if ((u.protocol !== 'https:' && u.protocol !== 'http:') || u.username || u.password) return false;
  if (plain[1].toLowerCase().replace(/:\d*$/, '') !== u.hostname) return false;
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  return hosts.some((h) => (h.startsWith('*.') ? host.endsWith(h.slice(1)) && host.length > h.length - 1 : host === h));
}

// Arguments that servers commonly pass to a command line (git, rg, ffmpeg, ...) as a path, ref or name.
const OPTION_LIKE_ARG = /^(paths?|files?|filename|filepath|dir|directory|source|destination|target|root|repo|repository|branch|ref|refs|revision|rev|commit|tag|remote|name|base|head|contains|not_contains|model|profile|provider|engine|agent|user|username|host|hostname|package|config|sha)$|(path|Path|_dir|Dir|directory|Directory|_sha|Sha|_file|File|branch|Branch|_ref|Ref|_name|Name|_repo|Repo)$/;

// Arguments that hold one word (a model, a branch, a revision): an option after a space is no part of such a value.
const ONE_WORD_ARG = /^(model|profile|provider|engine|agent|branch|ref|revision|rev|commit|tag|remote|base|head)$|(_model|Model|branch|Branch|_ref|Ref)$/;

/**
 * A path, ref or name argument that starts with "-": a server that hands it to a command line makes it an
 * option (`--output=...`, `--upload-pack=...`, `-c core.sshCommand=...`), which is how mcp-server-git was
 * turned into command execution in 2026. Blocked unless the policy sets `options: true` for that argument.
 * `outer`: the argument that holds this one ({ files: [{ path }] }), whose `options: true` counts. Inside it a "name" is often data (a flag or CSS property being described), so it is left alone.
 */
function optionInjection(args: unknown, rule: ToolRule | undefined, outer?: string): string | undefined {
  if (!isObj(args)) return undefined;
  for (const [key, given] of Object.entries(args)) {
    const top = outer ?? key;
    if (rule?.args.get(top)?.options) continue;
    if (key === 'scripts' && isObj(given)) continue; // package.json: a name for each command, and a command has options
    for (const part of Array.isArray(given) ? given.flat(Infinity) : [given]) {
      const deeper = optionInjection(part, rule, top);
      if (deeper) return deeper;
    }
    if (!OPTION_LIKE_ARG.test(key) || (outer !== undefined && /name$/i.test(key))) continue;
    const values = typeof given === 'string' ? [given] : Array.isArray(given) ? given : [];
    if (values.some((v) => typeof v === 'string' && /^\s*-/.test(v)))
      return `argument "${key}" starts with "-", which a command-line tool would read as an option; set options: true for ${outer === undefined ? 'it' : `"${outer}"`} in the policy if that is intended`;
    // "gpt-5 --yolo", "main --upload-pack=...": a server that splits the value on spaces hands the rest to the program as options.
    if (ONE_WORD_ARG.test(key) && values.some((v) => typeof v === 'string' && /\s--?[A-Za-z]/.test(v)))
      return `argument "${key}" carries an option after a space ("-x" or "--x"), which a command-line tool would read as its own; set options: true for ${outer === undefined ? 'it' : `"${outer}"`} in the policy if that is intended`;
  }
  return undefined;
}

export function decide(policy: Policy, tool: string, args: unknown, learning = false, realpath?: Realpath): string | undefined {
  const rule = policy.tools.get(tool);
  if (rule?.action === 'deny') return 'this tool is denied by the policy';
  if (!rule && policy.default !== 'allow' && !learning) return 'this tool is not listed in the policy';
  const injected = optionInjection(args, rule);
  if (injected) return injected;
  if (!rule) return undefined;
  for (const [key, r] of rule.args) {
    const given = isObj(args) ? args[key] : undefined;
    // With options: true alone, an argument that holds others passes too, and those may start with "-".
    if (r.options && !r.pattern && !r.under && !r.hosts && typeof given === 'object' && given !== null) continue;
    // A list of strings (read_multiple_files' "paths") passes only if every item does; an empty list passes nothing.
    const values = typeof given === 'string' ? [given] : Array.isArray(given) && given.length && given.every((v) => typeof v === 'string') ? (given as string[]) : undefined;
    if (!values) return `argument "${key}" does not match the policy`;
    for (const value of values) {
      if (r.pattern && [value, ...(isWindowsPath(value) ? [undotted(value, true)] : [])].some((v) => !r.pattern!.test(v) || !r.pattern!.test(resolvedPath(v)))) return `argument "${key}" does not match the policy`;
      if (r.under && !pathUnder(value, r.under, realpath)) return `argument "${key}" is not inside the folders the policy allows`;
      if (r.hosts && !urlHostAllowed(value, r.hosts)) return `argument "${key}" is not a URL on a host the policy allows`;
    }
  }
  return undefined;
}
