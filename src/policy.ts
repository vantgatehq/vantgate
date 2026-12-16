import { readFileSync } from 'node:fs';
import { posix, win32 } from 'node:path';
import { parse } from 'yaml';
import { PERSONAL_KINDS, type PersonalKind } from './privacy.ts';

export type Mode = 'block' | 'warn';

export interface ToolRule {
  action: 'allow' | 'deny';
  args: Map<string, RegExp>;
  /** Its results are untrusted text (web pages, issues, mail): reading them taints the session. */
  source: boolean;
  /** It can send data out (mail, HTTP, posting): refused once the session is tainted. */
  sink: boolean;
  /** At most this many calls in any 60 seconds; 0 means no limit. */
  perMinute: number;
  /** Every call needs the user's yes, asked through the client (elicitation), bound to the exact arguments. */
  confirm: boolean;
  /** Files named in its arguments are copied before the call, so `vantgate rollback` can put them back. */
  backup: boolean;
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
  };
  limits: { maxMessageBytes: number; maxDepth: number; callTimeoutSeconds: number };
  /** An outside program that judges tool results after the built-in rules pass them (see classifier.ts). */
  classifier: { command: string[]; timeoutSeconds: number } | undefined;
  tools: Map<string, ToolRule>;
}

/** Requests a server may always send to the client: they carry no model input. */
export const BASE_SERVER_REQUESTS = ['ping', 'roots/list'];
/** Requests a server may be allowed to send with `server.requests`. */
const OPTIONAL_SERVER_REQUESTS = ['sampling/createMessage', 'elicitation/create'];

type Rec = Record<string, unknown>;
const isRec = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v);

// A typo such as `acton: deny` must stop startup, not silently allow the tool.
function rec(v: unknown, where: string, keys: string[]): Rec {
  if (!isRec(v)) throw new Error(`policy: ${where} must be a mapping`);
  for (const k of Object.keys(v)) {
    if (!keys.includes(k)) throw new Error(`policy: unknown key "${k}" in ${where}`);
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

export function parsePolicy(text: string): Policy {
  const raw = rec(parse(text) ?? {}, 'top level', ['default', 'learnUntil', 'onInjection', 'onToolChange', 'redact', 'server', 'limits', 'classifier', 'tools']);
  const tools: Policy['tools'] = new Map();
  for (const [name, t] of Object.entries(rec(raw.tools ?? {}, 'tools', Object.keys(raw.tools ?? {})))) {
    const tool = rec(t ?? {}, `tools.${name}`, ['action', 'args', 'source', 'sink', 'perMinute', 'confirm', 'backup']);
    const args = new Map<string, RegExp>();
    for (const [arg, a] of Object.entries(rec(tool.args ?? {}, `tools.${name}.args`, Object.keys(tool.args ?? {})))) {
      const { pattern } = rec(a, `tools.${name}.args.${arg}`, ['pattern']);
      if (typeof pattern !== 'string') throw new Error(`policy: tools.${name}.args.${arg}.pattern must be a string`);
      try {
        args.set(arg, new RegExp(pattern));
      } catch {
        throw new Error(`policy: tools.${name}.args.${arg}.pattern is not a valid regular expression`);
      }
    }
    tools.set(name, {
      action: oneOf(tool.action ?? 'allow', ['allow', 'deny'], `tools.${name}.action`),
      args,
      source: bool(tool.source, `tools.${name}.source`),
      sink: bool(tool.sink, `tools.${name}.sink`),
      perMinute: int(tool.perMinute, 0, 1, `tools.${name}.perMinute`),
      confirm: bool(tool.confirm, `tools.${name}.confirm`),
      backup: bool(tool.backup, `tools.${name}.backup`),
    });
  }
  const server = rec(raw.server ?? {}, 'server', ['env', 'secrets', 'requests', 'bearer', 'allowPrivateNetwork']);
  const limits = rec(raw.limits ?? {}, 'limits', ['maxMessageBytes', 'maxDepth', 'callTimeoutSeconds']);
  return {
    default: oneOf(raw.default ?? 'deny', ['allow', 'deny'], 'default'),
    learnUntil: learnUntil(raw.learnUntil),
    onInjection: oneOf(raw.onInjection ?? 'block', ['block', 'warn'], 'onInjection'),
    // Credentials in known formats are masked unless the policy sets `redact` itself.
    redact: (raw.redact === undefined ? ['credentials'] : names(raw.redact, 'redact', [...PERSONAL_KINDS])) as PersonalKind[],
    onToolChange: oneOf(raw.onToolChange ?? 'block', ['block', 'warn'], 'onToolChange'),
    server: {
      env: names(server.env, 'server.env'),
      secrets: names(server.secrets, 'server.secrets'),
      requests: names(server.requests, 'server.requests', OPTIONAL_SERVER_REQUESTS),
      bearer: bearer(server.bearer, names(server.secrets, 'server.secrets')),
      allowPrivateNetwork: bool(server.allowPrivateNetwork, 'server.allowPrivateNetwork'),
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

export const loadPolicy = (file: string): Policy => parsePolicy(readFileSync(file, 'utf8'));

/** Returns the reason a call is denied, or undefined when it is allowed. */
/**
 * A value with "." or ".." path segments, as the server will resolve it. The pattern must match
 * both forms: "/srv/data/../../etc/passwd" passes "^/srv/data/" as written, but not as resolved.
 */
export function resolvedPath(v: string): string {
  if (!/(^|[\\/])\.{1,2}([\\/]|$)/.test(v)) return v;
  return (v.includes('\\') ? win32 : posix).normalize(v);
}

export function decide(policy: Policy, tool: string, args: unknown, learning = false): string | undefined {
  const rule = policy.tools.get(tool);
  if (!rule) return policy.default === 'allow' || learning ? undefined : 'this tool is not listed in the policy';
  if (rule.action === 'deny') return 'this tool is denied by the policy';
  for (const [key, re] of rule.args) {
    const value = isRec(args) ? args[key] : undefined;
    if (typeof value !== 'string' || !re.test(value) || !re.test(resolvedPath(value))) return `argument "${key}" does not match the policy`;
  }
  return undefined;
}
