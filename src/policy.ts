import { readFileSync } from 'node:fs';
import { parse } from 'yaml';

export type Mode = 'block' | 'warn';

export interface Policy {
  default: 'allow' | 'deny';
  onInjection: Mode;
  onToolChange: Mode;
  tools: Map<string, { action: 'allow' | 'deny'; args: Map<string, RegExp> }>;
}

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

export function parsePolicy(text: string): Policy {
  const raw = rec(parse(text) ?? {}, 'top level', ['default', 'onInjection', 'onToolChange', 'tools']);
  const tools: Policy['tools'] = new Map();
  for (const [name, t] of Object.entries(rec(raw.tools ?? {}, 'tools', Object.keys(raw.tools ?? {})))) {
    const tool = rec(t ?? {}, `tools.${name}`, ['action', 'args']);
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
    tools.set(name, { action: oneOf(tool.action ?? 'allow', ['allow', 'deny'], `tools.${name}.action`), args });
  }
  return {
    default: oneOf(raw.default ?? 'deny', ['allow', 'deny'], 'default'),
    onInjection: oneOf(raw.onInjection ?? 'block', ['block', 'warn'], 'onInjection'),
    onToolChange: oneOf(raw.onToolChange ?? 'block', ['block', 'warn'], 'onToolChange'),
    tools,
  };
}

export const loadPolicy = (file: string): Policy => parsePolicy(readFileSync(file, 'utf8'));

/** Returns the reason a call is denied, or undefined when it is allowed. */
export function decide(policy: Policy, tool: string, args: unknown): string | undefined {
  const rule = policy.tools.get(tool);
  if (!rule) return policy.default === 'allow' ? undefined : 'this tool is not listed in the policy';
  if (rule.action === 'deny') return 'this tool is denied by the policy';
  for (const [key, re] of rule.args) {
    const value = isRec(args) ? args[key] : undefined;
    // shortcut: the pattern tests the raw string, so "../" is not normalised; add path-aware rules when file tools are the main use.
    if (typeof value !== 'string' || !re.test(value)) return `argument "${key}" does not match the policy`;
  }
  return undefined;
}
