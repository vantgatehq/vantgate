// `vantgate explain`: puts one made-up call through the real gate and says what came out. Nothing is run or logged.

import { createGate, type GateOptions } from './gate.ts';
import type { Policy } from './policy.ts';

export function explain(policy: Policy, tool: string, args: unknown, options: Pick<GateOptions, 'isProtected' | 'realpath' | 'packRules' | 'isStopped' | 'secrets'> = {}): { verdict: 'ALLOWED' | 'ASKS YOU' | 'BLOCKED'; why: string } {
  let warned: string | undefined;
  const gate = createGate({
    ...options,
    policy,
    pins: { check: () => 'same', elsewhere: () => false, checkInstructions: () => 'same', batch: (fn) => fn(), checkServer: () => 'same', unlisted: false, sawList: () => {}, serverText: () => undefined, startSize: 0, startSkills: false, sawSkills: () => {}, digest: () => '', pending: () => new Map(), changes: () => [], accept: () => false },
    audit: (e) => {
      if (e.decision === 'warn' && typeof e.reason === 'string') warned = e.reason;
    },
    localAsk: true,
  });
  const out = gate.fromClient(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: tool, arguments: args } }));
  const rule = policy.tools.get(tool);
  if (out.ask) return { verdict: 'ASKS YOU', why: out.ask.note ?? 'the policy sets confirm: true for this tool.' };
  if (out.toServer) {
    const learning = !rule && policy.default === 'deny';
    return { verdict: 'ALLOWED', why: `${rule ? 'the policy allows this tool with these arguments' : learning ? 'learning mode is on; without it this tool would be blocked, because the policy does not list it' : 'the policy allows tools it does not list (default: allow)'}${warned ? `; it would be recorded, because the call ${warned}` : ''}.` };
  }
  const answer = JSON.parse(out.toClient!);
  const text: string = answer.error?.message ?? answer.result?.content?.[0]?.text ?? '';
  return { verdict: 'BLOCKED', why: text.replace(/^(\[vantgate\]\s*)?(Blocked:\s*)?/, '') };
}
