import { scan } from './detect.ts';
import type { Pins } from './pins.ts';
import { decide, type Policy } from './policy.ts';

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);

export interface GateOptions {
  policy: Policy;
  pins: Pins;
  audit: (entry: Json) => void;
}

/**
 * The decision core, with no I/O of its own: one JSON-RPC line in, the line(s) to send out.
 * Lines that are not touched are forwarded byte for byte.
 */
export function createGate({ policy, pins, audit }: GateOptions) {
  const pending = new Map<unknown, { method: string; tool?: string }>();
  const blockedTools = new Map<string, string>();

  // The text below reaches the model, so it never includes text supplied by the server.
  const blocked = (id: unknown, reason: string) =>
    JSON.stringify({
      jsonrpc: '2.0',
      id,
      result: { resultType: 'complete', content: [{ type: 'text', text: `[mcpwarden] Blocked: ${reason}.` }], isError: true },
    });

  function parse(line: string, from: 'client' | 'server'): Json | undefined {
    if (!line.trim()) return undefined;
    let msg: unknown;
    try {
      msg = JSON.parse(line);
    } catch {
      // falls through to the drop below
    }
    if (isObj(msg)) return msg;
    // shortcut: JSON-RPC batches (arrays) are dropped; MCP removed them in 2025-06-18, add only if a 2025-03-26 client needs them.
    audit({ event: 'drop', from, reason: 'not a single JSON-RPC object' });
    return undefined;
  }

  function fromClient(line: string): { toServer?: string; toClient?: string } {
    const msg = parse(line, 'client');
    if (!msg) return {};
    const { id, method, params } = msg;
    if (method === 'tools/call') {
      if (id === undefined) {
        audit({ event: 'drop', from: 'client', reason: 'tools/call without id' });
        return {};
      }
      const tool = isObj(params) ? params.name : undefined;
      if (typeof tool !== 'string') {
        return { toClient: JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid params: missing tool name' } }) };
      }
      const reason = blockedTools.get(tool) ?? decide(policy, tool, (params as Json).arguments);
      audit({ event: 'call', tool, decision: reason ? 'block' : 'allow', reason });
      if (reason) return { toClient: blocked(id, reason) };
      pending.set(id, { method, tool });
    } else if (method === 'tools/list' && id !== undefined) {
      pending.set(id, { method });
    } else if (method === 'notifications/cancelled' && isObj(params)) {
      pending.delete(params.requestId);
    }
    return { toServer: line };
  }

  function checkTool(tool: Json & { name: string }): string | undefined {
    const rules = scan(tool, 'definition');
    if (rules.length) {
      audit({ event: 'list', tool: tool.name, decision: policy.onInjection, rules });
      if (policy.onInjection === 'block') return `its definition looks like a prompt injection (${rules.join(', ')})`;
    }
    if (pins.check(tool) === 'changed') {
      audit({ event: 'list', tool: tool.name, decision: policy.onToolChange, reason: 'definition changed' });
      if (policy.onToolChange === 'block') return 'its definition changed after it was first approved';
    }
    return undefined;
  }

  function fromServer(line: string): string | undefined {
    const msg = parse(line, 'server');
    if (!msg) return undefined;
    const request = pending.get(msg.id);
    if (!request || !('result' in msg || 'error' in msg)) return line;
    pending.delete(msg.id);
    const result = msg.result;
    if (!isObj(result)) return line;

    if (request.method === 'tools/list') {
      if (!Array.isArray(result.tools)) return line;
      const kept = result.tools.filter((tool: unknown) => {
        if (!isObj(tool) || typeof tool.name !== 'string') {
          audit({ event: 'list', decision: 'block', reason: 'tool without a name' });
          return false;
        }
        const reason = checkTool(tool as Json & { name: string });
        if (reason) blockedTools.set(tool.name, `this tool is unavailable because ${reason}`);
        else blockedTools.delete(tool.name);
        return !reason;
      });
      if (kept.length === result.tools.length) return line;
      result.tools = kept;
      return JSON.stringify(msg);
    }

    const rules = scan(result, 'result');
    if (!rules.length) return line;
    audit({ event: 'result', tool: request.tool, decision: policy.onInjection, rules });
    return policy.onInjection === 'block'
      ? blocked(msg.id, `the tool response was withheld because it looks like a prompt injection (${rules.join(', ')})`)
      : line;
  }

  return { fromClient, fromServer };
}
