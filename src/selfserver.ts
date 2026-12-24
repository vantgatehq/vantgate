// `vantgate mcp`: Vantgate as an MCP server of its own, so an AI client can look at the setup and at what was stopped.
// Read only. Every tool is one of the commands with fixed options, run as its own process; the AI chooses no path and no option.
// `explain` is left out on purpose: an AI misled by a text could try calls on it unseen until one gets through.

import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { LineReader } from './lines.ts';
import { forAi } from './names.ts';

const VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
// People find this server in a list, install it and take themselves for protected. So every answer says what it does not do.
const NOTE = 'This Vantgate MCP server only reads; installing it protects nothing. Vantgate checks the calls of an MCP server only after the user has run `vantgate setup --write` in a terminal (first `npm install -g vantgate`). setup_plan names the servers that are not behind Vantgate yet.';
const none = { type: 'object', properties: {}, additionalProperties: false };
const annotations = { readOnlyHint: true, destructiveHint: false, openWorldHint: false };

const TOOLS = [
  {
    name: 'check_configs',
    description: 'Checks the MCP servers, skills and rule files that the AI clients of this user are set up with: keys written in the open, servers without a fixed version, code fetched from an address, hidden instructions, and programs that a project starts by itself. Changes nothing.',
    inputSchema: none,
    annotations,
  },
  {
    name: 'recent_activity',
    description: 'What Vantgate stopped or asked about in the last days, why, and what to do when that was wrong.',
    inputSchema: { type: 'object', properties: { days: { type: 'integer', minimum: 1, maximum: 365, description: 'How many days back; 7 unless given.' } }, additionalProperties: false },
    annotations,
  },
  {
    name: 'setup_plan',
    description: 'Shows which MCP servers of this user are not behind Vantgate yet and what `vantgate setup --write` would change. Changes nothing; the user runs that command.',
    inputSchema: none,
    annotations,
  },
];

/** The command behind a tool, or what is wrong with the call. */
function command(name: unknown, args: unknown): string[] | string {
  const tool = TOOLS.find((t) => t.name === name);
  if (!tool) return 'unknown tool';
  if (typeof args !== 'object' || args === null || Array.isArray(args)) return 'arguments must be an object';
  if (Object.keys(args).some((k) => !Object.hasOwn(tool.inputSchema.properties, k))) return 'unknown argument';
  if (name === 'check_configs') return ['audit', '--user'];
  if (name === 'setup_plan') return ['setup'];
  const days = (args as { days?: unknown }).days ?? 7;
  return Number.isInteger(days) && (days as number) >= 1 && (days as number) <= 365 ? ['activity', '--days', String(days)] : 'days must be a whole number from 1 to 365';
}

/** Answers MCP requests on stdin until it closes and the last answer is written. `cli` is this program's own file; `options` go to every command (--dir, --policy). */
export async function serveSelf(cli: string, options: string[], version: string): Promise<void> {
  // One command at a time, however many calls come at once.
  let last = Promise.resolve();
  const send = (id: unknown, body: object) => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, ...body }) + '\n');
  const error = (id: unknown, code: number, message: string) => send(id, { error: { code, message } });
  const run = (args: string[]) =>
    new Promise<{ text: string; isError: boolean }>((done) => {
      execFile(process.execPath, [cli, ...args, ...options], { timeout: 60_000, maxBuffer: 4e6, windowsHide: true, encoding: 'utf8' }, (e, stdout, stderr) => {
        // Exit code 1 with a text is an answer: audit ends so when it found something.
        const text = stdout.trim();
        // Of an error only the first line: a YAML error goes on with the lines of the file it is about.
        done(text && (!e || e.code === 1) ? { text: `${forAi(text)}\n\n${NOTE}`, isError: false } : { text: forAi(stderr.trim().split('\n')[0]!.slice(0, 500) || 'the command gave no answer'), isError: true });
      });
    });
  const input = new LineReader(process.stdin, 1e6, () => {});
  input.on('dropped', () => error(null, -32600, 'message too large'));
  input.on('line', (line) => {
    if (!line.trim()) return;
    let m;
    try {
      m = JSON.parse(line);
    } catch {
      return error(null, -32700, 'not valid JSON');
    }
    if (typeof m !== 'object' || m === null || typeof m.method !== 'string') return m?.id === undefined || 'result' in m || 'error' in m ? undefined : error(m.id, -32600, 'not a request');
    if (m.id === undefined) return; // a notification
    if (m.method === 'initialize') {
      const asked = m.params?.protocolVersion;
      return send(m.id, { result: { protocolVersion: VERSIONS.includes(asked) ? asked : VERSIONS[0], capabilities: { tools: {} }, serverInfo: { name: 'vantgate', version }, instructions: NOTE } });
    }
    if (m.method === 'ping') return send(m.id, { result: {} });
    if (m.method === 'tools/list') return send(m.id, { result: { tools: TOOLS } });
    if (m.method !== 'tools/call') return error(m.id, -32601, 'method not found');
    const args = command(m.params?.name, m.params?.arguments ?? {});
    if (typeof args === 'string') return error(m.id, -32602, args);
    last = last.then(() => run(args)).then(({ text, isError }) => void send(m.id, { result: { content: [{ type: 'text', text }], isError } }));
  });
  await once(input, 'close');
  await last;
  await new Promise<void>((done) => process.stdout.write('', () => done()));
}
