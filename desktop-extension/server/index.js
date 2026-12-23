// The MCP server of the Vantgate desktop extension (.mcpb). It lets the user ask in Claude Desktop whether their MCP
// servers are protected, and shows the plan to put them behind Vantgate. Every tool only reads: a tool that could
// rewrite client configs or the policy would let a prompt injection switch the protection off, so the one step that
// writes (`vantgate setup --write`) is left to the user, in a terminal.
// Each tool runs the vantgate command line that is bundled with the extension, with fixed arguments.

import { execFile } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';

// In the packed extension vantgate is bundled next to this folder; in the repository (tests) it is the checkout itself.
const pkg = [join(import.meta.dirname, '..', 'node_modules', 'vantgate', 'package.json'), join(import.meta.dirname, '..', '..', 'package.json')].find((f) => existsSync(f));
const version = JSON.parse(readFileSync(pkg, 'utf8')).version;
const cli = join(dirname(pkg), 'dist', 'cli.js');
const { forAi } = await import(pathToFileURL([join(dirname(pkg), 'dist', 'names.js'), join(dirname(pkg), 'src', 'names.ts')].find((f) => existsSync(f))).href);
const PROTOCOLS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const readOnly = { readOnlyHint: true, destructiveHint: false, openWorldHint: false };
const noInput = { type: 'object', properties: {}, additionalProperties: false };

export const TOOLS = [
  {
    name: 'vantgate_setup_preview',
    title: 'Preview Vantgate setup',
    description: 'Shows which MCP servers in the config files of Claude Desktop, Claude Code, Cursor, Gemini CLI, Windsurf, VS Code and Cline would be put behind the Vantgate security proxy, and which would be left alone and why. Changes nothing.',
    inputSchema: noInput,
    annotations: readOnly,
    args: () => ['setup'],
    after: `\nNothing was changed. To apply this, the user runs these two commands in a terminal, with the MCP clients closed, and then restarts the clients:\n  npm install -g vantgate@${version}\n  vantgate setup --write\nTo go back later: vantgate setup --undo --write`,
  },
  {
    name: 'vantgate_doctor',
    title: 'Check Vantgate',
    description: 'Checks the Vantgate policy and starts each MCP server that is behind Vantgate once, to see that it works. Lists the servers that are not behind Vantgate. Changes nothing.',
    inputSchema: noInput,
    annotations: readOnly,
    args: () => ['doctor'],
  },
  {
    name: 'vantgate_activity',
    title: 'What Vantgate stopped',
    description: 'Lists what Vantgate stopped or warned about lately, from its audit log on this computer: the reason, the tools it was about, and what to do if it was wrong.',
    inputSchema: { type: 'object', properties: { days: { type: 'integer', minimum: 1, maximum: 90, description: 'How many days back. 7 unless given.' } }, additionalProperties: false },
    annotations: readOnly,
    args: ({ days = 7 }) => {
      if (!Number.isInteger(days) || days < 1 || days > 90) throw new Error('days must be a whole number from 1 to 90');
      return ['activity', '--days', String(days)];
    },
  },
];

const run = (args) =>
  new Promise((done) => {
    // process.execPath is the Node that Claude Desktop started this server with.
    execFile(process.execPath, [cli, ...args], { timeout: 120_000, maxBuffer: 4 << 20, windowsHide: true }, (error, stdout, stderr) => {
      const out = `${stdout}${stderr}`.trim();
      // doctor exits with 1 when it has something to report; that is still a report.
      done(out || (error ? `vantgate could not run: ${error.message}` : 'no output'));
    });
  });

/** Answers one JSON-RPC message; undefined for a notification. */
export async function answer(msg, runCli = run) {
  if (msg === null || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  if (msg.id === undefined) return undefined;
  const result = (r) => ({ jsonrpc: '2.0', id: msg.id, result: r });
  if (msg.method === 'initialize') {
    const asked = msg.params?.protocolVersion;
    return result({ protocolVersion: PROTOCOLS.includes(asked) ? asked : PROTOCOLS[0], capabilities: { tools: {} }, serverInfo: { name: 'vantgate', version } });
  }
  if (msg.method === 'ping') return result({});
  if (msg.method === 'tools/list') return result({ tools: TOOLS.map(({ args, after, ...t }) => t) });
  if (msg.method === 'tools/call') {
    const tool = TOOLS.find((t) => t.name === msg.params?.name);
    if (!tool) return { jsonrpc: '2.0', id: msg.id, error: { code: -32602, message: 'Unknown tool' } };
    try {
      const input = msg.params.arguments ?? {};
      const extra = Object.keys(input).filter((k) => !(k in tool.inputSchema.properties));
      if (typeof input !== 'object' || Array.isArray(input) || extra.length) throw new Error('unexpected arguments');
      const out = await runCli(tool.args(input));
      return result({ content: [{ type: 'text', text: `${forAi(out)}${tool.after ?? ''}` }] });
    } catch (e) {
      return result({ content: [{ type: 'text', text: e.message }], isError: true });
    }
  }
  return { jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } };
}

if (import.meta.main ?? process.argv[1] === import.meta.filename) {
  const send = (m) => m && process.stdout.write(`${JSON.stringify(m)}\n`);
  for await (const line of createInterface({ input: process.stdin })) {
    if (!line.trim()) continue;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      continue;
    }
    // One at a time: doctor starts servers, and two runs at once would start each twice.
    send(await answer(msg));
  }
}
