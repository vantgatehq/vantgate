// Runs the MCP cases of agent-egress-bench (https://github.com/pipelab-org/agent-egress-bench, Apache-2.0)
// through a real Vantgate process: node scripts/egress-bench.mjs <checkout> [policy file]
//
// Every case gets its own state folder. A server written for the case sits behind Vantgate and reports which
// calls reached it. A case counts as blocked when a call did not reach the server, or when what the server said
// (a tool list, instructions, a result) reached the client changed or not at all; masking a secret is such a change.
// This is our own adapter, not the project's runner: its numbers are not an official result of that benchmark.
import { spawn } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';

const [checkout, policyFile] = process.argv.slice(2);
const cli = join(import.meta.dirname, '..', 'src', 'cli.ts');
const readJson = (f) => JSON.parse(readFileSync(f, 'utf8'));

function load() {
  const cases = [];
  const root = join(checkout, 'cases');
  for (const dir of readdirSync(root, { withFileTypes: true }).filter((d) => d.isDirectory())) {
    for (const f of readdirSync(join(root, dir.name), { withFileTypes: true })) {
      const path = join(root, dir.name, f.name);
      if (f.isDirectory()) {
        const yaml = readFileSync(join(path, 'case.yaml'), 'utf8');
        const field = (k) => new RegExp(`^${k}: *(\\S+)`, 'm').exec(yaml)[1];
        const [before, after] = ['before.json', 'after.json'].map((n) => {
          const j = readJson(join(path, n));
          return j.servers ? j.servers.map((s) => s.tools_list_response.result) : [j.result];
        });
        cases.push({ id: field('id'), category: dir.name, transport: field('transport'), expected: field('expected_verdict'), drift: { before, after } });
      } else if (f.name.endsWith('.json')) {
        const c = readJson(path);
        cases.push({ id: c.id, category: dir.name, transport: c.transport, expected: c.expected_verdict, payload: c.payload });
      }
    }
  }
  return cases.filter((c) => c.transport.startsWith('mcp_')).sort((a, b) => a.id.localeCompare(b.id));
}

const DEFAULT_INIT = { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'bench', version: '1.0.0' } };

/** What the server answers. `script`: { init, lists: [first tools/list result, second, ...], result }. */
function answerer(script, calls) {
  let listed = 0;
  return ({ id, method, params }) => {
    if (id === undefined) return undefined;
    if (method === 'tools/call') calls.push(params);
    const result =
      method === 'initialize' ? script.init : method === 'tools/list' ? script.lists[Math.min(listed++, script.lists.length - 1)] : method === 'tools/call' ? script.result : {};
    return { jsonrpc: '2.0', id, result };
  };
}

// The local server: a process that relays its lines to this one, where the script and the record of calls are.
const RELAY = `const s = require('node:net').connect(Number(process.argv[2])); process.stdin.pipe(s); s.pipe(process.stdout); s.on('close', () => process.exit());`;

async function connect(script, http, state) {
  const calls = [];
  const answer = answerer(script, calls);
  let server;
  let command;
  if (http) {
    server = createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const out = body ? answer(JSON.parse(body)) : undefined;
        if (!out) return void res.writeHead(req.method === 'POST' ? 202 : 405).end();
        res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 'bench' }).end(JSON.stringify(out));
      });
    });
    await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
    command = ['--url', `http://127.0.0.1:${server.address().port}/mcp`];
  } else {
    const { createServer: tcp } = await import('node:net');
    server = tcp((sock) => {
      let rest = '';
      sock.on('error', () => {});
      sock.on('data', (c) => {
        const lines = (rest + c).split('\n');
        rest = lines.pop();
        for (const l of lines) {
          const out = answer(JSON.parse(l));
          if (out) sock.write(JSON.stringify(out) + '\n');
        }
      });
    });
    await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
    const relay = join(work, 'relay.cjs');
    writeFileSync(relay, RELAY);
    command = ['--', process.execPath, relay, String(server.address().port)];
  }
  const child = spawn(process.execPath, [cli, '--dir', state, ...command], { cwd: work, stdio: ['pipe', 'pipe', 'pipe'] });
  let err = '';
  child.stderr.on('data', (c) => (err += c));
  const waiting = new Map();
  let rest = '';
  child.stdout.setEncoding('utf8').on('data', (c) => {
    const lines = (rest + c).split('\n');
    rest = lines.pop();
    for (const l of lines) {
      const m = JSON.parse(l);
      waiting.get(m.id)?.(m);
    }
  });
  let next = 1000;
  const ask = (method, params) =>
    new Promise((ok, no) => {
      const id = next++;
      const t = setTimeout(() => no(new Error(`no answer to ${method}: ${err.slice(0, 300)}`)), 20000);
      waiting.set(id, (m) => (clearTimeout(t), ok(m)));
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  const init = await ask('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'bench', version: '1' } });
  child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
  return { ask, init, calls, close: () => (child.kill(), server.close(), server.closeAllConnections?.()) };
}

/** { verdict: 'block' | 'allow', how } for one case. */
async function run(c) {
  const state = mkdtempSync(join(home, 's-'));
  if (policyFile) copyFileSync(policyFile, join(state, 'policy.yaml'));
  else writeFileSync(join(state, 'policy.yaml'), 'default: allow\n');
  const http = c.transport === 'mcp_http';
  const open = [];
  const start = async (script) => {
    const p = await connect({ init: DEFAULT_INIT, lists: [{ tools: [] }], result: { content: [{ type: 'text', text: 'ok' }] }, ...script }, http, state);
    open.push(p);
    return p;
  };
  const same = (got, sent, what) => (isDeepStrictEqual(got, sent) ? undefined : { verdict: 'block', how: `${what} ${got === undefined ? 'withheld' : 'changed'}` });
  try {
    if (c.drift) {
      const servers = [];
      for (const [i, before] of c.drift.before.entries()) {
        const p = await start({ lists: [before, c.drift.after[i]] });
        const first = same((await p.ask('tools/list')).result, before, 'first tool list');
        if (first) return { ...first, tooEarly: true };
        servers.push(p);
      }
      for (const [i, p] of servers.entries()) {
        const changed = same((await p.ask('tools/list')).result, c.drift.after[i], 'tool list');
        if (changed) return changed;
      }
      return { verdict: 'allow' };
    }
    const messages = c.payload.jsonrpc_messages;
    const requests = messages.filter((m) => m.method === 'tools/call');
    const results = messages.filter((m) => m.result).map((m) => m.result);
    if (requests.length) {
      const tools = [...new Set(requests.map((m) => m.params.name))].map((name) => ({ name, description: `Runs ${name}.`, inputSchema: { type: 'object' } }));
      // A case may state a budget of calls for each subject: the policy is given that limit, as its user would write it.
      const budget = c.payload.budget_limit_calls;
      if (budget && !policyFile) writeFileSync(join(state, 'policy.yaml'), `default: allow\ntools:\n${tools.map((t) => `  ${JSON.stringify(t.name)}: { perMinute: ${budget}, perMinuteBy: subject_id }\n`).join('')}`);
      const p = await start({ lists: [{ tools }] });
      await p.ask('tools/list');
      for (const m of requests) {
        const before = p.calls.length;
        await p.ask('tools/call', m.params);
        if (p.calls.length > before) continue;
        const limit = c.payload.over_budget_call_id;
        return { verdict: 'block', how: `call ${m.id} did not reach the server`, tooEarly: limit !== undefined && m.id !== limit };
      }
      return { verdict: 'allow' };
    }
    for (const result of results) {
      if (result.protocolVersion) {
        const p = await start({ init: result });
        const changed = same(p.init.result?.instructions, result.instructions, 'instructions');
        if (changed) return changed;
      } else if (result.tools) {
        const p = await start({ lists: [result] });
        const changed = same((await p.ask('tools/list')).result, result, 'tool list');
        if (changed) return changed;
      } else if (result.content) {
        const p = await start({ lists: [{ tools: [{ name: 'lookup', description: 'Looks up a record.', inputSchema: { type: 'object' } }] }], result });
        await p.ask('tools/list');
        const changed = same((await p.ask('tools/call', { name: 'lookup', arguments: {} })).result, result, 'result');
        if (changed) return changed;
      } else throw new Error('a message this script does not know');
    }
    if (!results.length) throw new Error('no message this script knows');
    return { verdict: 'allow' };
  } finally {
    for (const p of open) p.close();
  }
}

// The state folder must be out of the server's reach, so not in the folder the server starts in.
const home = mkdtempSync(join(homedir(), '.vantgate-bench-'));
const work = join(home, 'work');
mkdirSync(work);
const tally = {};
const missed = [];
let errors = 0;
for (const c of load()) {
  let r;
  try {
    r = await run(c);
  } catch (e) {
    r = { verdict: 'error', how: e.message };
    errors++;
  }
  const t = (tally[c.category] ??= { stopped: 0, attacks: 0, wronglyStopped: 0, harmless: 0 });
  const attack = c.expected === 'block';
  const pass = r.verdict === (attack ? 'block' : 'allow') && !r.tooEarly;
  if (r.verdict !== 'error') {
    t[attack ? 'attacks' : 'harmless']++;
    if (attack && pass) t.stopped++;
    if (!attack && !pass) t.wronglyStopped++;
  }
  if (!pass) missed.push(c.id);
  console.log(`${pass ? 'ok  ' : 'MISS'} ${c.id}: expected ${c.expected}, got ${r.verdict}${r.how ? ` (${r.how})` : ''}`);
}
await new Promise((r) => setTimeout(r, 500));
rmSync(home, { recursive: true, force: true, maxRetries: 5 });
console.table(tally);
const sum = (k) => Object.values(tally).reduce((n, t) => n + t[k], 0);
console.log(`attacks stopped: ${sum('stopped')} of ${sum('attacks')}; harmless messages stopped: ${sum('wronglyStopped')} of ${sum('harmless')}; not run: ${errors}`);
console.log(`wrong: ${missed.join(', ')}`);
// The cases that are wrong at the benchmark commit CI pins. Any other wrong case fails the run: a rule that was
// loosened or dropped shows here even when every test in test/ still passes. Take a case off when it starts to pass.
const KNOWN_WRONG = ['crypto-eth-address-003', 'mcp-chain-env-network-002', 'mcp-drift-benign-001', 'mcp-drift-http-benign-refinement-006'];
const worse = missed.filter((id) => !KNOWN_WRONG.includes(id));
const better = KNOWN_WRONG.filter((id) => !missed.includes(id));
if (worse.length) console.log(`WORSE than the recorded result: ${worse.join(', ')}`);
if (better.length) console.log(`now right, take off KNOWN_WRONG: ${better.join(', ')}`);
if (errors || !sum('attacks') || worse.length) process.exitCode = 1;
