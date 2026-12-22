// The client side of the official MCP conformance tests (github.com/modelcontextprotocol/conformance), with
// Vantgate in the middle: the test server is reached through the proxy, and auth/ scenarios log in with vantgate login.
// Usage: VG=<vantgate folder> npx @modelcontextprotocol/conformance@0.2.0 client --command "node scripts/conformance-client.mjs" --suite all --spec-version 2026-07-28 -o results
// Failures caused by this driver, not by Vantgate: http-custom-headers (sends "x" for booleans), json-schema-2020-12-preservation (does not echo the schema).
// Where Vantgate tells the user to run "vantgate login" again (more permissions wanted, login server changed), this
// driver does what that user would do, once. Vantgate itself never logs in again on its own.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

const url = process.argv.at(-1);
const scenario = process.env.MCP_CONFORMANCE_SCENARIO ?? '';
const V = process.env.MCP_CONFORMANCE_PROTOCOL_VERSION ?? '2025-11-25';
const ctx = JSON.parse(process.env.MCP_CONFORMANCE_CONTEXT ?? '{}');
const CLI = join(process.env.VG, 'src', 'cli.ts');
const dir = mkdtempSync(join(tmpdir(), 'conf-'));
writeFileSync(join(dir, 'policy.yaml'), 'default: allow\naskFor: off\nserver:\n  allowPrivateNetwork: true\n  requests: [elicitation/create]\n');
const env = { ...process.env, ...(ctx.client_secret ? { VANTGATE_CLIENT_SECRET: ctx.client_secret } : {}) };

/** Runs a vantgate command that may show a login page, and follows that page the way a user's browser would. */
async function vantgate(...args) {
  const p = spawn(process.execPath, [CLI, ...args, '--dir', dir, '--url', url], { env });
  let out = '';
  let browsed = false;
  for (const s of [p.stdout, p.stderr])
    s.on('data', async (d) => {
      out += d;
      const page = /open this page to continue: (\S+)\s/.exec(out)?.[1];
      if (!page || browsed) return;
      browsed = true;
      const html = await (await fetch(page)).text();
      await fetch(/href="([^"]+)"/.exec(html)[1].replace(/&#38;/g, '&')).then((r) => r.text()).catch((e) => console.error('browse', e.message));
    });
  const [code] = await once(p, 'close');
  console.error(args[0].toUpperCase(), code, out.slice(-400));
  return { code, out };
}
async function login() {
  const id = ctx.client_id ? ['--client-id', ctx.client_id] : [];
  let r = await vantgate('login', '--no-open', ...id);
  if (/the login server changed/.test(r.out)) {
    await vantgate('logout');
    r = await vantgate('login', '--no-open', ...id);
  }
  return r.code;
}

/** One session through the proxy: lists the tools and calls each. True when Vantgate said a new login is needed. */
async function session() {
  const p = spawn(process.execPath, [CLI, '--dir', dir, '--url', url], { stdio: ['pipe', 'pipe', 'inherit'] });
  const waiting = new Map();
  createInterface({ input: p.stdout }).on('line', (l) => {
    const m = JSON.parse(l);
    if (m.id !== undefined && waiting.has(m.id) && !m.method) waiting.get(m.id)(m);
    else if (m.method === 'elicitation/create') p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { action: 'accept', content: {} } }) + '\n');
  });
  let id = 0;
  const meta = { 'io.modelcontextprotocol/protocolVersion': V, 'io.modelcontextprotocol/clientInfo': { name: 'x', version: '1' }, 'io.modelcontextprotocol/clientCapabilities': {} };
  const ask = (method, params = {}) =>
    new Promise((r) => {
      const i = ++id;
      waiting.set(i, r);
      if (V >= '2026') params._meta = meta;
      p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n');
    });
  if (V < '2026') {
    await ask('initialize', { protocolVersion: V, capabilities: {}, clientInfo: { name: 'x', version: '1' } });
    p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
  }
  const replies = [await ask('tools/list')];
  console.error('LIST', JSON.stringify(replies[0]).slice(0, 300));
  for (const t of replies[0].result?.tools ?? []) {
    const args = Object.fromEntries(Object.entries(t.inputSchema?.properties ?? {}).map(([k, v]) => [k, v.type === 'number' || v.type === 'integer' ? 1 : 'x']));
    let reply = await ask('tools/call', { name: t.name, arguments: args });
    // The server asks for input inside its result: answer every question and send the call again, with its state as given.
    if (reply.result?.resultType === 'input_required') {
      const inputResponses = Object.fromEntries(Object.keys(reply.result.inputRequests ?? {}).map((k) => [k, { action: 'accept', content: {} }]));
      const state = reply.result.requestState === undefined ? {} : { requestState: reply.result.requestState };
      reply = await ask('tools/call', { name: t.name, arguments: args, inputResponses, ...state });
    }
    replies.push(reply);
    console.error('CALL', JSON.stringify(replies.at(-1)).slice(0, 300));
  }
  p.stdin.end();
  await once(p, 'close');
  return { failed: Boolean(replies[0].error), loginAsked: replies.some((r) => /vantgate login --url/.test(JSON.stringify(r))) };
}

setTimeout(() => process.exit(3), 25000).unref();
const auth = scenario.startsWith('auth/');
if (auth && (await login())) process.exit(1);
let r = await session();
if (auth && r.loginAsked && !(await login())) r = await session();
process.exit(r.failed ? 1 : 0);
