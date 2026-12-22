// The client side of the official MCP conformance tests (github.com/modelcontextprotocol/conformance), with
// Vantgate in the middle: the test server is reached through the proxy, and auth/ scenarios log in with vantgate login.
// Usage: VG=<vantgate folder> npx @modelcontextprotocol/conformance@0.2.0 client --command "node conformance-client.mjs" --suite all --spec-version 2026-07-28
// Failures caused by this driver, not by Vantgate: http-custom-headers (sends "x" for booleans), json-schema-2020-12-preservation (does not echo the schema).
import { spawn } from 'node:child_process'; import { mkdtempSync, writeFileSync } from 'node:fs'; import { tmpdir } from 'node:os'; import { join } from 'node:path'; import { createInterface } from 'node:readline'; import { once } from 'node:events';
const url = process.argv.at(-1), sc = process.env.MCP_CONFORMANCE_SCENARIO, V = process.env.MCP_CONFORMANCE_PROTOCOL_VERSION ?? '2025-11-25';
const ctx = JSON.parse(process.env.MCP_CONFORMANCE_CONTEXT ?? '{}');
const CLI = process.env.VG + '/src/cli.ts', dir = mkdtempSync(join(tmpdir(), 'conf-'));
writeFileSync(dir + '/policy.yaml', 'default: allow\naskFor: off\nserver:\n  allowPrivateNetwork: true\n');
const login = async () => { const p = spawn(process.execPath, [CLI, 'login', '--no-open', '--dir', dir, '--url', url, ...(ctx.client_id ? ['--client-id', ctx.client_id] : [])]); let out = '', done;
  for (const s of [p.stdout, p.stderr]) s.on('data', async d => { out += d; const g = /open this page to continue: (\S+)\s/.exec(out)?.[1]; if (g && !done) { done = 1; const h = await (await fetch(g)).text(); await fetch(/href="([^"]+)"/.exec(h)[1].replace(/&#38;/g, '&')).then(r => r.text()).catch(e => console.error('browse', e.message)); } });
  const [c] = await once(p, 'close'); console.error('LOGIN', c, out.slice(-400)); return c; };
if (sc.startsWith('auth/') && await login()) process.exit(1);
const p = spawn(process.execPath, [CLI, '--dir', dir, '--url', url], { stdio: ['pipe', 'pipe', 'inherit'] }); const w = new Map();
createInterface({ input: p.stdout }).on('line', l => { const m = JSON.parse(l); if (m.id !== undefined && w.has(m.id) && !m.method) w.get(m.id)(m); else if (m.method === 'elicitation/create') p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { action: 'accept', content: {} } }) + '\n'); });
let id = 0; const meta = { 'io.modelcontextprotocol/protocolVersion': V, 'io.modelcontextprotocol/clientInfo': { name: 'x', version: '1' }, 'io.modelcontextprotocol/clientCapabilities': {} };
const ask = (method, params = {}) => new Promise(r => { const i = ++id; w.set(i, r); if (V >= '2026') params._meta = meta; p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); });
setTimeout(() => process.exit(3), 15000).unref();
if (V < '2026') { await ask('initialize', { protocolVersion: V, capabilities: {}, clientInfo: { name: 'x', version: '1' } }); p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n'); }
const l = await ask('tools/list'); console.error('LIST', JSON.stringify(l).slice(0, 300)); 
for (const t of l.result?.tools ?? []) { const args = Object.fromEntries(Object.entries(t.inputSchema?.properties ?? {}).map(([k, v]) => [k, v.type === 'number' || v.type === 'integer' ? 1 : 'x'])); const r = await ask('tools/call', { name: t.name, arguments: args }); console.error('CALL', JSON.stringify(r).slice(0, 300)); }
p.stdin.end(); await once(p, 'close'); process.exit(l.error ? 1 : 0);
