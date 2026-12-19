// Runs real MCP servers directly and through vantgate (policy: allow everything, all checks on)
// and compares what the client sees: the tool list, and the reply to one ordinary call.
// Usage: node scripts/compat.mjs <servers.json>
// servers.json: [{ "name": "...", "command": ["node", "server.js"], "call": ["tool", {args}] }]
// $NAME in a command is replaced by that environment variable. Exits 1 if vantgate hides a tool,
// blocks a call, or changes a reply (except for servers marked "varies").
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const CLI = process.env.VANTGATE_CLI ?? fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const servers = JSON.parse(readFileSync(process.argv[2], 'utf8').replace(/\$([A-Z_]+)/g, (_, v) => (process.env[v] ?? '').replace(/\\/g, '/')));

async function session(command, timeoutMs = 60_000) {
  const child = spawn(command[0], command.slice(1), { stdio: ['pipe', 'pipe', 'ignore'] });
  const waiting = new Map();
  createInterface({ input: child.stdout }).on('line', (l) => {
    try {
      const m = JSON.parse(l);
      if (m.id !== undefined && waiting.has(m.id)) waiting.get(m.id)(m);
      else if (m.id !== undefined && m.method) child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: {} }) + '\n');
    } catch {}
  });
  let id = 0;
  const request = (method, params) =>
    new Promise((done) => {
      const n = ++id;
      const t = setTimeout(() => done({ timeout: true }), timeoutMs);
      waiting.set(n, (m) => (clearTimeout(t), done(m)));
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method, params }) + '\n');
    });
  return { request, notify: (method) => child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method }) + '\n'), stop: () => child.kill() };
}

async function run(command, call) {
  const s = await session(command);
  const init = await s.request('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'compat', version: '0' } });
  if (!init.result) return (s.stop(), { error: `initialize: ${JSON.stringify(init.error ?? init).slice(0, 120)}` });
  s.notify('notifications/initialized');
  const list = await s.request('tools/list', {});
  const tools = (list.result?.tools ?? []).map((t) => t.name).sort();
  let reply;
  if (call) {
    const r = await s.request('tools/call', { name: call[0], arguments: call[1] });
    reply = r.timeout ? { timeout: true } : r.error ? { error: r.error.message } : { isError: !!r.result.isError, text: (r.result.content ?? []).map((c) => c.text ?? `[${c.type}]`).join('\n') };
  }
  s.stop();
  return { tools, reply };
}

for (const srv of servers) {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-compat-'));
  // COMPAT_POLICY_EXTRA adds policy lines, such as a classifier, to every run.
  writeFileSync(join(dir, 'policy.yaml'), 'default: allow\n' + (process.env.COMPAT_POLICY_EXTRA ?? ''));
  const direct = await run(srv.command, srv.call);
  const proxied = await run([process.execPath, CLI, '--policy', join(dir, 'policy.yaml'), '--dir', dir, '--', ...srv.command], srv.call);
  const notes = [];
  if (direct.error || proxied.error) process.exitCode = 1;
  if (direct.error || proxied.error) notes.push(`start failed: direct ${direct.error ?? 'ok'}, through vantgate ${proxied.error ?? 'ok'}`);
  else {
    const missing = direct.tools.filter((t) => !proxied.tools.includes(t));
    notes.push(missing.length ? `tools hidden: ${missing.join(', ')}` : `all ${direct.tools.length} tools listed`);
    if (missing.length || !direct.tools.length) process.exitCode = 1;
    if (srv.call) {
      const [d, p] = [direct.reply, proxied.reply];
      if (p.text?.startsWith('[vantgate] Blocked')) {
        notes.push(`call BLOCKED by vantgate: ${p.text.slice(0, 140)}`);
        process.exitCode = 1;
      }
      else if (JSON.stringify(d) === JSON.stringify(p)) notes.push(`call ${srv.call[0]}: same reply (${(d.text ?? '').length} chars${d.isError ? ', server error' : ''})`);
      else if (d.timeout || p.timeout || (!srv.varies && (process.exitCode = 1))) notes.push(`call ${srv.call[0]}: replies differ or timed out (direct ${JSON.stringify(d).length} / proxied ${JSON.stringify(p).length} chars)`);
      else notes.push(`call ${srv.call[0]}: replies differ (direct ${JSON.stringify(d).length} / proxied ${JSON.stringify(p).length} chars)${srv.varies ? ' - expected, output varies per run' : ''}`);
      // COMPAT_SHOW=1 prints the start of the proxied reply, to see what a server actually answered.
      if (process.env.COMPAT_SHOW) notes.push(`reply: ${(p.text ?? '').replace(/\s+/g, ' ').slice(0, 160)}`);
    }
  }
  const audit = readFileSync(join(dir, 'audit.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  const blocks = audit.filter((e) => e.decision === 'block' || e.event === 'redact').map((e) => `${e.event}:${e.tool ?? ''}:${e.reason ?? e.rules ?? e.kind ?? ''}`);
  console.log(`${srv.name}: ${notes.join('; ')}${blocks.length ? `\n  audit: ${blocks.join(' | ')}` : ''}`);
}
