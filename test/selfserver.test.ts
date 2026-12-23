import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { unwrapConfig, wrapConfig } from '../src/configs.ts';

const CLI = join(import.meta.dirname, '../src/cli.ts');

test('vantgate mcp: three read-only tools, nothing the caller writes becomes an option, nothing changes', async (t) => {
  const home = mkdtempSync(join(tmpdir(), 'vantgate-self-'));
  t.after(() => rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }));
  const dir = join(home, 'state');
  mkdirSync(dir);
  const config = join(home, '.claude.json');
  const before = JSON.stringify({ mcpServers: { files: { command: 'npx', args: ['-y', 'some-server'] }, vantgate: { command: 'npx', args: ['-y', 'vantgate@0.1.16', 'mcp'] } } });
  writeFileSync(config, before);
  const p = spawn(process.execPath, [CLI, 'mcp', '--dir', dir], { cwd: home, env: { ...process.env, HOME: home, USERPROFILE: home, APPDATA: join(home, 'appdata'), LOCALAPPDATA: join(home, 'local'), XDG_CONFIG_HOME: join(home, '.config'), VANTGATE_NO_BROWSER: '1' } });
  let out = '';
  p.stdout.on('data', (d) => (out += d));
  const call = (id: number, name: string, args?: unknown) => ({ id, method: 'tools/call', params: { name, arguments: args } });
  const requests = [
    { id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {} } },
    { method: 'notifications/initialized' },
    { id: 2, method: 'tools/list' },
    call(3, 'check_configs'),
    call(4, 'setup_plan', {}),
    call(5, 'recent_activity', { days: 3 }),
    call(6, 'recent_activity', { days: '3 --write' }),
    call(7, 'setup_plan', { write: true }),
    call(8, 'setup_plan', { __proto__: null, constructor: 1 }),
    call(9, 'explain', {}),
    { id: 10, method: 'resources/list' },
    { id: 11, method: 'ping' },
    { id: 12, method: 'initialize', params: { protocolVersion: '1999-01-01' } },
  ];
  // Closed at once: the answers still running have to arrive.
  p.stdin.end(requests.map((r) => JSON.stringify({ jsonrpc: '2.0', ...r })).join('\n') + '\nnot json\n[1]\n');
  assert.equal(await new Promise((done) => p.on('close', done)), 0);
  const all = out.trim().split('\n').map((l) => JSON.parse(l)); // every line is JSON-RPC
  const of = (id: number | null) => all.find((m) => m.id === id);
  assert.deepEqual([of(1).result.protocolVersion, of(1).result.serverInfo.name, of(12).result.protocolVersion], ['2025-06-18', 'vantgate', '2025-11-25']);
  assert.deepEqual(of(2).result.tools.map((x: { name: string; annotations: { readOnlyHint: boolean } }) => [x.name, x.annotations.readOnlyHint]), [['check_configs', true], ['recent_activity', true], ['setup_plan', true]]);
  assert.match(of(3).result.content[0].text, /some-server/);
  assert.match(of(4).result.content[0].text, /files/);
  assert.match(of(5).result.content[0].text, /Nothing recorded yet/);
  for (const id of [3, 4, 5]) assert.equal(of(id).result.isError, false);
  for (const id of [6, 7, 8, 9]) assert.equal(of(id).error.code, -32602, String(id));
  assert.equal(of(10).error.code, -32601);
  assert.deepEqual(of(11).result, {});
  assert.equal(of(null).error.code, -32700);
  assert.equal(readFileSync(config, 'utf8'), before);
});

test('setup leaves the entry of vantgate mcp itself alone', () => {
  const own = JSON.stringify({ mcpServers: { vantgate: { command: 'npx', args: ['-y', 'vantgate@0.1.16', 'mcp'] } } });
  for (const platform of ['win32', 'linux'] as const) {
    assert.deepEqual([wrapConfig(own, platform).text, wrapConfig(own, platform).wrapped], [own, []]);
    assert.deepEqual([unwrapConfig(own, '.mcp.json', platform).text, unwrapConfig(own, '.mcp.json', platform).wrapped], [own, []]);
  }
});
