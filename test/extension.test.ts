import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const root = join(import.meta.dirname, '..');
const read = (file: string) => readFileSync(join(root, file), 'utf8');
const version = JSON.parse(read('package.json')).version as string;
const server = (await import(pathToFileURL(join(root, 'desktop-extension/server/index.js')).href)) as {
  TOOLS: { name: string }[];
  answer: (msg: unknown, run?: (args: string[]) => Promise<string>) => Promise<any>;
};

test('packaging: the plugin skills and the desktop extension name the same version as the package', () => {
  const manifest = JSON.parse(read('desktop-extension/manifest.json'));
  assert.equal(manifest.version, version);
  assert.equal(JSON.parse(read('desktop-extension/package.json')).dependencies.vantgate, version);
  assert.deepEqual(manifest.tools.map((t: { name: string }) => t.name), server.TOOLS.map((t) => t.name));
  for (const skill of ['setup', 'doctor']) {
    const pinned = read(`plugins/vantgate/skills/${skill}/SKILL.md`).match(/vantgate@[\w.-]+/g) ?? [];
    assert.ok(pinned.length > 0, skill);
    for (const p of pinned) assert.equal(p, `vantgate@${version}`, skill);
  }
});

test('desktop extension: tools only read, with fixed arguments', async () => {
  const ran: string[][] = [];
  const run = async (args: string[]) => (ran.push(args), 'the report');
  const call = (name: string, args?: unknown) => server.answer({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }, run);

  const init = await server.answer({ jsonrpc: '2.0', id: 0, method: 'initialize', params: { protocolVersion: '2025-06-18' } });
  assert.equal(init.result.protocolVersion, '2025-06-18');
  assert.equal(init.result.serverInfo.version, version);
  assert.equal(await server.answer({ jsonrpc: '2.0', method: 'notifications/initialized' }), undefined);
  const listed = (await server.answer({ jsonrpc: '2.0', id: 2, method: 'tools/list' })).result.tools;
  assert.equal(listed.length, 3);
  for (const t of listed) {
    assert.equal(t.annotations.readOnlyHint, true);
    assert.deepEqual(Object.keys(t).sort(), ['annotations', 'description', 'inputSchema', 'name', 'title']);
  }

  assert.match((await call('vantgate_setup_preview')).result.content[0].text, /the report[\s\S]*vantgate setup --write/);
  await call('vantgate_doctor', {});
  await call('vantgate_activity', { days: 30 });
  await call('vantgate_activity');
  assert.deepEqual(ran, [['setup'], ['doctor'], ['activity', '--days', '30'], ['activity', '--days', '7']]);
  // No command ever carries --write, --undo or a path: nothing a model sends reaches the command line but a checked number.
  assert.ok(ran.flat().every((a) => /^(setup|doctor|activity|--days|\d+)$/.test(a)));

  for (const bad of [{ days: 0 }, { days: 91 }, { days: '7; rm' }, { days: 1.5 }, { write: true }, { days: 7, dir: '/etc' }, ['--write']]) {
    const r = await call(bad instanceof Array ? 'vantgate_setup_preview' : 'vantgate_activity', bad);
    assert.equal(r.result.isError, true, JSON.stringify(bad));
  }
  assert.equal(ran.length, 4);
  assert.equal((await call('vantgate_setup_write')).error.code, -32602);
  assert.equal((await server.answer({ jsonrpc: '2.0', id: 3, method: 'resources/list' })).error.code, -32601);
  assert.equal((await server.answer('x')).error.code, -32600);
});
