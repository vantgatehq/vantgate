import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runnerPackages, unpinnedPackage } from '../src/configs.ts';
import { checkPackages } from '../src/packages.ts';
import { parsePolicy } from '../src/policy.ts';

const names = (...cmd: string[]) => runnerPackages(cmd).map((p) => `${p.ecosystem} ${p.name} ${p.version ?? '-'}`);

test('packages: what each runner would fetch', () => {
  assert.deepEqual(names('npx', '-y', '@a/b@1.2.3', '/dir'), ['npm @a/b 1.2.3']);
  assert.deepEqual(names('cmd', '/c', 'npx', '-y', 'pkg'), ['npm pkg -']);
  assert.deepEqual(names('npx', '-p', 'one@1.0.0', '-p', 'two', 'bin', 'arg@9'), ['npm one 1.0.0', 'npm two -']);
  assert.deepEqual(names('uvx', '--from', 'srv[x]==1.0.0', '--with', 'extra,more==2', 'srv'), ['PyPI srv 1.0.0', 'PyPI extra -', 'PyPI more 2']);
  assert.deepEqual(names('uvx', '--python', '3.12', 'srv@1.0.0'), ['PyPI srv 1.0.0']);
  assert.deepEqual(names('uv', 'tool', 'run', 'srv'), ['PyPI srv -']);
  assert.deepEqual(names('docker', 'run', '--rm', '-i', 'img:1'), ['image img:1 -']);
  assert.deepEqual(names('node', 'server.js'), []);
  assert.deepEqual(names('npx', '-y', '--registry', 'https://r.example', 'pkg@1.0.0'), ['npm pkg 1.0.0']);
  assert.deepEqual(names('npx', 'innocent@npm:evil@1.0.0'), ['npm evil 1.0.0']);
  assert.deepEqual(names('uvx', '--index-url', 'https://r.example', 'srv==1.0'), ['PyPI srv 1.0']);
  assert.deepEqual(names('uv', 'run', '--with', 'mcp==1.2.0', 'mcp', 'run', 'server.py'), ['PyPI mcp 1.2.0']);
  assert.deepEqual(names('uv', '--directory', '/x', 'run', 'server.py'), []);
  assert.equal(unpinnedPackage(['uvx', 'srv==1.0']), undefined, 'two numbers are one release on PyPI');
  assert.equal(unpinnedPackage(['uvx', 'srv==1.*']), 'srv==1.*');
  assert.equal(unpinnedPackage(['npx', '-p', 'one@1.0.0', '-p', 'two', 'bin']), 'two');
});

/** Answers like OSV and the registries; `asked` collects what was sent. */
const world = (malicious: string[], published: string, asked: string[] = []) =>
  (async (url: string, init?: { body?: string }) => {
    asked.push(url + (init?.body ?? ''));
    if (url.startsWith('https://api.osv.dev/')) {
      const q = JSON.parse(init!.body!);
      const bad = malicious.includes(`${q.package.name}@${q.version}`);
      return Response.json({ vulns: [{ id: 'GHSA-aaaa-bbbb-cccc' }, { id: 'MAL-2025-1', withdrawn: '2025-01-01' }, ...(bad ? [{ id: 'MAL-2026-21771' }] : [])] });
    }
    if (url.startsWith('https://registry.npmjs.org/')) return Response.json({ 'dist-tags': { latest: '2.0.0', next: '3.0.0' }, time: { '1.0.0': '2020-01-01T00:00:00Z', '2.0.0': published, '3.0.0': published } });
    return Response.json({ info: { version: '2.0.0' }, urls: [{ upload_time_iso_8601: published }] });
  }) as unknown as typeof fetch;
const now = Date.parse('2026-12-21T00:00:00Z');

test('packages: a release on the malware list is found, pinned or not; ordinary advisories and withdrawn reports do not count', async () => {
  const doFetch = world(['evil@2.0.0'], '2026-12-01T00:00:00Z');
  for (const cmd of [['npx', '-y', 'evil'], ['npx', 'evil@latest'], ['npx', 'evil@2.0.0'], ['uvx', 'evil'], ['uvx', 'evil==2.0.0'], ['npx', '-p', 'fine@1.0.0', '-p', 'evil', 'x']]) {
    const v = await checkPackages(cmd, { doFetch, now });
    assert.deepEqual(v.at(-1), { what: 'evil@2.0.0', malware: ['MAL-2026-21771'] }, cmd.join(' '));
  }
  assert.deepEqual(await checkPackages(['npx', 'evil@1.0.0'], { doFetch, now }), [{ what: 'evil@1.0.0', malware: [] }]);
  assert.deepEqual(await checkPackages(['node', 'server.js'], { doFetch, now }), []);
});

test('packages: a release from the last three days is reported, and no answer is said, not guessed', async () => {
  assert.equal((await checkPackages(['npx', 'a'], { doFetch: world([], '2026-12-20T14:00:00Z'), now }))[0]!.newHours, 10);
  assert.equal((await checkPackages(['npx', 'a@1.0.0'], { doFetch: world([], '2026-12-20T14:00:00Z'), now }))[0]!.newHours, undefined);
  const down = (async () => new Response('no', { status: 503 })) as unknown as typeof fetch;
  assert.deepEqual(await checkPackages(['npx', 'a@1.0.0'], { doFetch: down, now }), [{ what: 'a@1.0.0', malware: [], unknown: true }]);
  assert.equal((await checkPackages(['npx', 'a'], { doFetch: down, now }))[0]!.unknown, true);
  const hangs = ((_: string, i: RequestInit) => new Promise((_ok, no) => i.signal!.addEventListener('abort', () => no(new Error('t'))))) as unknown as typeof fetch;
  // A real request keeps the process alive while it waits; this stand-in needs a timer for that.
  const alive = setTimeout(() => {}, 5000);
  assert.equal((await checkPackages(['npx', 'a@1.0.0'], { doFetch: hangs, now, timeoutMs: 50 }))[0]!.unknown, true);
  clearTimeout(alive);
});

test('packages: only name and version leave the machine, and nothing that is not a registry name', async () => {
  const asked: string[] = [];
  const doFetch = world([], '2026-12-01T00:00:00Z', asked);
  await checkPackages(['npx', '-y', '@me/srv@1.0.0', '/home/me/private', '--token=SECRET'], { doFetch, now });
  assert.equal(asked.length, 2);
  assert.doesNotMatch(asked.join(), /private|SECRET/);
  asked.length = 0;
  for (const spec of ['git+https://u:SECRET@h.example/r', './local', 'https://h.example/x.tgz?SECRET', '../../v1/x', 'C:\\x\\y']) await checkPackages(['npx', spec], { doFetch, now });
  assert.deepEqual(asked, []);
  assert.equal(parsePolicy('default: deny').server.malwareCheck, true);
  assert.equal(parsePolicy('server: { malwareCheck: false }').server.malwareCheck, false);
});
