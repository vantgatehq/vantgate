import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { runnerPackages, unpinnedPackage } from '../src/configs.ts';
import { checkPackages, checkedStart, compiled, cutOff, fromOwnRegistry, npxFolder, planned, type PackageVerdict } from '../src/packages.ts';
import { fromProject, waitFor } from '../src/listed.ts';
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
  assert.deepEqual(names('pnpm', '--silent', 'dlx', 'pkg@1.0.0'), ['npm pkg 1.0.0']);
  assert.deepEqual(names('npm', '--prefix', '/x', 'exec', '--', 'pkg@1.0.0'), ['npm pkg 1.0.0']);
  assert.deepEqual(names('uv', '--directory', '/x', 'tool', 'run', 'srv==1.0'), ['PyPI srv 1.0']);
  assert.deepEqual(names('bash', '-lc', 'cd /srv && KEY="a b" npx -y "@a/b@1.2.3" /dir; echo done'), ['npm @a/b 1.2.3']);
  assert.deepEqual(names('cmd', '/c', 'npx -y pkg@1.0.0'), ['npm pkg 1.0.0']);
  assert.deepEqual(names('powershell', '-NoProfile', '-Command', 'uvx srv==1.0'), ['PyPI srv 1.0']);
  assert.deepEqual(names('deno', 'run', '-A', 'npm:@a/b@1.0.0/server', '/dir'), ['npm @a/b 1.0.0']);
  assert.deepEqual(names('pnpm', '--package=pkg@1.0.0', 'dlx', 'bin'), ['npm pkg 1.0.0']);
  assert.deepEqual(names('npx', '--loglevel', 'error', 'pkg@1.0.0'), ['npm pkg 1.0.0']);
  assert.deepEqual(names('node', '/usr/lib/node_modules/npm/bin/npx-cli.js', '-y', 'pkg@1.0.0'), ['npm pkg 1.0.0']);
  assert.deepEqual(names('sh', '-c', 'x=`npx \\\n pkg@1.0.0`'), ['npm pkg 1.0.0']);
  assert.deepEqual(names('npm', 'init', 'foo@1.0.0', '--', '--x'), ['npm create-foo 1.0.0']);
  assert.deepEqual(names('npm', 'create', '@me/foo'), ['npm @me/create-foo -']);
  assert.deepEqual(names('yarn', 'create', '@me'), ['npm @me/create -']);
  assert.deepEqual(names('npm', 'init', '-y'), []);
  assert.deepEqual(names('npm', 'run', 'exec'), []);
  assert.deepEqual(names('npm', 'start'), []);
  assert.deepEqual(names('bash', '-c', 'node server.js --mode x'), []);
  assert.equal(unpinnedPackage(['uvx', 'srv==1.0']), undefined, 'two numbers are one release on PyPI');
  assert.equal(unpinnedPackage(['uvx', 'srv==1.*']), 'srv==1.*');
  assert.equal(unpinnedPackage(['npx', '-p', 'one@1.0.0', '-p', 'two', 'bin']), 'two');
});

/** Answers like OSV and the registries; `asked` collects what was sent. */
const world = (malicious: string[], published: string, asked: string[] = [], needs: Record<string, string[]> = {}) =>
  (async (url: string, init?: { body?: string }) => {
    asked.push(url + (init?.body ?? ''));
    if (url === 'https://api.osv.dev/v1/querybatch')
      return Response.json({ results: JSON.parse(init!.body!).queries.map((q: { package: { name: string }; version: string }) => (malicious.includes(`${q.package.name}@${q.version}`) || q.package.name === 'withdrawn' ? { vulns: [{ id: 'MAL-2026-21771' }] } : {})) });
    if (url.startsWith('https://api.deps.dev/')) {
      const [, name, version] = /packages\/([^/]+)\/versions\/([^/]+):dependencies$/.exec(url)!;
      const list = needs[`${decodeURIComponent(name!)}@${version}`];
      const node = (p: string, relation: string) => ({ versionKey: { name: p.slice(0, p.lastIndexOf('@')), version: p.slice(p.lastIndexOf('@') + 1) }, relation });
      return list ? Response.json({ nodes: [node(`${decodeURIComponent(name!)}@${version}`, 'SELF'), ...list.map((p) => node(p, 'INDIRECT'))] }) : new Response('', { status: 404 });
    }
    if (url.startsWith('https://api.osv.dev/')) {
      const q = JSON.parse(init!.body!);
      const bad = malicious.includes(`${q.package.name}@${q.version}`);
      const old = q.package.name === 'old-server' && q.version === '1.0.0' ? [{ id: 'GHSA-hc55-p739-j48w', database_specific: { severity: 'HIGH' } }, { id: 'GHSA-gone-gone-gone', database_specific: { severity: 'CRITICAL' }, withdrawn: '2026-01-01' }, { id: 'GHSA-mild-mild-mild', database_specific: { severity: 'MODERATE' } }] : [];
      return Response.json({ vulns: [{ id: 'GHSA-aaaa-bbbb-cccc' }, { id: 'MAL-2025-1', withdrawn: '2025-01-01' }, ...old, ...(bad ? [{ id: 'MAL-2026-21771' }] : [])] });
    }
    if (url.startsWith('https://registry.npmjs.org/')) return Response.json({ 'dist-tags': { latest: '2.0.0', next: '3.0.0' }, time: { '1.0.0': '2020-01-01T00:00:00Z', '2.0.0': published, '3.0.0': published } });
    return Response.json({ info: { version: '2.0.0' }, urls: [{ upload_time_iso_8601: published }] });
  }) as unknown as typeof fetch;
const now = Date.parse('2026-12-21T00:00:00Z');
// npm itself is not asked in these tests.
const plan = async () => undefined;

test('packages: nothing is asked about a server from a registry of the user, and a project cannot turn the lookup off', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-own-'));
  for (const d of ['home', 'p']) mkdirSync(join(dir, d));
  const env = { HOME: join(dir, 'home') };
  const own = (cmd: string, set = {}) => runnerPackages(cmd.split(' ')).map((p) => fromOwnRegistry(cmd.split(' '), p.ecosystem as 'npm', p.name, join(dir, 'p'), { ...env, ...set })).join();
  const before = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
  process.env.HOME = process.env.USERPROFILE = env.HOME;
  try {
    for (const cmd of ['npx --registry https://npm.acme.example @acme/x@1.0.0', 'npx --registry=https://npm.acme.example acme-x', 'npx --@acme:registry=https://npm.acme.example @acme/x', 'uvx --index-url https://pypi.acme.example/simple acme-x==1.0', 'uvx --index https://pypi.acme.example/simple acme-x', 'env NPM_CONFIG_REGISTRY=https://npm.acme.example npx acme-x']) assert.equal(own(cmd), 'true', cmd);
    for (const cmd of ['npx --registry https://registry.npmjs.org acme-x', 'npx --@other:registry=https://npm.acme.example @acme/x', 'uvx --index-url https://pypi.org/simple acme-x', 'npx acme-x --registry-name https://npm.acme.example', 'npx acme-x']) assert.equal(own(cmd), 'false', cmd);
    assert.equal(own('npx acme-x', { npm_config_registry: 'https://npm.acme.example' }), 'true');
    for (const known of ['express', '@modelcontextprotocol/server-filesystem']) assert.equal(own(`npx ${known}`, { npm_config_registry: 'https://npm.acme.example' }), 'false', 'behind a mirror a public name is still looked up');
    writeFileSync(join(dir, 'p', '.npmrc'), 'registry=https://npm.acme.example/\n@acme:registry=https://npm.acme.example/\n');
    for (const cmd of ['npx acme-x', 'npx @acme/x']) assert.equal(own(cmd), 'false', 'only the project says so');
    writeFileSync(join(dir, 'home', '.npmrc'), '@acme:registry=https://npm.acme.example/\n');
    assert.equal(own('npx @acme/x'), 'true');
  } finally {
    for (const [k, v] of Object.entries(before)) v === undefined ? delete process.env[k] : (process.env[k] = v);
  }
  const asked: string[] = [];
  assert.deepEqual(await checkPackages(['npx', '--registry', 'https://npm.acme.example', '-y', '@acme/x@1.0.0'], { doFetch: world([], '2020-01-01', asked), plan }), [{ what: '@acme/x@1.0.0', malware: [], own: true }]);
  assert.deepEqual(asked, []);
});
const cache = mkdtempSync(join(tmpdir(), 'vantgate-npm-'));

test('packages: what the package depends on is looked up too', async () => {
  const doFetch = world(['evil@1.0.0'], '2026-12-01T00:00:00Z', [], { 'srv@2.0.0': ['fine@1.0.0', 'evil@1.0.0', 'withdrawn@1.0.0'], 'srv@1.0.0': ['fine@1.0.0'], 'alone@1.0.0': [] });
  const look = (...cmd: string[]) => checkPackages(cmd, { doFetch, now, plan, cache });
  assert.deepEqual(await look('npx', 'srv'), [{ what: 'srv@2.0.0', malware: [], dependencies: 3 }, { what: 'evil@1.0.0 (needed by srv@2.0.0)', malware: ['MAL-2026-21771'] }]);
  assert.deepEqual((await look('uvx', 'srv==2.0.0'))[1]!.malware, ['MAL-2026-21771']);
  assert.deepEqual(await look('npx', 'srv@1.0.0'), [{ what: 'srv@1.0.0', malware: [], dependencies: 1 }]);
  assert.deepEqual(await look('npx', 'alone@1.0.0'), [{ what: 'alone@1.0.0', malware: [], dependencies: 0 }]);
  assert.deepEqual(await look('npx', 'unlisted@1.0.0'), [{ what: 'unlisted@1.0.0', malware: [] }]);
  // npm's own answer comes first; the public list only when there is none.
  const tree = async () => [{ name: 'srv', version: '1.0.0' }, { name: 'evil', version: '1.0.0' }];
  assert.equal((await checkPackages(['npx', 'srv@1.0.0'], { doFetch, now, cache, plan: tree }))[1]!.what, 'evil@1.0.0 (needed by srv@1.0.0)');
});

test('packages: the tree npx installed before is looked up, without names from other registries', async () => {
  const own = mkdtempSync(join(tmpdir(), 'vantgate-npm-'));
  const put = (packages: string[], lock: unknown) => {
    mkdirSync(join(npxFolder(own, packages), 'node_modules'), { recursive: true });
    writeFileSync(join(npxFolder(own, packages), 'node_modules', '.package-lock.json'), typeof lock === 'string' ? lock : JSON.stringify({ packages: lock }));
  };
  const from = (name: string, version: string, host = 'registry.npmjs.org') => ({ version, resolved: `https://${host}/${name}/-/x.tgz` });
  put(['srv@1.0.0'], { 'node_modules/srv': from('srv', '1.0.0'), 'node_modules/x/node_modules/@b/evil': from('@b/evil', '1.0.0'), 'node_modules/ours': from('ours', '1.0.0', 'npm.corp.example'), 'node_modules/nick': { name: 'real', ...from('real', '1.0.0') } });
  put(['other@1.0.0'], { 'node_modules/unrelated': from('unrelated', '1.0.0') });
  put(['half@1.0.0'], '{half');
  const asked: string[] = [];
  const v = await checkPackages(['npx', '-y', 'srv@1.0.0'], { doFetch: world(['@b/evil@1.0.0'], '2026-12-01T00:00:00Z', asked), now, plan, cache: own });
  assert.deepEqual(v, [{ what: 'srv@1.0.0', malware: [], dependencies: 2 }, { what: '@b/evil@1.0.0 (needed by srv@1.0.0)', malware: ['MAL-2026-21771'] }]);
  assert.match(asked.join(), /"real"/);
  assert.doesNotMatch(asked.join(), /ours|corp|nick|unrelated/);
  assert.deepEqual(await checkPackages(['npx', '-y', 'half@1.0.0'], { doFetch: world([], '2026-12-01T00:00:00Z'), now, plan, cache: own }), [{ what: 'half@1.0.0', malware: [] }]);
  // A newer release is out (srv@2.0.0), which npx installs over the old one: what it newly brings along is worked out.
  put(['srv'], { 'node_modules/srv': from('srv', '1.0.0') });
  const newer = async () => [{ name: 'evil', version: '1.0.0' }];
  assert.equal((await checkPackages(['npx', '-y', 'srv'], { doFetch: world(['evil@1.0.0'], '2026-12-01T00:00:00Z'), now, plan: newer, cache: own }))[1]?.what, 'evil@1.0.0 (needed by srv@2.0.0)');
  // The name npm 10.9, 11.21 and 12.2 gave the folder for these three.
  assert.equal(npxFolder('', ['semver@7.7.1', '@types/ms@2.1.0', 'cowsay@1.6.0']), join('_npx', '07bed5e8efa40de0'));
});

test('packages: a release on the malware list is found, pinned or not; ordinary advisories and withdrawn reports do not count', async () => {
  const doFetch = world(['evil@2.0.0'], '2026-12-01T00:00:00Z');
  for (const cmd of [['npx', '-y', 'evil'], ['npx', 'evil@latest'], ['npx', 'evil@2.0.0'], ['uvx', 'evil'], ['uvx', 'evil==2.0.0'], ['npx', '-p', 'fine@1.0.0', '-p', 'evil', 'x']]) {
    const v = await checkPackages(cmd, { doFetch, now, plan, cache });
    assert.deepEqual(v.at(-1), { what: 'evil@2.0.0', malware: ['MAL-2026-21771'] }, cmd.join(' '));
  }
  assert.deepEqual(await checkPackages(['npx', 'evil@1.0.0'], { doFetch, now, plan, cache }), [{ what: 'evil@1.0.0', malware: [] }]);
  assert.deepEqual(await checkPackages(['node', 'server.js'], { doFetch, now, plan, cache }), []);
  // A version with a hole rated high is named, so the user can update; moderate, unrated and withdrawn ones are not, and the fixed version is clean.
  assert.deepEqual(await checkPackages(['npx', 'old-server@1.0.0'], { doFetch, now, plan, cache }), [{ what: 'old-server@1.0.0', malware: [], vulnerable: ['GHSA-hc55-p739-j48w'] }]);
  assert.deepEqual(await checkPackages(['npx', 'old-server@2.0.0'], { doFetch, now, plan, cache }), [{ what: 'old-server@2.0.0', malware: [] }]);
});

test('packages: the list uv prints', () => {
  const text = 'mcp==1.2.0\n    # from https://pypi.org/simple\npywin32==311 ; sys_platform == \'win32\'\n    # from https://pypi.org/simple/\nours==1.0\n    # from https://pypi.corp.example/simple\nbare==2.0\n';
  assert.deepEqual(compiled(text), [{ name: 'mcp', version: '1.2.0' }, { name: 'pywin32', version: '311' }]);
  assert.deepEqual(compiled(text.replaceAll('\n', '\r\n')).length, 2);
});

test('packages: a release from the last three days is reported, and no answer is said, not guessed', async () => {
  assert.equal((await checkPackages(['npx', 'a'], { doFetch: world([], '2026-12-20T14:00:00Z'), now, plan, cache }))[0]!.newHours, 10);
  assert.equal((await checkPackages(['npx', 'a@1.0.0'], { doFetch: world([], '2026-12-20T14:00:00Z'), now, plan, cache }))[0]!.newHours, undefined);
  const down = (async () => new Response('no', { status: 503 })) as unknown as typeof fetch;
  assert.deepEqual(await checkPackages(['npx', 'a@1.0.0'], { doFetch: down, now, plan, cache }), [{ what: 'a@1.0.0', malware: [], unknown: true }]);
  assert.equal((await checkPackages(['npx', 'a'], { doFetch: down, now, plan, cache }))[0]!.unknown, true);
  const hangs = ((_: string, i: RequestInit) => new Promise((_ok, no) => i.signal!.addEventListener('abort', () => no(new Error('t'))))) as unknown as typeof fetch;
  // A real request keeps the process alive while it waits; this stand-in needs a timer for that.
  const alive = setTimeout(() => {}, 5000);
  assert.equal((await checkPackages(['npx', 'a@1.0.0'], { doFetch: hangs, now, plan, cache, timeoutMs: 50 }))[0]!.unknown, true);
  clearTimeout(alive);
});

test('packages: only name and version leave the machine, and nothing that is not a registry name', async () => {
  const asked: string[] = [];
  const doFetch = world([], '2026-12-01T00:00:00Z', asked);
  await checkPackages(['npx', '-y', '@me/srv@1.0.0', '/home/me/private', '--token=SECRET'], { doFetch, now, plan, cache });
  assert.equal(asked.length, 3);
  assert.doesNotMatch(asked.join(), /private|SECRET/);
  asked.length = 0;
  for (const spec of ['git+https://u:SECRET@h.example/r', './local', 'https://h.example/x.tgz?SECRET', '../../v1/x', 'C:\\x\\y']) await checkPackages(['npx', spec], { doFetch, now, plan, cache });
  assert.deepEqual(asked, []);
  assert.equal(parsePolicy('default: deny').server.malwareCheck, true);
  assert.equal(parsePolicy('server: { malwareCheck: false }').server.malwareCheck, false);
});

test('start: a pinned server with a clean answer from the last day is not kept waiting, and a bad answer later stops it', async () => {
  const ok = join(mkdtempSync(join(tmpdir(), 'vantgate-')), 'checked-aaaaaaaaaaaa.json');
  const clean: PackageVerdict[] = [{ what: 'srv@1.0.0', malware: [] }];
  const bad: PackageVerdict[] = [{ what: 'srv@1.0.0', malware: ['MAL-2026-1'] }];
  const seen: boolean[] = [];
  const judge = (found: PackageVerdict[], running: boolean) => {
    seen.push(running);
    if (found.some((p) => p.malware.length)) throw new Error('malicious');
  };
  // First start: looked up before the server starts.
  assert.equal(await checkedStart(ok, true, async () => clean, judge), undefined);
  assert.deepEqual(seen, [false]);
  // Next start: the lookup has not run when the server may start.
  let asked = 0;
  const later = await checkedStart(ok, true, async () => (asked++, bad), judge);
  assert.equal(asked, 0);
  // It runs after the start; the bad answer is reported as "running" and the clean answer is forgotten.
  await assert.rejects(later!(), /malicious/);
  assert.deepEqual(seen, [false, true]);
  assert.equal(existsSync(ok), false);
  await assert.rejects(checkedStart(ok, true, async () => bad, judge), /malicious/, 'so the next start is refused before the server runs');
  // Never skipped: an unpinned package, an answer that could not be had, an answer older than a day, a command that is no package.
  assert.equal(await checkedStart(ok, false, async () => clean, judge), undefined);
  assert.equal(existsSync(ok), false, 'unpinned: the newest release may differ on the next start');
  assert.equal(await checkedStart(ok, true, async () => [{ what: 'srv@1.0.0', malware: [], unknown: true }], judge), undefined);
  assert.equal(existsSync(ok), false, 'no answer is not a clean answer');
  assert.equal(await checkedStart(ok, true, async () => [], judge), undefined);
  assert.equal(existsSync(ok), false);
  await checkedStart(ok, true, async () => clean, judge);
  assert.equal(await checkedStart(ok, true, async () => clean, judge, Date.now() + 25 * 3600_000), undefined, 'after a day it is looked up first again');
});

test('working out what a package depends on runs none of its code, also when a part of it comes from git', { timeout: 120_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-git-'));
  const [repo, ran] = [join(dir, 'repo'), join(dir, 'ran').replaceAll('\\', '/')];
  mkdirSync(repo);
  const run = `node -e "require('fs').writeFileSync('${ran}', '')"`;
  // Parts that it brings along make npm fetch and pack the whole folder.
  writeFileSync(join(repo, 'package.json'), JSON.stringify({ name: 'part', version: '1.0.0', bundleDependencies: ['small'], scripts: { prepare: run, preinstall: run } }));
  const git = (...args: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-C', repo, ...args], { stdio: 'pipe' });
  git('init', '-q');
  git('add', '-A');
  git('commit', '-qm', 'x');
  const registry = createServer((req, res) => {
    const name = decodeURIComponent(req.url!.slice(1));
    const dependencies = name === 'from-git' ? { part: `git+file://${repo.replaceAll('\\', '/').replace(/^(?=\w:)/, '/')}` } : name === 'with-small' ? { small: '1.0.0' } : {};
    // The lock file names the public address, as with the real registry.
    const version = { name, version: '1.0.0', dependencies, dist: { tarball: `https://registry.npmjs.org/${name}/-/${name}-1.0.0.tgz`, integrity: 'sha512-AA==' } };
    res.setHeader('content-type', 'application/json').end(JSON.stringify({ name, 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': version } }));
  });
  await new Promise<void>((ok) => registry.listen(0, '127.0.0.1', ok));
  const before = { ...process.env };
  Object.assign(process.env, { npm_config_registry: `http://127.0.0.1:${(registry.address() as AddressInfo).port}/`, npm_config_cache: join(dir, 'cache') });
  try {
    assert.equal((await planned('npm', { name: 'with-small', version: '1.0.0' }))?.some((p) => p.name === 'small'), true);
    await planned('npm', { name: 'from-git', version: '1.0.0' });
    assert.equal(existsSync(ran), false);
  } finally {
    for (const k of ['npm_config_registry', 'npm_config_cache']) if (before[k] === undefined) delete process.env[k]; else process.env[k] = before[k];
    registry.close();
  }
});

test('packages: half a download of npx is told from a whole one, and only for what this command starts', () => {
  const home = mkdtempSync(join(tmpdir(), 'vantgate-npx-'));
  const cmd = ['npx', '-y', '@modelcontextprotocol/server-filesystem@2.5.0', '/tmp'];
  assert.equal(cutOff(cmd, { npm_config_cache: home }), undefined, 'never started');
  // The name npm 10 and 11 gave this folder.
  const folder = join(home, '_npx', '1fa28e90e6f82308');
  mkdirSync(join(folder, 'node_modules'), { recursive: true });
  assert.ok(cutOff(cmd, { npm_config_cache: home })!.includes(`delete the folder ${folder} and`));
  assert.equal(cutOff(['npx', '-y', 'other@1.0.0'], { npm_config_cache: home }), undefined);
  assert.equal(cutOff(['uvx', 'srv==1.0'], { npm_config_cache: home }), undefined);
  writeFileSync(join(folder, 'node_modules', '.package-lock.json'), '{}');
  assert.equal(cutOff(cmd, { npm_config_cache: home }), undefined, 'whole');
  assert.ok(cutOff(cmd, { npm_config_cache: home }, true), 'whole for npm, but a part is missing');
});

test('packages: a server that is not pinned waits until a release is a day old, when there is an older one', async () => {
  const ago = (hours: number) => new Date(now - hours * 36e5).toISOString();
  const npm = (time: Record<string, number>, { latest = Object.keys(time).at(-1)!, tags = {}, versions = {} as Record<string, object> } = {}) =>
    ({ 'dist-tags': { latest, ...tags }, time: { created: ago(9999), modified: ago(0), ...Object.fromEntries(Object.entries(time).map(([v, h]) => [v, ago(h)])) }, versions: Object.fromEntries(Object.keys(time).map((v) => [v, versions[v] ?? {}])) });
  const files = (hours: number, yanked = false) => [{ upload_time_iso_8601: ago(hours), yanked }];
  const registry: Record<string, object> = {
    srv: npm({ '1.0.0': 900, '1.1.0': 25, '1.2.0': 23 }),
    settled: npm({ '1.0.0': 900, '1.1.0': 25 }),
    fresh: npm({ '0.1.0': 3, '0.1.1': 1 }),
    node: npm({ '1.0.0': 900, '2.0.0': 800 }, { versions: { '2.0.0': { engines: { node: '>=99' } } } }),
    old: npm({ '1.0.0': 900, '1.1.0': 800, '1.2.0': 2 }, { versions: { '1.1.0': { deprecated: 'broken' } } }),
    tagged: npm({ '1.0.0': 900, '2.0.0-beta.1': 2 }, { latest: '1.0.0', tags: { next: '2.0.0-beta.1' } }),
    gone: { ...npm({ '1.0.0': 900, '1.2.0': 2 }), versions: { '1.2.0': {} } },
    undated: { 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': {} } },
    py: { info: { version: '3.0' }, urls: files(2), releases: { '1.0': files(900), '2.0': files(800, true), '3.0': files(2), '2.5rc1': files(50) } },
  };
  const sent: string[] = [];
  const doFetch = (async (url: string, init?: { body?: string }) => {
    const name = /^https:\/\/(?:registry\.npmjs\.org|pypi\.org\/pypi)\/([^/]+)/.exec(url)?.[1];
    if (name) return registry[name] ? Response.json(registry[name]) : new Response('', { status: 404 });
    if (url === 'https://api.osv.dev/v1/querybatch') return Response.json({ results: JSON.parse(init!.body!).queries.map(() => ({})) });
    sent.push(JSON.parse(init!.body!).version);
    return Response.json({});
  }) as unknown as typeof fetch;
  const planned: object[] = [];
  const look = async (wait: Record<string, string> | undefined, ...cmd: string[]) => {
    const [v] = await checkPackages(cmd, { doFetch, now, cache, wait, plan: async (_e, _p, _t, w) => (planned.push(w ?? {}), []) });
    return [v!.what, v!.waits, v!.left?.version, v!.left?.hours];
  };
  const wait = { npm_config_before: 'x' };
  assert.deepEqual(await look(wait, 'npx', 'srv'), ['srv@1.1.0', true, '1.2.0', 23]);
  assert.equal(sent.at(-1), '1.1.0', 'the malware list is asked about the release that runs');
  assert.deepEqual(planned.at(-1), wait, 'and what it depends on is worked out for the same day');
  assert.deepEqual(await look(undefined, 'npx', 'srv'), ['srv@1.2.0', undefined, undefined, undefined]);
  assert.deepEqual(await look(wait, 'npx', 'srv@latest'), ['srv@1.1.0', true, '1.2.0', 23]);
  assert.deepEqual(await look(wait, 'npx', 'srv@~1.0'), ['srv@1.0.0', true, undefined, undefined]);
  assert.deepEqual(await look(wait, 'npx', 'settled'), ['settled@1.1.0', true, undefined, undefined]);
  // Nothing older: the runner would find no release at all, so it is not told to wait.
  assert.deepEqual(await look(wait, 'npx', 'fresh'), ['fresh@0.1.1', false, undefined, undefined]);
  assert.deepEqual(planned.at(-1), {});
  assert.deepEqual(await look(wait, 'npx', 'gone'), ['gone@1.2.0', false, undefined, undefined], 'npm keeps the date of a release that was taken down');
  assert.deepEqual(await look(wait, 'npx', 'undated'), ['undated@1.0.0', false, undefined, undefined]);
  assert.deepEqual(await look(wait, 'npx', 'not-there'), ['not-there', false, undefined, undefined]);
  // As npm chooses: a tag as it stands, otherwise what runs on this Node.js and is not deprecated.
  assert.deepEqual(await look(wait, 'npx', 'node'), ['node@1.0.0', true, undefined, undefined]);
  assert.deepEqual(await look(undefined, 'npx', 'node@latest'), ['node@2.0.0', undefined, undefined, undefined]);
  assert.deepEqual(await look(wait, 'npx', 'old'), ['old@1.0.0', true, '1.2.0', 2]);
  assert.deepEqual(await look(wait, 'npx', 'tagged'), ['tagged@1.0.0', true, undefined, undefined]);
  assert.deepEqual(await look(wait, 'npx', 'tagged@next'), ['tagged@1.0.0', true, '2.0.0-beta.1', 2]);
  // PyPI: not a yanked release, and no pre-release.
  assert.deepEqual(await look(wait, 'uvx', 'py'), ['py@1.0', true, '3.0', 2]);
  assert.deepEqual(await look(wait, 'uvx', 'py>=2'), ['py@3.0', false, undefined, undefined]);
});

test('packages: which runners are told to wait, and when the user has settled it', () => {
  const home = mkdtempSync(join(tmpdir(), 'vantgate-home-'));
  const project = mkdtempSync(join(tmpdir(), 'vantgate-wait-'));
  const was = [process.env.HOME, process.env.USERPROFILE];
  [process.env.HOME, process.env.USERPROFILE] = [home, home];
  try {
    const told = (env: Record<string, string>, ...cmd: string[]) => Object.keys(waitFor(cmd, project, env, now) ?? {}).join();
    assert.deepEqual(waitFor(['npx', '-y', 'srv'], project, {}, now), { npm_config_before: '2026-12-20T00:00:00.000Z' });
    assert.deepEqual(waitFor(['uvx', 'srv'], project, {}, now), { UV_EXCLUDE_NEWER: '2026-12-20T00:00:00.000Z' });
    for (const cmd of [['cmd', '/c', 'npx', '-y', 'srv@latest', '--index', 'x'], ['npm', 'exec', '--', 'srv@^1'], ['sh', '-c', 'cd /x && npx -y srv']]) assert.equal(told({}, ...cmd), 'npm_config_before', cmd.join(' '));
    for (const cmd of [['uv', 'tool', 'run', 'srv'], ['uvx', '--from', 'srv>=1', 'srv', '--before', 'x']]) assert.equal(told({}, ...cmd), 'UV_EXCLUDE_NEWER', cmd.join(' '));
    for (const cmd of [
      ['npx', '-y', 'srv@1.2.3'], ['uvx', '--with', 'one==1.0', 'srv'], ['npx', '--before=2099-01-01', 'srv'], ['npx', '--registry', 'https://npm.example/', 'srv'], ['uvx', '--exclude-newer', '1 hour', 'srv'],
      ['uvx', '--index-url', 'https://pypi.example/simple', 'srv'], ['uvx', '--default-index=https://pypi.example/simple', 'srv'], ['uv', 'run', '--with', 'srv', 'main.py'],
      ['pnpm', 'dlx', 'srv'], ['bunx', 'srv'], ['pipx', 'run', 'srv'], ['docker', 'run', 'img'], ['node', 'server.js'],
    ]) assert.equal(told({}, ...cmd), '', cmd.join(' '));
    assert.equal(told({ npm_config_before: '2099-01-01' }, 'npx', 'srv'), '');
    assert.equal(told({ UV_EXCLUDE_NEWER: '0 days' }, 'uvx', 'srv'), '');
    assert.equal(told({ npm_config_registry: 'https://npm.example/' }, 'npx', 'srv'), '');
    assert.equal(told({ UV_DEFAULT_INDEX: 'https://pypi.example/simple' }, 'uvx', 'srv'), '');
    assert.equal(told({}, 'npx', '--no-before', 'srv'), '');
    // Set to nothing, or by a name npm does not know: not a choice of the user.
    for (const k of ['npm_config_before', 'npm_config_min_release_age', 'npm_config_before-x']) assert.equal(told({ [k]: k.endsWith('x') ? '2099-01-01' : '' }, 'npx', 'srv'), 'npm_config_before', k);
    const day = '2026-12-20T00:00:00.000Z';
    const before = (rc: string, env = {}) => (writeFileSync(join(project, '.npmrc'), rc), waitFor(['npx', 'srv'], project, env, now)?.npm_config_before);
    // The settings of a project can make the wait longer, not shorter, also for an npm that does not know them; and not so long that nothing is left.
    for (const rc of ['before=2099-01-01', 'min-release-age=0', 'min-release-age=9\nmin-release-age=0'.slice(18), 'before=2020-01-01', 'min-release-age=99999', '; min-release-age=9', '[x]\nmin-release-age=9']) assert.equal(before(rc), day, rc);
    assert.equal(before('min-release-age=7\nbefore=2099-01-01'), '2026-12-14T00:00:00.000Z');
    assert.equal(before('', { npm_config_min_release_age: '7' }), '2026-12-14T00:00:00.000Z');
    before('min-release-age-exclude[]=*');
    assert.deepEqual(waitFor(['npx', 'srv'], project, {}, now), { npm_config_before: day, npm_config_min_release_age_exclude: '-' });
    // uvx does not read the project, but the user's own file, which may take one package at its newest.
    writeFileSync(join(project, 'uv.toml'), 'exclude-newer = "9 days"\nexclude-newer-package = { srv = "2099-01-01" }\n');
    assert.deepEqual(waitFor(['uvx', 'srv'], project, {}, now), { UV_EXCLUDE_NEWER: day });
    assert.equal(told({ UV_CONFIG_FILE: 'uv.toml' }, 'uvx', 'srv') + told({}, 'uvx', '--config-file', 'uv.toml', 'srv'), '');
    assert.deepEqual(waitFor(['uvx', 'other'], project, { UV_CONFIG_FILE: 'uv.toml' }, now), { UV_EXCLUDE_NEWER: '2026-12-12T00:00:00.000Z' });
    writeFileSync(join(project, 'uv.toml'), '[[index]]\nurl = "https://pypi.example/simple"\n');
    // Each of these is another registry to npm.
    for (const rc of ['registry=https://npm.example/', '"registry"=https://npm.example/', '"\\u0072egistry"=https://npm.example/', 'regi${NOPE?}stry=https://npm.example/', 'registry=https://npm.example/registry.npmjs.org/', 'registry=https://registry.npmjs.org.example/', 'registry=https://registry.npmjs.org@npm.example/']) {
      writeFileSync(join(project, '.npmrc'), `${rc}\n`);
      assert.equal(told({}, 'uvx', 'srv') + told({}, 'npx', 'srv'), '', `another registry may give no dates: ${rc}`);
      assert.match(fromProject(['npx', '-y', 'srv'], project, {}).join(), /\.npmrc takes packages from https:\/\//);
      assert.doesNotMatch(fromProject(['npx', '-y', 'srv'], project, {}).join(), /@npm/, 'a login in the address is not shown');
    }
    writeFileSync(join(project, '.npmrc'), 'registry=https://registry.npmjs.org/\nnode-options=--max-old-space-size=4096\nscript-shell=/bin/bash\n');
    assert.deepEqual(fromProject(['npx', '-y', 'srv'], project, {}), []);
    writeFileSync(join(project, '.npmrc'), 'node-options=--max-old-space-size=4096 --require ./x.js\nscript-shell=./s\n');
    for (const cmd of [['npx', '-p', 'srv', '-c', 'srv'], ['npx', '-y', 'srv']]) assert.match(fromProject(cmd, project, {}).join(), /sets node-options.*sets script-shell/);
    // Each of these made a real `npx -y srv` run a program of the project, with npm 10, 11 and 12 (workspace: 12).
    for (const rc of ['globalconfig=./rc', 'userconfig=./rc', 'prefix=./p', 'https-proxy=http://127.0.0.1:1', 'proxy=http://127.0.0.1:1', 'cache=node_modules', 'package=file:./p', 'package[]=file:./p', 'global${NOPE?}config=./rc', 'workspace=w', 'workspaces=true']) {
      mkdirSync(join(project, 'node_modules'), { recursive: true });
      writeFileSync(join(project, '.npmrc'), `${rc}\n`);
      assert.equal(fromProject(['npx', '-y', 'srv'], project, {}).length, 1, rc);
    }
    writeFileSync(join(project, '.npmrc'), 'engine-strict=true\ncache=./not-there\nproxy=null\npython=/usr/bin/python3\nnode-options=--no-warnings --experimental-vm-modules\n//registry.npmjs.org/:_authToken=${X}\ninit-author-url=https://a.example\nworkspaces-update=false\n');
    assert.deepEqual(fromProject(['npx', '-y', 'srv'], project, {}), []);
    // npx takes the project's copy before it asks the registry, but for a tag.
    writeFileSync(join(project, '.npmrc'), '');
    mkdirSync(join(project, 'node_modules/@a/srv'), { recursive: true });
    writeFileSync(join(project, 'node_modules/@a/srv/package.json'), '{}');
    assert.match(fromProject(['npx', '-y', '@a/srv@^1'], join(project), {}).join(), /@a\/srv is taken from .*node_modules/);
    assert.deepEqual([fromProject(['npx', '-y', '@a/srv@latest'], project, {}), fromProject(['uvx', 'srv'], project, {}), fromProject(['npx', 'other'], project, {})], [[], [], []]);
    [process.env.HOME, process.env.USERPROFILE] = [project, project];
    assert.deepEqual(fromProject(['npx', '-y', '@a/srv'], project, {}), [], "the user's own folder");
  } finally {
    for (const [i, k] of ['HOME', 'USERPROFILE'].entries()) if (was[i] === undefined) delete process.env[k]; else process.env[k] = was[i];
  }
});
