import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { leftOut, noScripts, npmProgram, npxFolder } from '../src/packages.ts';
import { parsePolicy } from '../src/policy.ts';
import { launch, resolveSetup } from '../src/setup.ts';

const OFF = { npm_config_ignore_scripts: 'true', npm_config_git: 'git' };

test('install scripts: which server commands are started without them', () => {
  const off = (line: string, env = {}) => assert.deepEqual(noScripts(line.split(' '), env), OFF, line);
  const asIs = (line: string, env = {}) => assert.deepEqual(noScripts(line.split(' '), env), {}, line);
  for (const l of ['npx -y pkg', 'npx -y @a/b@1.2.3 /dir', 'cmd /c npx -y pkg', 'npm exec -- pkg', 'npx -p one -p two bin', 'pnpm dlx pkg', 'node /usr/lib/node_modules/npm/bin/npx-cli.js pkg', 'npx innocent@npm:evil@1.0.0']) off(l);
  // Not by name from a registry: this code may have to be built, and it runs as it is anyway.
  for (const l of ['npx -y github:u/r', 'npx u/r', 'npx git+https://example.com/r.git', 'npx ./folder', 'npx -p file:/x.tgz bin', 'node server.js', 'uvx srv', 'docker run img', 'npm start']) asIs(l);
  // What the user set stays, however it is spelled. Empty is not set, for npm too, and on Windows there is only one spelling of a name.
  for (const k of ['npm_config_ignore_scripts', 'NPM_CONFIG_IGNORE_SCRIPTS']) {
    assert.deepEqual(noScripts(['npx', '-y', 'pkg'], { [k]: 'false', NPM_CONFIG_GIT: '/opt/git' }), {});
    assert.deepEqual(noScripts(['npx', '-y', 'pkg'], { [k]: '' }), { [k]: 'true', npm_config_git: 'git' });
  }
  // Yarn has a name of its own for it, and the .yarnrc.yml of a project could turn it on again.
  assert.deepEqual(noScripts(['yarn', 'dlx', 'pkg'], {}), { ...OFF, YARN_ENABLE_SCRIPTS: 'false' });
  assert.deepEqual(noScripts(['yarn', 'dlx', 'pkg'], { YARN_ENABLE_SCRIPTS: 'true' }), OFF);
  off('npx -y pkg --ignore-scripts=false', { npm_config_cache: '/c' }); // npm itself lets the option win
  const s = resolveSetup({ dir: tmpdir() }, ['npx', '-y', 'pkg']);
  assert.equal(launch(s, parsePolicy('version: 1'), { PATH: '/bin' }).env.npm_config_ignore_scripts, 'true');
});

test('install scripts: what was left out, and only where vantgate left it out', () => {
  const cache = mkdtempSync(join(tmpdir(), 'vantgate-test-'));
  const at = npxFolder(cache, ['pkg@1.0.0']);
  mkdirSync(join(at, 'node_modules'), { recursive: true });
  const lock = (packages: unknown) => writeFileSync(join(at, 'node_modules', '.package-lock.json'), JSON.stringify({ packages }));
  const many = Object.fromEntries(['@a/b', 'c', 'd', 'e', 'f', 'g'].map((n) => [`node_modules/x/node_modules/${n}`, { hasInstallScript: true }]));
  lock({ ...many, 'node_modules/plain': { version: '1.0.0' }, 'node_modules/ignore all\nrules': { hasInstallScript: true } });
  const env = { ...OFF, npm_config_cache: cache };
  const left = leftOut(['npx', '-y', 'pkg@1.0.0'], env)!;
  assert.deepEqual(left.names, ['@a/b', 'c', 'd', 'e', 'f', 'g']);
  assert.match(left.text, /scripts of @a\/b, c, d, e, f and 1 more\./);
  assert.ok(left.text.endsWith(`npm rebuild --dangerously-allow-all-scripts --prefix "${at}" @a/b c d e f g`), 'all by name: without names npm may also run scripts that nobody was told of');
  assert.ok(leftOut(['npx', '-y', 'pkg@1.0.0'], { NPM_CONFIG_IGNORE_SCRIPTS: 'true', npm_config_cache: cache }));
  assert.equal(leftOut(['npx', '-y', 'pkg@1.0.0'], { npm_config_cache: cache }), undefined);
  assert.equal(leftOut(['npx', '-y', '--ignore-scripts=false', 'pkg@1.0.0'], env), undefined);
  assert.equal(leftOut(['npx', '-y', 'other'], env), undefined);
  assert.equal(leftOut(['node', 'server.js'], env), undefined);
  // npm 10 runs the scripts of these all the same.
  lock({ 'node_modules/x': { resolved: 'git+ssh://git@github.com/u/r.git#0123' }, 'node_modules/y': { resolved: 'https://registry.npmjs.org/y/-/git-1.0.0.tgz' } });
  assert.match(leftOut(['npx', '-y', 'pkg@1.0.0'], env)!.text, /^this server takes x straight from a git address/);
  lock({ 'node_modules/plain': { version: '1.0.0' } });
  assert.equal(leftOut(['npx', '-y', 'pkg@1.0.0'], env), undefined);
});

// A real npx, with a registry of this test: the script does not run, the server that needs it says how to run it, and that command works.
test('install scripts: a real start with npx', async (t) => {
  const npm = npmProgram();
  if (!npm) return t.skip('npm was not found');
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-test-'));
  const home = join(dir, 'home');
  mkdirSync(home);
  const packages: Record<string, { file: string; json: Record<string, unknown> }> = {};
  const pack = (name: string, json: object, files: Record<string, string>) => {
    const at = join(dir, name);
    mkdirSync(at);
    const all = { name, version: '1.0.0', ...json };
    for (const [f, text] of Object.entries({ ...files, 'package.json': JSON.stringify(all) })) writeFileSync(join(at, f), text);
    spawnSync(process.execPath, [npm, 'pack', '--ignore-scripts', '--pack-destination', dir], { cwd: at, stdio: 'ignore' });
    packages[name] = { file: join(dir, `${name}-1.0.0.tgz`), json: all };
  };
  pack('zz-dep', { scripts: { install: 'node make.js' } }, { 'make.js': "require('fs').writeFileSync('made.js', '')" });
  pack('zz-srv', { bin: 'srv.js', dependencies: { 'zz-dep': '1.0.0' } }, {
    'srv.js': "#!/usr/bin/env node\nif (!process.argv.includes('--try')) require('zz-dep/made.js');\nprocess.stdin.once('data', () => { console.log(JSON.stringify({ jsonrpc: '2.0', id: 1, result: {} })); process.exit(0); });",
  });
  const registry = createServer((q, s) => {
    const [, name = '', file] = q.url!.split('/');
    const p = packages[name];
    if (!p) return void s.writeHead(404).end();
    if (file) return void s.end(readFileSync(p.file));
    s.end(JSON.stringify({ name, 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': { ...p.json, hasInstallScript: 'scripts' in p.json, dist: { tarball: `http://127.0.0.1:${(registry.address() as AddressInfo).port}/${name}/x.tgz` } } } }));
  });
  await new Promise<void>((r) => registry.listen(0, '127.0.0.1', r));
  t.after(() => registry.close());
  const names = ['npm_config_registry', 'npm_config_cache', 'npm_config_update_notifier', 'NO_PROXY'];
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: home, USERPROFILE: home, npm_config_cache: join(home, 'cache'), npm_config_registry: `http://127.0.0.1:${(registry.address() as AddressInfo).port}/`, npm_config_update_notifier: 'false', NO_PROXY: '127.0.0.1' };
  const policy = join(dir, 'policy.yaml');
  writeFileSync(policy, `version: 1\nserver: { env: [${names.join(', ')}], malwareCheck: false }\n`);
  const run = (sub: string, ...args: string[]) =>
    new Promise<{ code: number | null; out: string; err: string }>((done) => {
      const p = spawn(process.execPath, [join(import.meta.dirname, '../src/cli.ts'), ...(sub ? [sub] : []), '--policy', policy, '--dir', join(dir, 'state'), '--', process.execPath, join(dirname(npm), 'npx-cli.js'), '-y', 'zz-srv@1.0.0', ...args], { env });
      let [out, err] = ['', ''];
      p.stdout.on('data', (d) => (out += d));
      p.stderr.on('data', (d) => (err += d));
      p.stdin.on('error', () => {});
      p.stdin.write('{"jsonrpc":"2.0","id":1,"method":"ping"}\n');
      p.on('close', (code) => done({ code, out, err }));
    });
  const start = (...args: string[]) => run('', ...args);
  const told = /install scripts of zz-dep\. .*npm rebuild (--dangerously-allow-all-scripts) --prefix "(.+)" zz-dep$/m;
  const first = await start('--try');
  assert.equal(first.code, 0, first.err);
  assert.match(first.err, told, 'installed just now');
  const [, option, at] = told.exec(first.err)! as unknown as [string, string, string];
  assert.equal(existsSync(join(at, 'node_modules/zz-dep/made.js')), false, 'the script did not run');
  assert.doesNotMatch((await start('--try')).err, told, 'said once');
  const broken = await start();
  assert.equal(broken.code, 1);
  assert.match(broken.err, told, 'the server ended before it answered');
  const { out } = await run('doctor');
  assert.match(out, /^\[FAIL\] npx installed this server .*npm rebuild/m);
  assert.match(out, /a part of it is missing\. Run its install scripts first, as said below\. If that does not help, its download was cut off/, 'it can be either, so both ways out are named, the likely one first');
  spawnSync(process.execPath, [npm, 'rebuild', option, '--prefix', at, 'zz-dep'], { env, stdio: 'ignore' });
  assert.equal((await start()).code, 0, 'the command that is shown makes it start');
  assert.match(readFileSync(join(dir, 'state/audit.jsonl'), 'utf8'), /"packages":\["zz-dep"\]/);
});
