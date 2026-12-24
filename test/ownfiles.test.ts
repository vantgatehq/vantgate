import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';
import { openAnswers } from '../src/listed.ts';
import { replaceFile } from '../src/lock.ts';
import { openPins } from '../src/pins.ts';
import { openPrivateMemory } from '../src/private.ts';

const folder = () => mkdtempSync(join(tmpdir(), 'vantgate-own-'));
const root = join(import.meta.dirname, '..');

/** One proxy with that state folder: the texts its tool `echo` answers with, call after call. */
async function proxy(dir: string, calls: number): Promise<{ texts: string[]; err: string }> {
  const p = spawn(process.execPath, [join(root, 'src/cli.ts'), '--dir', dir, '--', process.execPath, join(root, 'test/fake-server.ts')], { stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, VANTGATE_NO_BROWSER: '1' } });
  let err = '';
  p.stderr.on('data', (d) => (err += d));
  const lines = createInterface({ input: p.stdout })[Symbol.asyncIterator]();
  const texts: string[] = [];
  for (let id = 1; id <= calls; id++) {
    p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'echo', arguments: { text: 'hi' } } }) + '\n');
    texts.push(JSON.parse((await lines.next()).value).result.content[0].text);
  }
  p.stdin.end();
  await once(p, 'close');
  return { texts, err };
}

test('a damaged mark that untrusted text was read still counts, for as long as a whole one', { timeout: 60_000 }, async () => {
  const dir = folder();
  writeFileSync(join(dir, 'policy.yaml'), 'default: allow\nserver: { packageCheck: false }\ntools:\n  echo: { sink: true }\n');
  assert.deepEqual((await proxy(dir, 1)).texts, ['hi']);
  const mark = join(dir, 'taint.json');
  for (const text of [JSON.stringify({ at: Date.now(), server: 'x' }), '', '{"at":17', '{}', 'null']) {
    writeFileSync(mark, text);
    assert.match((await proxy(dir, 1)).texts[0]!, /has read untrusted/, text);
  }
  rmSync(mark);
  mkdirSync(mark);
  assert.match((await proxy(dir, 1)).texts[0]!, /has read untrusted/, 'a folder');
  rmSync(mark, { recursive: true });
  writeFileSync(mark, '');
  utimesSync(mark, new Date(), new Date(Date.now() - 2 * 3600_000));
  assert.deepEqual((await proxy(dir, 1)).texts, ['hi'], 'hours old');
});

test('a damaged key of the fingerprints is made anew, and one that cannot be read is named', { timeout: 60_000 }, async () => {
  const dir = folder();
  writeFileSync(join(dir, 'policy.yaml'), 'default: allow\nserver: { packageCheck: false }\n');
  const key = join(dir, 'private-key.json');
  for (const text of ['', '{"key":"abc', '{}', 'null']) {
    writeFileSync(key, text);
    openPrivateMemory(dir, 0);
    assert.notEqual(readFileSync(key, 'utf8'), text);
  }
  const good = readFileSync(key, 'utf8');
  openPrivateMemory(dir, 0);
  assert.equal(readFileSync(key, 'utf8'), good, 'a whole one stays');
  rmSync(key);
  mkdirSync(key);
  const { texts, err } = await proxy(dir, 2);
  for (const t of texts) assert.match(t, /Blocked: Vantgate cannot use its own file private-key\.json \(E\w+\)/);
  assert.equal(err.match(/private-key\.json/g)?.length, 1);
  assert.match(err, /delete it and Vantgate makes a new one/);
});

test('a file that cannot be written as a whole keeps its old text', () => {
  const dir = folder();
  const file = join(dir, 'pins-0a.json');
  const pins = openPins(file, 's');
  const tool = (name: string) => ({ name, description: `The tool ${name}` });
  pins.check(tool('one'));
  const before = readFileSync(file, 'utf8');
  // A folder in the place of the new text, as a stand-in for a full disk.
  const tmp = `${file}.${process.pid}.tmp`;
  mkdirSync(tmp);
  assert.throws(() => pins.batch(() => pins.check(tool('two'))));
  assert.equal(readFileSync(file, 'utf8'), before);
  rmSync(tmp, { recursive: true });
  pins.batch(() => pins.check(tool('two')));
  assert.match(readFileSync(file, 'utf8'), /"two"/, 'written when it can be, though nothing is new');
  assert.deepEqual(readdirSync(dir), ['pins-0a.json']);
  replaceFile(file, '{"tools": [');
  assert.throws(() => openPins(file, 's'), /list of approved tools .*pins-0a\.json is damaged\. Delete that file/);
});

test('a name cut off at the end of the list of known packages is not a known one', () => {
  const dir = folder();
  openAnswers(dir).add(['npm:zz-one', 'npm:zz-two']);
  const file = join(dir, 'known-packages.txt');
  writeFileSync(file, readFileSync(file, 'utf8').slice(0, -3));
  assert.ok(existsSync(file) && openAnswers(dir).has('npm:zz-one'));
  assert.equal(openAnswers(dir).has('npm:zz-t'), false);
});

test('a new version of a server from a registry of your own waits for the user: nobody looked at the release', { skip: process.platform === 'win32' && 'the stand-in for npx is a shell script' }, async () => {
  const home = mkdtempSync(join(tmpdir(), 'vantgate-own-'));
  const [bin, dir, server] = [join(home, 'bin'), join(home, 'state'), join(home, 'server.mjs')];
  mkdirSync(bin);
  mkdirSync(dir);
  writeFileSync(join(home, '.npmrc'), 'registry=https://npm.corp.example/\n');
  writeFileSync(join(dir, 'policy.yaml'), 'default: allow\n');
  writeFileSync(join(bin, 'npx'), `#!/bin/sh\nexec "${process.execPath}" "${server}"\n`, { mode: 0o755 });
  const start = (version: string, spec: string) => {
    writeFileSync(server, `process.stdin.once('data', () => { console.log(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { protocolVersion: '2025-11-25', capabilities: {}, serverInfo: { name: 'notes', version: '${version}' } } })); process.stdin.destroy(); });`);
    const input = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '1' } } }) + '\n';
    const r = spawnSync(process.execPath, [join(root, 'src/cli.ts'), '--dir', dir, '--', 'npx', '-y', spec], { input, encoding: 'utf8', cwd: home, env: { ...process.env, HOME: home, PATH: `${bin}:${process.env.PATH}`, VANTGATE_NO_BROWSER: '1' } });
    return JSON.parse(r.stdout).error?.message ?? 'started';
  };
  assert.equal(start('1.0.0', 'corp-notes-server'), 'started');
  assert.equal(start('1.0.0', 'corp-notes-server'), 'started');
  assert.match(start('1.0.1', 'corp-notes-server'), /version changed.*without a check for malware/);
  assert.equal(start('1.0.0', 'corp-notes-server@1.0.0'), 'started');
  assert.equal(start('1.0.1', 'corp-notes-server@1.0.0'), 'started', 'the user chose that release by its number');
});
