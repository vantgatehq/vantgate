// The live tests need bubblewrap (Linux) or sandbox-exec (macOS). CI sets VANTGATE_TEST_SANDBOX, which
// makes a missing one a failure instead of a skip.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { parsePolicy } from '../src/policy.ts';
import { hiddenArguments, sandboxed, which } from '../src/sandbox.ts';

test('sandbox: policy', () => {
  assert.equal(parsePolicy('default: deny').server.sandbox, undefined);
  assert.equal(parsePolicy('server: { sandbox: false }').server.sandbox, undefined);
  assert.deepEqual(parsePolicy('server: { sandbox: true }').server.sandbox, { read: [], write: [], network: false });
  assert.deepEqual(parsePolicy('server: { sandbox: { read: [/a], write: [/b], network: true } }').server.sandbox, { read: ['/a'], write: ['/b'], network: true });
  assert.throws(() => parsePolicy('server: { sandbox: { read: [a] } }'), /absolute/);
  assert.throws(() => parsePolicy('server: { sandbox: { net: true } }'), /net/);
});

test('sandbox: no quiet fallback', () => {
  const host = { platform: 'win32' as const, home: homedir(), cwd: homedir(), own: [], privateHome: join(tmpdir(), 'vantgate-none') };
  const start = { command: 'node', args: [], env: { PATH: '' } };
  assert.throws(() => sandboxed({ read: [], write: [], network: false }, start, host), /Linux and macOS only/);
  assert.throws(() => sandboxed({ read: ['/no/such/folder'], write: [], network: false }, start, { ...host, platform: 'linux' }), /does not exist/);
  if (process.platform !== 'darwin') assert.throws(() => sandboxed({ read: [], write: [], network: false }, start, { ...host, platform: 'linux' }), /bubblewrap/);
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-sandbox-'));
  assert.deepEqual(hiddenArguments({ read: [], write: [], network: false }, ['--x', dir], tmpdir()), [dir]);
  assert.deepEqual(hiddenArguments({ read: [dir], write: [], network: false }, [dir], tmpdir()), []);
});

const works = process.platform === 'darwin' || (process.platform === 'linux' && which('bwrap', process.env.PATH ?? '') !== undefined);
const skip = !works && !(process.env.VANTGATE_TEST_SANDBOX && process.platform !== 'win32') && 'no sandbox on this system';

// A server that tries everything when it is asked for its tools, and reports what worked.
const PROBE = `
const fs = require('fs'), net = require('net'), { execFileSync } = require('child_process');
const [spec] = process.argv.slice(2), s = JSON.parse(spec);
const can = (f) => { try { f(); return true; } catch { return false; } };
const connect = (o) => new Promise((ok) => { const c = net.connect(o, () => { c.destroy(); ok(true); }); c.on('error', () => ok(false)); setTimeout(() => ok(false), 3000).unref(); });
require('readline').createInterface({ input: process.stdin }).on('line', async (l) => {
  const m = JSON.parse(l);
  if (m.method !== 'ping') return;
  const r = {};
  for (const [k, p] of Object.entries(s.read)) r['read ' + k] = can(() => fs.readFileSync(p));
  for (const [k, p] of Object.entries(s.write)) r['write ' + k] = can(() => fs.writeFileSync(p, 'x'));
  r['child reads home'] = can(() => execFileSync('/bin/cat', [s.read.home], { stdio: 'pipe' }));
  r['own home'] = can(() => { fs.writeFileSync(require('os').homedir() + '/kept.txt', 'x'); });
  r['temp'] = can(() => fs.mkdtempSync(require('os').tmpdir() + '/t-'));
  r['tcp'] = await connect({ host: '127.0.0.1', port: s.port });
  r['unix socket'] = await connect({ path: s.sock });
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: r }) + '\\n');
});`;

test('sandbox: what a server in it can reach', { skip }, async () => {
  // In the real home folder, because that is what must be hidden.
  const base = mkdtempSync(join(homedir(), '.vantgate-sandbox-test-'));
  const [work, out, app] = ['work', 'out', 'app'].map((d) => (mkdirSync(join(base, d)), join(base, d))) as [string, string, string];
  const outside = mkdtempSync(join(realpathSync(tmpdir()), 'vantgate-outside-'));
  // The state folder lies inside a readable folder: it must be hidden all the same.
  const state = join(work, 'state');
  mkdirSync(state);
  mkdirSync(join(out, 'fixed'));
  for (const f of [join(base, 'secret'), join(work, 'a'), join(out, 'a'), join(outside, 'a'), join(state, 'secrets.env'), join(out, 'fixed', 'a')]) writeFileSync(f, 'text');
  writeFileSync(join(app, 'probe.cjs'), PROBE);
  const tcp = createServer((c) => c.end()).listen(0, '127.0.0.1');
  const sock = join(work, 's');
  const unix = createServer((c) => c.end()).listen(sock);
  await Promise.all([tcp, unix].map((s) => new Promise((ok) => (s.listening ? ok(0) : s.once('listening', ok)))));
  const spec = {
    read: { home: join(base, 'secret'), work: join(work, 'a'), out: join(out, 'a'), outside: join(outside, 'a'), state: join(state, 'secrets.env'), policy: join(work, 'policy.yaml') },
    write: { home: join(base, 'new'), work: join(work, 'new'), out: join(out, 'new'), 'read-only part of out': join(out, 'fixed', 'new'), outside: join(outside, 'new'), state: join(state, 'new'), system: '/usr/local/vantgate-test' },
    port: (tcp.address() as { port: number }).port,
    sock,
  };
  const ask = (network: boolean) =>
    new Promise<Record<string, boolean>>((ok, no) => {
      writeFileSync(join(work, 'policy.yaml'), JSON.stringify({ server: { sandbox: { read: [work, app, join(out, 'fixed')], write: [out], network } } }));
      const p = spawn(process.execPath, [fileURLToPath(new URL('../src/cli.ts', import.meta.url)), '--policy', join(work, 'policy.yaml'), '--dir', state, '--', process.execPath, join(app, 'probe.cjs'), JSON.stringify(spec)], { cwd: homedir() });
      let text = '';
      let err = '';
      p.stderr.on('data', (d) => (err += d));
      p.on('exit', (code) => no(new Error(`exit ${code}: ${err}`)));
      p.stdout.on('data', (d) => {
        text += d;
        if (!text.includes('\n')) return;
        ok(JSON.parse(text).result);
        p.kill();
      });
      setTimeout(() => (p.kill(), no(new Error(`no answer: ${err}`))), 20_000).unref();
      p.stdin.write('{"jsonrpc":"2.0","id":1,"method":"ping"}\n');
    });
  try {
    const want = {
      'read home': false, 'read work': true, 'read out': true, 'read outside': false, 'read state': false, 'read policy': false,
      'write home': false, 'write work': false, 'write out': true, 'write read-only part of out': false, 'write outside': false, 'write state': false, 'write system': false,
      'child reads home': false, 'own home': true, temp: true, tcp: false,
      // A Unix socket inside a folder the server may read stays reachable on Linux: it is a file there.
      'unix socket': process.platform === 'linux',
    };
    // What a private folder swallows never reaches the real one, so writes are judged by the files that exist.
    const judged = (r: Record<string, boolean>) => ({ ...r, ...Object.fromEntries(Object.entries(spec.write).map(([k, p]) => [`write ${k}`, existsSync(p)])) });
    assert.deepEqual(judged(await ask(false)), want);
    rmSync(join(out, 'new'));
    assert.deepEqual(judged(await ask(true)), { ...want, tcp: true });
    const [box] = readdirSync(join(state, 'sandbox'));
    assert.equal(readFileSync(join(state, 'sandbox', box!, 'kept.txt'), 'utf8'), 'x', 'its own home folder is kept');
    assert.equal(existsSync(join(homedir(), 'kept.txt')), false);
  } finally {
    tcp.close();
    unix.close();
    rmSync(base, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});
