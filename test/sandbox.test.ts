// The live tests need bubblewrap (Linux) or sandbox-exec (macOS). CI sets VANTGATE_TEST_SANDBOX, which
// makes a missing one a failure instead of a skip.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { plantDecoys } from '../src/decoy.ts';
import { parsePolicy } from '../src/policy.ts';
import { hiddenArguments, hidesPath, mountedAt, sandboxed, which } from '../src/sandbox.ts';
import { planWindows, quoteArg } from '../src/winbox.ts';

test('sandbox: policy', () => {
  assert.equal(parsePolicy('default: deny').server.sandbox, undefined);
  assert.equal(parsePolicy('server: { sandbox: false }').server.sandbox, undefined);
  assert.deepEqual(parsePolicy('server: { sandbox: true }').server.sandbox, { read: [], write: [], network: false });
  assert.deepEqual(parsePolicy('server: { sandbox: { read: [/a], write: [/b], network: true } }').server.sandbox, { read: ['/a'], write: ['/b'], network: true });
  assert.throws(() => parsePolicy('server: { sandbox: { read: [a] } }'), /absolute/);
  assert.throws(() => parsePolicy('server: { sandbox: { net: true } }'), /net/);
});

test('sandbox: no quiet fallback', () => {
  const host = { platform: 'aix' as const, home: homedir(), cwd: homedir(), own: [], privateHome: join(tmpdir(), 'vantgate-none') };
  const start = { command: 'node', args: [], env: { PATH: '' } };
  assert.throws(() => sandboxed({ read: [], write: [], network: false }, start, host), /Linux, macOS and Windows only/);
  assert.throws(() => sandboxed({ read: ['/no/such/folder'], write: [], network: false }, start, { ...host, platform: 'linux' }), /does not exist/);
  if (process.platform !== 'darwin') assert.throws(() => sandboxed({ read: [], write: [], network: false }, start, { ...host, platform: 'linux' }), /bubblewrap/);
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-sandbox-'));
  assert.deepEqual(hiddenArguments({ read: [], write: [], network: false }, ['--x', dir], tmpdir()), [dir]);
  assert.deepEqual(hiddenArguments({ read: [dir], write: [], network: false }, [dir], tmpdir()), []);
});

test('sandbox (Linux): a home or state folder that is a link is hidden where it really is', { skip: process.platform === 'win32' && 'POSIX paths' }, () => {
  const base = realpathSync.native(mkdtempSync(join(tmpdir(), 'vantgate-links-')));
  const at = (p: string) => join(base, p);
  for (const d of ['disk/me/work/state', 'state', 'bin']) mkdirSync(at(d), { recursive: true });
  symlinkSync(at('disk/me'), at('home'));
  symlinkSync(at('state'), at('named'));
  writeFileSync(at('bin/bwrap'), '');
  const args = (own: string, read: string[]) => sandboxed({ read, write: [], network: false }, { command: 'node', args: [], env: { PATH: at('bin') } }, { platform: 'linux', home: at('home'), cwd: '/', own: [own], privateHome: at('private') }).args.join(' ');
  const hides = (text: string, p: string) => text.includes(`--tmpfs ${p} `);
  try {
    assert.ok(hides(args(at('named'), []), at('disk/me')));
    assert.ok(hides(args(at('named'), [base]), at('state')));
    // Shown again by a folder that is named through a link: hidden there, whichever name it has itself.
    symlinkSync(at('disk/me/work'), at('w'));
    // Outside /tmp (macOS) the link is still there, and the folder is shown and hidden by its real name.
    for (const own of [at('disk/me/work/state'), at('w/state')]) assert.ok(['w', 'disk/me/work'].some((d) => args(own, [at('w')]).includes(` ${at(d)} --tmpfs ${at(d)}/state `)), own);
    // A program in the real home folder is still shown.
    writeFileSync(at('disk/me/work/node'), '');
    assert.match(sandboxed({ read: [], write: [], network: false }, { command: at('disk/me/work/node'), args: [], env: { PATH: at('bin') } }, { platform: 'linux', home: at('home'), cwd: '/', own: [], privateHome: at('private') }).args.join(' '), /--ro-bind (\S+\/disk\/me\/work) \1 /);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
  // Whoever may talk to LXD or Incus is root; their sockets are not in /run.
  for (const p of ['/var/snap/lxd/common/lxd/unix.socket', '/var/lib/incus/unix.socket']) assert.ok(hidesPath(p, '/home/me', 'linux'));
});

test('sandbox: a link that the server may have put in a folder it writes in shows it nothing', { skip: process.platform === 'win32' && 'POSIX paths' }, () => {
  const base = realpathSync.native(mkdtempSync(join(tmpdir(), 'vantgate-swap-')));
  const at = (p: string) => join(base, p);
  for (const d of ['home/.ssh', 'proj/a/data', 'proj/node_modules/.bin', 'other/lib', 'bin']) mkdirSync(at(d), { recursive: true });
  for (const f of ['bin/bwrap', 'bin/tool']) writeFileSync(at(f), '');
  const start = (read: string[], path = '') => sandboxed({ read, write: [at('proj')], network: false }, { command: 'tool', args: [], env: { PATH: `${path}:${at('bin')}` } }, { platform: 'linux', home: base, cwd: '/', own: [], privateHome: at('private') }).args.join(' ');
  try {
    symlinkSync(at('proj/a/data'), at('named'));
    symlinkSync(at('proj/a/data'), at('proj/inner'));
    for (const p of ['proj/a/data', 'named', 'proj/inner']) assert.match(start([at(p)]), new RegExp(`--ro-bind ${at(p)} `));
    assert.match(start([], at('proj/node_modules/.bin')), /--ro-bind \S+\/\.bin /);
    // It could rename a folder above our own files and leave a policy of its own for the next start.
    assert.throws(() => sandboxed({ read: [], write: [at('proj')], network: false }, { command: 'tool', args: [], env: { PATH: at('bin') } }, { platform: 'linux', home: base, cwd: '/', own: [at('named')], privateHome: at('private') }), /keeps its own settings/);
    // What a server did in its last run: the folder above is its own to rename.
    rmSync(at('proj/a'), { recursive: true });
    mkdirSync(at('proj/a'));
    symlinkSync('../../home', at('proj/a/data'));
    rmSync(at('proj/node_modules/.bin'), { recursive: true });
    symlinkSync('../../home/.ssh', at('proj/node_modules/.bin'));
    for (const p of ['proj/a/data', 'named', 'proj/inner']) assert.throws(() => start([at(p)]), /out of the folders the server may write in/, p);
    assert.ok(!/\.bin|\.ssh/.test(start([], at('proj/node_modules/.bin'))));
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test('sandbox (Linux): a home folder is found under every name its disk is mounted by', { skip: process.platform === 'win32' && 'POSIX paths' }, () => {
  const info = `21 1 8:1 / / rw - ext4 /dev/a rw
30 21 8:2 / /disk rw - ext4 /dev/b rw
31 21 8:2 /home /home rw - ext4 /dev/b rw
32 21 8:2 /home/me/www /srv/www rw - ext4 /dev/b rw
33 21 8:3 /home /other rw - ext4 /dev/c rw
34 21 8:2 /home /my\\040disk rw - ext4 /dev/b rw
`;
  assert.deepEqual(mountedAt('/home/me', info), ['/disk/home/me', '/my disk/me']);
  assert.deepEqual(mountedAt('/root', info), []);
  // Fedora Silverblue: /home is a link to var/home, and /sysroot shows the same disk.
  assert.deepEqual(mountedAt('/var/home/me', '1 0 0:5 /root/ostree/deploy/f/deploy/x / rw - btrfs d rw\n2 1 0:5 /root/ostree/deploy/f/var /var rw - btrfs d rw\n3 1 0:5 /root /sysroot ro - btrfs d rw\n'), ['/sysroot/ostree/deploy/f/var/home/me']);
});

test('sandbox: decoy keys are not written through links that the server left in its home folder', { skip: process.platform === 'win32' && 'links need a permission' }, () => {
  const base = mkdtempSync(join(tmpdir(), 'vantgate-decoy-'));
  try {
    const at = (p: string) => join(base, p);
    for (const d of ['home', 'mine']) mkdirSync(at(d));
    symlinkSync(at('mine/new'), at('home/.npmrc'));
    symlinkSync(at('mine'), at('home/.aws'));
    symlinkSync('/dev/zero', at('home/.config'));
    plantDecoys(at('home'));
    assert.deepEqual(readdirSync(at('mine')), []);
    const [npm, aws] = ['.npmrc', '.aws/credentials'].map((f) => readFileSync(at(`home/${f}`), 'utf8'));
    assert.match(npm!, /_authToken=npm_/);
    assert.match(aws!, /AKIA/);
    plantDecoys(at('home'));
    assert.equal(readFileSync(at('home/.npmrc'), 'utf8'), npm, 'the same ones at every start');
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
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
    rmSync(base, { recursive: true, force: true, maxRetries: 5 });
    rmSync(outside, { recursive: true, force: true });
  }
});

// Windows: an AppContainer, which every Windows 10 and 11 has without any setup.
const WIN_PROBE = `
const fs = require('fs'), net = require('net'), os = require('os'), { spawnSync } = require('child_process');
const s = JSON.parse(process.argv[2]);
const can = (f) => { try { f(); return true; } catch { return false; } };
const connect = (o) => new Promise((ok) => { const c = net.connect(o, () => { c.destroy(); ok(true); }); c.on('error', () => ok(false)); setTimeout(() => (c.destroy(), ok(false)), 4000).unref(); });
require('readline').createInterface({ input: process.stdin }).on('line', async (l) => {
  const m = JSON.parse(l);
  if (m.method !== 'ping') return;
  const r = {};
  for (const [k, p] of Object.entries(s.read)) r['read ' + k] = can(() => fs.readFileSync(p));
  for (const [k, p] of Object.entries(s.write)) r['write ' + k] = can(() => fs.writeFileSync(p, 'x'));
  r['child reads home'] = spawnSync(process.env.ComSpec, ['/c', 'type', s.read.home], { stdio: 'ignore' }).status === 0;
  r['own home'] = can(() => fs.writeFileSync(os.homedir() + '/kept.txt', 'x'));
  r['temp'] = can(() => fs.mkdtempSync(os.tmpdir() + '/t-'));
  r['realpath'] = can(() => fs.realpathSync(s.read.work));
  r['localhost'] = await connect({ host: '127.0.0.1', port: s.port });
  r['pipe'] = await connect({ path: s.pipe });
  r['internet'] = await connect({ host: '1.1.1.1', port: 443 });
  try { fs.writeFileSync(s.pid, String(process.pid)); } catch {}
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: r }) + '\\n');
});`;

test('sandbox (Windows): the command line and the plan', { skip: process.platform !== 'win32' && 'Windows paths' }, () => {
  assert.deepEqual(['a', 'a b', '', 'a"b', 'C:\\x y\\', 'a\\"b'].map(quoteArg), ['a', '"a b"', '""', '"a\\"b"', '"C:\\x y\\\\"', '"a\\\\\\"b"']);
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-plan-'));
  const [rw, ro, state] = ['rw', 'rw2', 'state'].map((d) => (mkdirSync(join(dir, d)), join(dir, d))) as [string, string, string];
  const base = { network: false, command: process.execPath, args: ['server.js', 'a b'], env: { PATH: '', NODE_OPTIONS: '--x' }, cwd: rw, privateHome: join(dir, 'home'), own: [state, join(dir, 'gone')], programs: [] };
  const plan = planWindows({ ...base, read: [dir], write: [rw] });
  assert.equal(plan.line, `${quoteArg(process.execPath)} server.js "a b"`);
  assert.deepEqual(plan.shut, [state], 'vantgate\'s own folder is kept out of a granted one');
  assert.equal(plan.cwd, rw);
  assert.match(plan.env.NODE_OPTIONS!, /^--x --preserve-symlinks --preserve-symlinks-main --require "[^\\]+realpath.cjs"$/);
  assert.deepEqual(plan.grant.map((g) => g.rights), ['RX', 'M', 'M']);
  assert.throws(() => planWindows({ ...base, read: [join(rw, '..', 'rw', 'x')], write: [rw] }), /cannot lie inside/);
  assert.throws(() => planWindows({ ...base, read: [], write: [], command: 'no-such-program' }), /was not found/);
  assert.equal(planWindows({ ...base, read: [ro], write: [] }).cwd, base.privateHome, 'a folder it cannot see is not where it starts');
});

test('sandbox (Windows): what a server in it can reach', { skip: process.platform !== 'win32' && 'Windows only' }, async () => {
  const base = mkdtempSync(join(homedir(), '.vantgate-sandbox-test-'));
  const [work, out, app] = ['work', 'out', 'app'].map((d) => (mkdirSync(join(base, d)), join(base, d))) as [string, string, string];
  const outside = mkdtempSync(join(tmpdir(), 'vantgate-outside-'));
  const state = join(work, 'state');
  mkdirSync(state);
  mkdirSync(join(out, 'fixed'));
  for (const f of [join(base, 'secret'), join(work, 'a'), join(out, 'a'), join(outside, 'a'), join(state, 'secrets.env'), join(out, 'fixed', 'a')]) writeFileSync(f, 'text');
  writeFileSync(join(app, 'probe.cjs'), WIN_PROBE);
  const tcp = createServer((c) => c.end()).listen(0, '127.0.0.1');
  const pipe = `\\\\.\\pipe\\vantgate-test-${process.pid}`;
  const named = createServer((c) => c.end()).listen(pipe);
  await Promise.all([tcp, named].map((s) => new Promise((ok) => (s.listening ? ok(0) : s.once('listening', ok)))));
  const spec = {
    read: { home: join(base, 'secret'), work: join(work, 'a'), out: join(out, 'a'), outside: join(outside, 'a'), state: join(state, 'secrets.env'), policy: join(work, 'policy.yaml') },
    write: { home: join(base, 'new'), work: join(work, 'new'), out: join(out, 'new'), outside: join(outside, 'new'), state: join(state, 'new'), system: join(process.env.SystemRoot!, 'vantgate-test') },
    port: (tcp.address() as { port: number }).port,
    pipe,
    pid: join(out, 'pid'),
  };
  const start = (network: boolean) => {
    writeFileSync(join(work, 'policy.yaml'), JSON.stringify({ server: { sandbox: { read: [work, app], write: [out], network } } }));
    return spawn(process.execPath, [fileURLToPath(new URL('../src/cli.ts', import.meta.url)), '--policy', join(work, 'policy.yaml'), '--dir', state, '--', process.execPath, join(app, 'probe.cjs'), JSON.stringify(spec)], { cwd: homedir() });
  };
  const ask = (network: boolean) =>
    new Promise<Record<string, boolean>>((ok, no) => {
      const p = start(network);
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
      // On GitHub's Windows machines one start takes about 20 s (here 2 s), and once it took more than 60.
      setTimeout(() => (p.kill(), no(new Error(`no answer in 120 s: ${err}`))), 120_000).unref();
      p.stdin.write('{"jsonrpc":"2.0","id":1,"method":"ping"}\n');
    });
  try {
    const want = {
      'read home': false, 'read work': true, 'read out': true, 'read outside': false, 'read state': false, 'read policy': false,
      'write home': false, 'write work': false, 'write out': true, 'write outside': false, 'write state': false, 'write system': false,
      'child reads home': false, 'own home': true, temp: true, realpath: true, localhost: false, pipe: false, internet: false,
    };
    const judged = (r: Record<string, boolean>) => ({ ...r, ...Object.fromEntries(Object.entries(spec.write).map(([k, p]) => [`write ${k}`, existsSync(p)])) });
    assert.deepEqual(judged(await ask(false)), want);
    rmSync(join(out, 'new'));
    // Even with the network, programs on this computer stay out of reach.
    assert.deepEqual(judged(await ask(true)), { ...want, internet: true });
    await new Promise((ok) => setTimeout(ok, 1000));
    const pid = Number(readFileSync(spec.pid, 'utf8'));
    assert.throws(() => process.kill(pid, 0), 'the server ends with vantgate, also when vantgate is ended from outside');
    writeFileSync(join(work, 'policy.yaml'), JSON.stringify({ server: { sandbox: { read: [app], write: [], network: false } } }));
    // The folders taken out of the policy are taken back.
    rmSync(join(out, 'new'), { force: true });
    const again = await new Promise<Record<string, boolean>>((ok, no) => {
      const p = spawn(process.execPath, [fileURLToPath(new URL('../src/cli.ts', import.meta.url)), '--policy', join(work, 'policy.yaml'), '--dir', state, '--', process.execPath, join(app, 'probe.cjs'), JSON.stringify({ ...spec, pid: join(app, 'pid') })], { cwd: homedir() });
      let text = '';
      p.stdout.on('data', (d) => ((text += d), text.includes('\n') && (ok(JSON.parse(text).result), p.kill())));
      p.on('exit', (code) => no(new Error(`exit ${code}`)));
      p.stdin.write('{"jsonrpc":"2.0","id":1,"method":"ping"}\n');
    }).catch(() => ({}) as Record<string, boolean>);
    assert.equal(judged(again)['write out'], false);
    assert.equal(again['read work'], false);
  } finally {
    tcp.close();
    named.close();
    // shortcut: on GitHub's Windows machines the sandbox home folder was sometimes still busy after every check above
    // passed (the server's end is asserted earlier); the folder is left there then. Find the holder if it shows up locally.
    try {
      rmSync(base, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EBUSY') throw e;
    }
    rmSync(outside, { recursive: true, force: true });
  }
});
