import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, chownSync, lchownSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { foreignState } from '../src/setup.ts';

const CLI = process.env.VANTGATE_CLI ?? join(import.meta.dirname, '..', 'src/cli.ts');
const skip = process.platform === 'win32' && 'Windows folders inherit the access rules of the profile';
const mode = (p: string) => statSync(p).mode & 0o7777;

function account() {
  const home = mkdtempSync(join(tmpdir(), 'vantgate-home-'));
  const run = (...a: string[]) => {
    const r = spawnSync(process.execPath, [CLI, ...a], { encoding: 'utf8', cwd: mkdtempSync(join(tmpdir(), 'vantgate-cwd-')), env: { ...process.env, HOME: home } });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  return { home, run };
}

test('a state folder that other accounts can open is closed before it is used', { skip }, () => {
  const { home, run } = account();
  const dir = join(home, 'state');
  for (const open of [0o777, 0o775, 0o755]) {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'policy.yaml'), 'default: deny\n');
    chmodSync(dir, open);
    const said = run('doctor', '--dir', dir).out;
    assert.match(said, open & 0o022 ? /could change the policy; run chmod 700/ : /can read .*run chmod 700/);
    assert.equal(mode(dir), open, 'doctor changes nothing');
    assert.equal(run('stop', '--dir', dir).code, 0);
    assert.equal(mode(dir), 0o700);
    assert.doesNotMatch(run('doctor', '--dir', dir).out, /chmod 700/);
    run('resume', '--dir', dir);
  }
  for (const f of ['audit.jsonl', 'audit.jsonl.head']) assert.equal(mode(join(dir, f)) & 0o077, 0, f);
});

test('a home folder used as the state folder stays readable, and nobody else can write in it', { skip }, () => {
  const { home, run } = account();
  chmodSync(home, 0o775);
  assert.equal(run('stop', '--dir', home).code, 0);
  assert.equal(mode(home), 0o755);
});

test('a state folder with something of another account in it is refused', { skip }, () => {
  const { home, run } = account();
  const dir = join(home, 'state');
  mkdirSync(dir);
  writeFileSync(join(dir, 'policy.yaml'), 'default: allow\n');
  const me = process.getuid!();
  assert.equal(foreignState(dir, me), undefined);
  if (me === 0) {
    // A folder prepared by root is fine for a user; a file planted by a third account is not.
    assert.equal(foreignState(dir, 1500), undefined);
    chownSync(join(dir, 'policy.yaml'), 1501, 1501);
    assert.match(foreignState(dir, 1500)!, /policy\.yaml belongs to another account/);
    assert.equal(run('stop', '--dir', dir).code, 0, 'a file of another account in a folder of root, such as a policy given to a container');
  } else assert.match(foreignState(dir, me + 1)!, /state belongs to another account/);
});

test('state: root does not roll back a list that another account can write', { skip: process.platform === 'win32' || process.getuid!() !== 0 }, () => {
  const make = () => {
    const dir = mkdtempSync(join(tmpdir(), 'vantgate-root-'));
    const [state, target] = [join(dir, 'state'), join(dir, 'target')];
    const session = join(state, 'changes', '2030-01-01T00-00-00-000Z-1');
    mkdirSync(session, { recursive: true, mode: 0o700 });
    writeFileSync(target, 'of root');
    writeFileSync(join(session, '0.bak'), 'other');
    writeFileSync(join(session, 'manifest.json'), JSON.stringify({ session: '2030-01-01T00-00-00-000Z-1', server: 's', started: '2030-01-01', entries: [{ path: target, before: 'file', copy: '0.bak', tool: 't', at: '2030' }] }));
    const run = (at = state) => spawnSync(process.execPath, [CLI, 'rollback', '--write'], { cwd: dir, env: { ...process.env, VANTGATE_HOME: at }, encoding: 'utf8' });
    return { dir, state, session, target, run };
  };
  type Made = ReturnType<typeof make>;
  const moved = (from: string, dir: string) => (renameSync(from, join(dir, 'away')), symlinkSync(join(dir, 'away'), from), join(dir, 'away'));
  const attacks: Record<string, (m: Made) => string | void> = {
    'the state folder': (m) => chownSync(m.state, 1501, 1501),
    'only the folder of the lists': (m) => chownSync(join(m.state, 'changes'), 1501, 1501),
    'only the session': (m) => chownSync(m.session, 1501, 1501),
    'only the list': (m) => chownSync(join(m.session, 'manifest.json'), 1501, 1501),
    'a list that names the folder of another session': (m) => {
      const own = join(m.state, 'changes', 'planted');
      mkdirSync(own);
      writeFileSync(join(own, 'manifest.json'), readFileSync(join(m.session, 'manifest.json'), 'utf8').replace('"started":"2030', '"started":"2031'));
      chownSync(own, 1501, 1501);
    },
    'only a copy': (m) => chownSync(join(m.session, '0.bak'), 1501, 1501),
    'a list anybody can write': (m) => [m.state, join(m.state, 'changes'), m.session].forEach((d) => chmodSync(d, 0o755)) ?? chmodSync(join(m.session, 'manifest.json'), 0o666),
    'a session folder anybody can write': (m) => [join(m.state, 'changes'), m.session].forEach((d) => chmodSync(d, 0o777)),
    'the folder of the lists is a link': (m) => chownSync(moved(join(m.state, 'changes'), m.dir), 1501, 1501),
    'a session is a link': (m) => chownSync(moved(m.session, m.dir), 1501, 1501),
    'the list is a link': (m) => chownSync(moved(join(m.session, 'manifest.json'), m.dir), 1501, 1501),
    'a copy is a link': (m) => chownSync(moved(join(m.session, '0.bak'), m.dir), 1501, 1501),
    'the folder above belongs to another account': (m) => chownSync(m.dir, 1501, 1501),
    'the state folder is a link of another account': (m) => (moved(m.state, m.dir), lchownSync(m.state, 1501, 1501)),
    'a link on the way to a folder of another account': (m) => {
      const theirs = join(m.dir, 'theirs');
      mkdirSync(theirs);
      symlinkSync(m.state, join(theirs, 'hop'));
      chownSync(theirs, 1501, 1501);
      symlinkSync(join(theirs, 'hop'), join(m.dir, 'in'));
      return join(m.dir, 'in');
    },
  };
  const through = Object.entries(attacks).filter(([, attack]) => {
    const m = make();
    const r = m.run(attack(m) || undefined);
    return !/(can be changed by|belongs to) another account/.test(r.stderr) || readFileSync(m.target, 'utf8') !== 'of root';
  });
  assert.deepEqual(through.map(([name]) => name), []);
  // root's own: a copy of a file that was open to all, and a state folder reached through a link of root.
  for (const own of [() => {}, (m: Made) => chmodSync(join(m.session, '0.bak'), 0o666), (m: Made) => void moved(m.state, m.dir)]) {
    const m = make();
    own(m);
    const r = m.run();
    assert.equal(r.status, 0, r.stderr);
    assert.equal(readFileSync(m.target, 'utf8'), 'other');
  }
});

test('state: root writes nothing in a folder that another account holds, and a proxy there follows no link out of it', { skip: process.platform === 'win32' || process.getuid!() !== 0 }, () => {
  const make = (uid = 1501) => {
    const dir = mkdtempSync(join(tmpdir(), 'vantgate-held-'));
    const [state, roots, project] = [join(dir, 'home', 'state'), join(dir, 'roots'), join(dir, 'project')];
    for (const d of [state, roots, project]) mkdirSync(d, { recursive: true, mode: 0o755 });
    writeFileSync(join(state, 'policy.yaml'), 'default: allow\n');
    writeFileSync(join(state, 'audit.jsonl'), '');
    writeFileSync(join(roots, 'file'), '');
    for (const p of [join(dir, 'home'), state, join(state, 'policy.yaml'), join(state, 'audit.jsonl')]) chownSync(p, uid, uid);
    const run = (a: string[], input = '') => {
      const r = spawnSync(process.execPath, [CLI, ...a], { cwd: project, env: { ...process.env, HOME: join(dir, 'home'), VANTGATE_HOME: state, VANTGATE_NO_BROWSER: '1' }, encoding: 'utf8', input, timeout: 20_000 });
      return { code: r.status, out: r.stdout + r.stderr };
    };
    return { dir, state, roots, project, run };
  };
  const WRITE = [['stop'], ['resume'], ['init'], ['ui', '--no-open'], ['learn', '--start'], ['learn', '--stop'], ['learn', '--write'], ['bugs'], ['bugs', 'share', 'on', '--endpoint', 'https://a.example/x'], ['bugs', 'send'], ['bug-report'], ['setup', '--write'], ['setup', '--undo', '--write'], ['rollback', '--write'], ['verify-log', '--sign'], ['pins', '--accept', 'x', '--', 'node'], ['pins', '--accept-all', '--', 'node'], ['pack', 'install', 'x.json'], ['pack', 'update'], ['login', '--url', 'https://a.example/'], ['logout', '--url', 'https://a.example/']];
  const READ = [['audit'], ['explain', 'x'], ['activity'], ['report'], ['export-log'], ['changes'], ['setup'], ['learn'], ['verify-log'], ['pack'], ['doctor']];
  const m = make();
  const before = readdirSync(m.state).join();
  for (const a of WRITE) {
    const r = m.run(a);
    assert.match(r.out, /home belongs to another account \(uid 1501\).*without sudo/, a.join(' '));
    assert.equal(r.code, 2, a.join(' '));
  }
  for (const a of READ) assert.doesNotMatch(m.run(a).out, /another account/, a.join(' '));
  assert.equal(readdirSync(m.state).join(), before);
  assert.equal(mode(m.state), 0o755, 'nor is its mode changed');
  assert.equal(statSync(join(m.state, 'audit.jsonl')).size, 0);

  // A proxy as root in a container with a folder of the user goes on, unless a link leads out.
  const hello = `${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' })}\n`;
  const serve = ['--', process.execPath, '-e', 'process.stdin.resume()'];
  assert.equal(m.run(serve, hello).code, 0);
  assert.ok(statSync(join(m.state, 'audit.jsonl')).size > 0);
  const links: Record<string, (x: ReturnType<typeof make>) => string> = {
    'a file': (x) => (rmSync(join(x.state, 'audit.jsonl')), join(x.state, 'audit.jsonl')),
    'a file that is not there yet': (x) => join(x.state, 'taint.json'),
    'the state folder': (x) => (renameSync(x.state, join(x.dir, 'home', 'old')), x.state),
    'the homes in the sandbox': (x) => join(x.state, 'sandbox'),
  };
  for (const [what, at] of Object.entries(links)) {
    const x = make();
    const link = at(x);
    const target = what === 'a file' ? join(x.roots, 'file') : what.startsWith('a file') ? join(x.roots, 'new') : x.roots;
    if (what === 'the state folder') writeFileSync(join(x.roots, 'policy.yaml'), 'default: allow\n');
    symlinkSync(target, link);
    lchownSync(link, 1501, 1501);
    const was = readdirSync(x.roots).join();
    assert.match(x.run(serve, hello).out, /is a link that another account made/, what);
    x.run(['hook'], JSON.stringify({ hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_use_id: 'a', session_id: 'b', tool_input: { command: 'ls' } }));
    assert.equal(readdirSync(x.roots).join(), was, what);
    assert.equal(statSync(join(x.roots, 'file')).size, 0, what);
  }
  // The account may link its own files (a policy kept elsewhere), and root its own folder.
  const own = make();
  renameSync(join(own.state, 'policy.yaml'), join(own.dir, 'home', 'policy.yaml'));
  symlinkSync(join(own.dir, 'home', 'policy.yaml'), join(own.state, 'policy.yaml'));
  lchownSync(join(own.state, 'policy.yaml'), 1501, 1501);
  assert.equal(own.run(serve, hello).code, 0);
  const mine = make(0);
  renameSync(mine.state, join(mine.dir, 'elsewhere'));
  symlinkSync(join(mine.dir, 'elsewhere'), mine.state);
  for (const a of [['stop'], ['resume'], ['learn', '--start'], ['learn', '--write'], ['verify-log', '--sign']]) assert.equal(mine.run(a).code, 0, a.join(' '));
  // The policy in a folder of another account, the state in one of root.
  assert.match(mine.run(['learn', '--start', '--policy', join(m.state, 'policy.yaml')]).out, /belongs to another account/);
});

test('state: root does not follow a link of another account to a config of root', { skip: process.platform === 'win32' || process.getuid!() !== 0 }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-held-'));
  const [home, config, link] = [join(dir, 'home'), join(dir, 'mcp.json'), join(dir, 'home', 'mcp.json')];
  const text = JSON.stringify({ mcpServers: { s: { command: 'node', args: ['x.js'] } } });
  mkdirSync(home);
  chownSync(home, 1501, 1501);
  writeFileSync(config, text);
  const run = () => spawnSync(process.execPath, [CLI, 'wrap', link, '--write'], { cwd: dir, encoding: 'utf8', env: { ...process.env, VANTGATE_HOME: join(dir, 'state') } });
  symlinkSync(config, link);
  lchownSync(link, 1501, 1501);
  assert.match(run().stderr, /is a link that another account made/);
  assert.equal(readFileSync(config, 'utf8'), text);
  // The user's own file keeps its owner and mode.
  rmSync(link);
  writeFileSync(link, text, { mode: 0o640 });
  chownSync(link, 1501, 1501);
  assert.equal(run().status, 0);
  for (const f of [link, `${link}.before-vantgate`]) assert.deepEqual([statSync(f).uid, statSync(f).gid, mode(f)], [1501, 1501, 0o640], f);
  assert.match(readFileSync(link, 'utf8'), /vantgate/);
});
