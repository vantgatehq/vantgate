import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { followed } from '../src/links.ts';
import { bashHook } from '../src/hook.ts';
import { riskOf } from '../src/outgoing.ts';
import { elsewhere, leadsTo } from '../src/paths.ts';
import { pathUnder } from '../src/policy.ts';
import { followLinks } from '../src/setup.ts';

test('policy: "under" also follows a link to a file that is not there yet', (t) => {
  const base = realpathSync.native(mkdtempSync(join(tmpdir(), 'links-')));
  const root = join(base, 'app');
  const folder = process.platform === 'win32' ? root.toLowerCase() : root; // as a policy holds it
  const at = (p: string) => join(root, p);
  mkdirSync(at('src'), { recursive: true });
  try {
    symlinkSync(join(base, 'new.txt'), at('src/dangling'));
  } catch {
    return t.skip('this system cannot make links here');
  }
  symlinkSync('dangling', at('src/twice'));
  symlinkSync('fresh.ts', at('src/inside'));
  symlinkSync('loop2', at('src/loop1'));
  symlinkSync('loop1', at('src/loop2'));
  for (const p of ['dangling', 'twice', 'loop1']) assert.equal(pathUnder(at(`src/${p}`), [folder], followLinks), false, p);
  for (const p of ['inside', 'new/deep.ts']) assert.equal(pathUnder(at(`src/${p}`), [folder], followLinks), true, p);
});

test('links: Windows is not sent to another computer by a name in a call', { skip: process.platform !== 'win32' }, () => {
  const seen: string[] = [];
  const look = (args: unknown, cwd?: string) => (followed(args, (p) => (seen.push(p), p), cwd), seen.filter((p) => /^[\\/]{2}/.test(p)));
  const far = '\\\\files.example\\s\\a.txt';
  for (const p of [far, '//files.example/s/a.txt', '\\\\?\\UNC\\files.example\\s\\a.txt', '\\\\files.example@SSL\\s\\a.txt', '\\\\.\\pipe\\a']) for (const args of [{ path: p }, { command: `type ${p}` }, { command: `cd ${p} && type b` }, { command: `type ${p}\\*` }, { cwd: p, command: 'type b' }, { files: ['b', p] }]) assert.deepEqual(look(args), [], JSON.stringify(args));
  assert.ok(look({ path: '\\\\?\\C:\\a.txt' }).length, 'a drive in its long form is of this computer');
  seen.length = 0;
  assert.ok(look({ path: 'b.txt' }, '\\\\files.example\\s\\work').includes('\\\\files.example\\s\\work\\b.txt'), 'the share a project lies on is looked at');
});

test('paths: another computer is one on Windows only, and the share that is in use already is not', () => {
  const near = ['C:\\work', 'C:\\Users\\u'];
  const far = ['//h/s/a', '\\\\h\\s\\a', '/\\h/s/a', '\\/h\\s', '\\\\?\\UNC\\h\\s\\a', '//?/UNC/h/s/a', '\\\\.\\UNC\\h\\s', '\\\\h@SSL\\s\\a', '//h', '\\\\.\\pipe\\a', '\\\\?\\GLOBALROOT\\Device\\Mup\\h\\s', '//192.0.2.1/x'];
  for (const p of far) {
    assert.equal(elsewhere(p, near, 'win32'), true, p);
    for (const os of ['linux', 'darwin'] as const) assert.equal(elsewhere(p, near, os), false, p);
  }
  for (const p of ['C:\\a', 'c:/a', '\\\\?\\C:\\a', '//?/c:/a', '\\\\.\\C:\\a', 'a//b', '/tmp/a', '..\\a', '']) assert.equal(elsewhere(p, near, 'win32'), false, p);
  assert.equal(elsewhere('//H/S/other', ['\\\\h\\s\\work'], 'win32'), false);
  assert.equal(elsewhere('\\\\?\\UNC\\h\\s\\other', ['\\\\h\\s\\work'], 'win32'), false);
  for (const p of ['//h/t/a', '//evil/s/a', '\\\\?\\UNC\\evil\\s']) for (const n of ['\\\\h\\s\\work', '\\\\?\\UNC\\h\\s\\work']) assert.equal(elsewhere(p, [n], 'win32'), true, p);
});

test('paths: a link that leads to another computer is seen before anything looks through it', () => {
  const links: Record<string, string | null> = { 'C:\\p\\far': '\\\\h\\s\\d', 'C:\\p\\near': 'real', 'C:\\p\\up': '..\\p\\near', 'C:\\p\\real\\in': '\\\\?\\UNC\\h\\s', 'C:\\p\\disk': 'D:\\x', 'D:\\x\\far': '//h/s', 'C:\\p\\volume': '\\\\?\\Volume{1b3b1146-4076-11e1-84aa-806e6f6e6963}\\', 'C:\\p\\a': 'b', 'C:\\p\\b': 'a', 'C:\\p\\none': null, 'C:\\p\\mup': '\\\\?\\GLOBALROOT\\Device\\Mup\\h\\s' };
  const looked: string[] = [];
  const to = (p: string, near = ['C:\\p']) => leadsTo(p, near, 'win32', (at) => (looked.push(at), links[at]));
  for (const [p, away] of [['C:\\p\\far', '\\\\h\\s\\d'], ['C:/p/far/x/.ssh/id_rsa', '\\\\h\\s\\d\\x\\.ssh\\id_rsa'], ['C:\\p\\up\\in\\f', '\\\\?\\UNC\\h\\s\\f'], ['C:\\p\\disk\\far\\f', '\\\\h\\s\\f'], ['C:\\p\\mup\\f', '\\\\?\\GLOBALROOT\\Device\\Mup\\h\\s\\f']] as const) assert.equal(to(p), away, p);
  assert.ok(looked.every((p) => /^[CD]:/.test(p) && !/far\\/.test(p)), 'nothing behind the link is looked at');
  for (const p of ['C:\\p\\near\\f', 'C:\\p\\volume\\f', 'C:\\p\\a\\f', 'C:\\p\\none\\f', 'C:\\p\\f']) assert.equal(to(p), undefined, p);
  assert.equal(to('C:\\p\\far', ['\\\\h\\s\\work']), undefined, 'a share that is in use already');
  looked.length = 0;
  to(`C:\\p\\none${'\\x'.repeat(5000)}`);
  assert.equal(looked.length, 2, 'below what is not there nothing is looked for');
});

const reason = async (command: string) => ((await bashHook({ tool_name: 'Bash', tool_input: { command } }, (async () => Response.json({}, { status: 404 })) as unknown as typeof fetch)) as { hookSpecificOutput?: { permissionDecisionReason: string } } | undefined)?.hookSpecificOutput?.permissionDecisionReason ?? '';

test('hook: Windows is not sent to another computer by an install, and the user is asked', { skip: process.platform !== 'win32' }, async () => {
  const start = performance.now();
  // 192.0.2.1 answers nobody: one look there takes Windows about 21 seconds.
  for (const c of ['pip install -r //192.0.2.1/s/requirements.txt', 'pip install -r file://192.0.2.1/s/requirements.txt', 'cd //192.0.2.1/s && npm install', 'uv sync --project //192.0.2.1/s']) assert.match(await reason(c), /another computer/, c);
  assert.ok(performance.now() - start < 10_000);
});

test('hook: elsewhere // before a path is that path, and a file: address is read', { skip: process.platform === 'win32' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'req-'));
  writeFileSync(join(dir, 'requirements.txt'), 'madeup-name-zz\n');
  for (const p of [`/${dir}`, `file://${dir}`, `file://localhost${dir}`]) assert.match(await reason(`pip install -r ${p}/requirements.txt`), /madeup-name-zz \(PyPI\) does not exist/, p);
});

test('risk: writing the settings of git or ssh in the home folder counts as a file that runs by itself', () => {
  for (const p of ['.gitconfig', '.ssh/config', '.config/git/config']) {
    assert.equal(riskOf({ path: join(homedir(), p), content: 'x' }), 'autostart', p);
    assert.equal(riskOf({ path: join(homedir(), p) }), undefined, `${p} is only read`);
  }
  assert.equal(riskOf({ path: '/app/src/config', content: 'x' }), undefined);
});
