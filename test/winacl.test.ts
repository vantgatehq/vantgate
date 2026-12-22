import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { closeNew, inProfile, openFolder, openTo, readSaved, type Run, untouched } from '../src/winacl.ts';

const CLI = process.env.VANTGATE_CLI ?? join(import.meta.dirname, '..', 'src/cli.ts');
const OWN = '(A;OICI;FA;;;S-1-5-21-1-2-3-1001)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)';

test('windows: reads from the rules of a folder what other accounts may do', () => {
  // What a new folder in C:\ gets, and what is left of it.
  assert.equal(openTo('D:AI(A;OICIID;FA;;;BA)(A;OICIID;FA;;;SY)(A;OICIID;0x1200a9;;;BU)(A;ID;0x1301bf;;;AU)(A;OICIIOID;SDGXGWGR;;;AU)'), 'change');
  assert.equal(openTo('D:AI(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)'), 'read');
  assert.equal(openTo('D:P(A;OICI;FR;;;WD)'), 'read');
  for (const r of ['FA', 'FW', 'GRGW', 'GXSD', 'CCDC', '0x100116', '0x10000000']) assert.equal(openTo(`D:(A;OICI;${r};;;WD)`), 'change', r);
  assert.equal(openTo('D:NO_ACCESS_CONTROL'), 'change');
  assert.equal(openTo(`D:P${OWN}`), undefined);
  assert.equal(openTo(`D:P(D;OICI;FA;;;WD)${OWN}`), undefined, 'a rule that forbids opens nothing');
});

test('windows: a new folder outside the profile is closed, one that was there is reported', () => {
  const calls: [string, string[]][] = [];
  const run: Run = (file, args) => (calls.push([file, args]), /whoami/.test(file) ? '"pc\\u","S-1-5-21-1-2-3-1001"\r\n' : '');
  assert.equal(closeNew('C:\\vg', run), undefined);
  assert.deepEqual(calls[1]![1], ['C:\\vg', '/inheritance:r', '/grant:r', '*S-1-5-21-1-2-3-1001:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '/Q']);
  assert.match(closeNew('C:\\vg', () => undefined)!, /could not be closed/);
  assert.match(closeNew('C:\\vg', (f) => (/whoami/.test(f) ? '"pc\\u","S-1-5-21-1"' : undefined))!, /could not be closed/);
  assert.match(openFolder('C:\\vg', () => 'D:AI(A;ID;0x1301bf;;;AU)')!, /can change C:\\vg.*icacls "C:\\vg" \/inheritance:r/);
  assert.match(openFolder('C:\\vg', () => 'D:AI(A;ID;0x1200a9;;;BU)')!, /can read C:\\vg/);
  assert.equal(openFolder('C:\\vg', () => `D:P${OWN}`), undefined);

  // In the profile a new folder is closed only when it took over open rules from the one above.
  const mine = join(homedir(), 'vg');
  calls.length = 0;
  assert.equal(closeNew(mine, run, () => `D:P${OWN}`), undefined);
  assert.equal(calls.length, 0);
  closeNew(mine, run, () => 'D:AI(A;OICIID;FA;;;WD)');
  assert.equal(calls.length, 2);
  assert.match(openFolder(mine, () => 'D:AI(A;OICIID;FA;;;WD)')!, /can change/, 'a folder of the profile that the user opened');
  assert.equal(readSaved('state\r\nD:P(A;OICI;FA;;;SY)\r\n'), 'D:P(A;OICI;FA;;;SY)');
  assert.equal(readSaved(''), undefined);

  const env = { APPDATA: 'D:\\roam\\u' };
  for (const [dir, want] of [['C:\\Users\\u\\AppData\\Roaming\\vantgate', true], ['c:\\users\\U\\x', true], ['D:\\roam\\u\\vantgate', true], ['C:\\Users\\u2\\x', false], ['C:\\vg', false]] as const)
    assert.equal(inProfile(dir, env, 'C:\\Users\\u'), want, dir);
});

test('windows: something put into the new folder before it was closed is noticed', () => {
  const made = mkdtempSync(join(tmpdir(), 'vantgate-new-'));
  mkdirSync(join(made, 'a', 'b'), { recursive: true });
  assert.equal(untouched(made), true);
  writeFileSync(join(made, 'a', 'b', 'policy.yaml'), 'default: allow\n');
  assert.equal(untouched(made), false);
});

test('windows: for real, in the root of the drive', { skip: process.platform !== 'win32' }, (t) => {
  const root = join(`${process.env.SystemDrive ?? 'C:'}\\`, `vantgate-test-${process.pid}`);
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const vantgate = (...a: string[]) => {
    const r = spawnSync(process.execPath, [CLI, ...a], { encoding: 'utf8', cwd: homedir() });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  const old = join(root, 'old');
  mkdirSync(old, { recursive: true });
  assert.match(openFolder(old) ?? '', /can change/, 'a folder made by hand is open');
  assert.match(vantgate('stop', '--dir', old).out, /other accounts of this computer can change/);
  assert.match(vantgate('doctor', '--dir', old).out, /other accounts of this computer can change/);
  const dir = join(`${root}-new`, 'deep er', 'state');
  t.after(() => rmSync(`${root}-new`, { recursive: true, force: true }));
  const first = vantgate('stop', '--dir', dir);
  assert.equal(first.code, 0, first.out);
  for (const d of [`${root}-new`, dir]) assert.equal(openFolder(d), undefined, d);
  const again = vantgate('resume', '--dir', dir);
  assert.equal(again.code, 0, again.out);
  assert.doesNotMatch(again.out, /other accounts/);
  // One in the profile that the user opened to everyone.
  const mine = mkdtempSync(join(homedir(), 'vantgate-test-'));
  t.after(() => rmSync(mine, { recursive: true, force: true }));
  assert.equal(openFolder(mine), undefined);
  assert.equal(spawnSync('icacls', [mine, '/grant', '*S-1-1-0:(OI)(CI)R', '/Q']).status, 0);
  assert.match(vantgate('stop', '--dir', mine).out, /other accounts of this computer can read/);
  const inside = join(mine, 'new');
  vantgate('stop', '--dir', inside);
  assert.equal(openFolder(inside), undefined, 'a new folder in it is closed');
  const began = performance.now();
  for (let i = 0; i < 10; i++) openFolder(mine);
  t.diagnostic(`one look at the rules: ${((performance.now() - began) / 10).toFixed(0)} ms`);
  // The way to close an open one, as printed.
  const command = /icacls ".*/.exec(openFolder(old)!)![0];
  assert.equal(spawnSync(command, { shell: true }).status, 0, command);
  assert.equal(openFolder(old), undefined);
});
