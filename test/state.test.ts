import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, chownSync, mkdirSync, mkdtempSync, statSync, writeFileSync } from 'node:fs';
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
    assert.equal(run('stop', '--dir', dir).code, 0, 'root may work in the folder of a user');
  } else assert.match(foreignState(dir, me + 1)!, /state belongs to another account/);
});
