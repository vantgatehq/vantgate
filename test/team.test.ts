import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { openAudit } from '../src/audit.ts';
import { effectivePolicy, installTeamPolicy, signTeamPolicy, teamKeygen, verifyTeamPolicy } from '../src/team.ts';
import { teamReport } from '../src/teamreport.ts';

const POLICY = 'default: deny\ntools:\n  read_file: {}\n';
const tmp = () => mkdtempSync(join(tmpdir(), 'vantgate-team-'));

test('team policy: signed, checked against the team key, tamper and wrong key refused', () => {
  const k = teamKeygen();
  const signed = signTeamPolicy('acme', POLICY, k.privatePem, '2026.12.19');
  assert.equal(verifyTeamPolicy(signed, k.publicKey).policy, POLICY);
  assert.throws(() => verifyTeamPolicy(signed, teamKeygen().publicKey), /signature/);
  const outer = JSON.parse(signed);
  const p = JSON.parse(Buffer.from(outer.payload, 'base64').toString());
  p.policy = 'default: allow\n';
  outer.payload = Buffer.from(JSON.stringify(p)).toString('base64');
  assert.throws(() => verifyTeamPolicy(JSON.stringify(outer), k.publicKey), /signature/);
  assert.throws(() => signTeamPolicy('acme', 'default: maybe\n', k.privatePem, '2026.12.19'), 'a broken policy is never signed');
});

test('team policy: replaces the local one, refuses rollback, and a broken copy stops the proxy', () => {
  const dir = tmp();
  const local = join(dir, 'policy.yaml');
  writeFileSync(local, 'default: allow\n');
  assert.equal(effectivePolicy(dir, local).policy.default, 'allow');
  const k = teamKeygen();
  const team = { key: k.publicKey, source: 'x', member: 'kim' };
  writeFileSync(join(dir, 'team.json'), JSON.stringify(team));
  assert.throws(() => effectivePolicy(dir, local), /no team policy yet/, 'joined but nothing installed: no start');
  const v2 = signTeamPolicy('acme', POLICY, k.privatePem, '2026.12.19.2');
  assert.match(installTeamPolicy(dir, team, v2), /now in use/);
  const e = effectivePolicy(dir, local);
  assert.equal(e.policy.default, 'deny');
  assert.match(e.from, /team "acme" policy 2026\.12\.19\.2/);
  assert.match(installTeamPolicy(dir, team, v2), /already in use/);
  assert.throws(() => installTeamPolicy(dir, team, signTeamPolicy('acme', 'default: allow\n', k.privatePem, '2026.12.18')), /older/);
  writeFileSync(join(dir, 'team-policy.json'), readFileSync(join(dir, 'team-policy.json'), 'utf8').replace(/"signature": "./, '"signature": "A'));
  assert.throws(() => effectivePolicy(dir, local), /failed its check/);
});

test('team report: per-member counts, and a tampered log is called out', () => {
  const dir = tmp();
  const a = join(dir, 'kim.jsonl');
  const log = openAudit(a);
  log({ event: 'call', tool: 'read_file', decision: 'allow' });
  log({ event: 'call', tool: 'read_file', decision: 'allow' });
  log({ event: 'call', tool: 'send_email', decision: 'block', reason: 'tainted' });
  log({ event: 'result', decision: 'block', rules: ['override-instructions'] });
  const b = join(dir, 'lee.jsonl');
  openAudit(b)({ event: 'call', tool: 'write_file', decision: 'allow' });
  writeFileSync(b, readFileSync(b, 'utf8').replace('write_file', 'read_file'));
  const r = teamReport([a, b]);
  assert.match(r, /2 member log\(s\), 4 tool calls, 2 calls or results blocked/);
  assert.match(r, /\| kim \| yes \| .* \| 3 \| 2 \| read_file 2, send_email 1 \|/);
  assert.match(r, /\| lee \| NO/);
});

test('team CLI: keygen, sign, join, status, update, leave', () => {
  const work = tmp();
  const dir = join(work, 'state');
  const cli = (...a: string[]) => execFileSync(process.execPath, [join(import.meta.dirname, '..', 'src', 'cli.ts'), ...a], { encoding: 'utf8', cwd: work });
  const keyFile = join(work, 'admin', 'team.pem');
  const pub = /public key \(give this to members\): (\S+)/.exec(cli('team', 'keygen', '--out', keyFile))![1]!;
  assert.throws(() => cli('team', 'keygen', '--out', keyFile), 'never overwritten');
  writeFileSync(join(work, 'p.yaml'), POLICY);
  const signedFile = join(work, 'signed.json');
  cli('team', 'sign', join(work, 'p.yaml'), '--key', keyFile, '--team', 'acme', '--release', '2026.12.19', '--out', signedFile);
  assert.throws(() => cli('team', 'join', teamKeygen().publicKey, '--url', signedFile, '--member', 'kim', '--dir', dir), 'wrong key: not joined');
  assert.match(cli('team', 'status', '--dir', dir), /not in a team/);
  assert.match(cli('team', 'join', pub, '--url', signedFile, '--member', 'kim', '--dir', dir), /joined team "acme" as kim/);
  assert.match(cli('team', 'status', '--dir', dir), /team "acme", policy 2026\.12\.19.*member kim/);
  writeFileSync(join(work, 'p.yaml'), POLICY + '  list_directory: {}\n');
  cli('team', 'sign', join(work, 'p.yaml'), '--key', keyFile, '--team', 'acme', '--release', '2026.12.20', '--out', signedFile);
  assert.match(cli('team', 'update', '--dir', dir), /2026\.12\.20 of "acme" is now in use/);
  assert.match(cli('export-log', '--dir', dir), /"vantgate\.member","value":\{"stringValue":"kim"\}/);
  assert.match(cli('team', 'leave', '--dir', dir), /left the team/);
  assert.match(cli('verify-log', '--dir', dir), /^ok/);
});
