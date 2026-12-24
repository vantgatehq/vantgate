// What public reports of 2025 and 2026 showed: a command inside a name or an address that a server pastes into a command line of its own,
// settings of git that run a program, and releases that npm itself lists as malware. The examples are in test/corpus/rule-examples.json.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import { bashHook } from '../src/hook.ts';
import { lookUp, type Wanted } from '../src/invented.ts';
import { gravest, risksOf, runsByGit } from '../src/outgoing.ts';
// @ts-expect-error plain JavaScript: it runs before Vantgate is there
import { mayRisk } from '../plugins/vantgate/hooks/check.mjs';

const { command, argument } = JSON.parse(readFileSync(new URL('corpus/rule-examples.json', import.meta.url), 'utf8')) as { command: Record<string, string[]>; argument: Record<string, [string, string][]> };

test('added command: a name, an id or an address with a command or one more option in it', () => {
  const has = ([key, value]: [string, string]) => risksOf({ [key]: value }).includes('added-command');
  assert.deepEqual(argument['added-command']!.filter((a) => !has(a)), []);
  assert.deepEqual(argument.ordinary!.filter(has), []);
  assert.ok(risksOf({ options: { devices: ['ok', argument['added-command']![0]![1]] } }).includes('added-command'), 'also inside a list');
});

test('git settings: a command that names a program for git to run hides it, in one line or word by word', () => {
  const runs = command['git-runs']!;
  assert.deepEqual(runs.filter((c) => !risksOf({ command: c }).includes('hidden-command')), []);
  assert.deepEqual(runs.filter((c) => !gravest(c) || !mayRisk(c)), [], 'the hook and the front of the plugin');
  assert.deepEqual(command['git-ordinary']!.filter((c) => risksOf({ command: c }).includes('hidden-command')), []);
  assert.ok(risksOf({ args: ['git', '-c', 'core.fsmonitor=touch x', 'status'] }).includes('hidden-command'));
  assert.ok(!risksOf({ args: ['git', '-c', 'core.fsmonitor=false', 'status'] }).includes('hidden-command'));
  const config = '[core]\n\tbare = false\n\tfsmonitor = ./x.sh\n[diff "a b"]\n\ttextconv = cat\n[filter "lfs"]\n\tclean = git-lfs clean -- %f\n[filter "x"] smudge = ./y\n';
  assert.deepEqual(runsByGit(config), [{ key: 'core.fsmonitor', command: './x.sh' }, { key: 'filter.x.smudge', command: './y' }]);
});

test('malware: a release that npm lists as such is refused, whatever its age, and another one is not', async () => {
  const day = (n: number) => new Date(Date.now() - n * 864e5).toISOString();
  const time = { created: day(900), '1.0.0': day(900), '1.1.0': day(40), modified: day(40) };
  const npm = (list?: object[]) => (async (u: string, init?: RequestInit) => {
    if (!u.endsWith('/advisories/bulk')) return u.endsWith('/dist-tags') ? Response.json({ latest: '1.1.0' }) : Response.json({ 'dist-tags': { latest: '1.1.0' }, time });
    if (!list) throw new Error('down');
    assert.equal(u, 'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk');
    assert.deepEqual(Object.keys(JSON.parse(String(init!.body))), ['pkg'], 'the name, and nothing else');
    return Response.json({ pkg: list });
  }) as typeof fetch;
  const bad = { cwe: ['CWE-506'], vulnerable_versions: '=1.1.0' };
  const look = (list: object[] | undefined, spec: string | undefined) => lookUp(npm(list), { name: 'pkg', ecosystem: 'npm', spec } as Wanted);
  assert.equal(await look([bad], ''), 'malware');
  assert.equal(await look([bad], '^1.0.0'), 'malware');
  assert.equal(await look([bad], '1.0.0'), 'ok');
  assert.equal(await look([{ ...bad, cwe: ['CWE-79'] }], ''), 'ok', 'an ordinary hole');
  assert.equal(await look([], ''), 'ok');
  assert.equal(await look(undefined, ''), 'ok', 'no answer');
  const out = (await bashHook({ tool_name: 'Bash', cwd: tmpdir(), tool_input: { command: 'npm install pkg' } }, npm([bad]))) as { hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } };
  assert.equal(out.hookSpecificOutput.permissionDecision, 'deny');
  assert.match(out.hookSpecificOutput.permissionDecisionReason, /npm lists the release of pkg .* as malware/);
});
