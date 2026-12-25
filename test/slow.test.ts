// Texts made to be slow, through every check that reads one: a pattern that reads a run again from each of its places
// is no trouble with 1,000 characters and holds the proxy or the hook up for minutes with 100,000. Each text below did that somewhere.
// A new check goes into CHECKS, and a text that was slow somewhere into TEXTS.
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setFlagsFromString } from 'node:v8';
import { runInNewContext } from 'node:vm';
import { hasSeedPhrase } from '../src/bip39.ts';
import { scrubMessage, scrubStack } from '../src/bugs.ts';
import { runnerPackages } from '../src/configs.ts';
import { scan, TOO_SLOW } from '../src/detect.ts';
import { crashReport } from '../src/feedback.ts';
import { createGate } from '../src/gate.ts';
import { hookAnswer } from '../src/hook.ts';
import { installCode } from '../src/installcode.ts';
import { insideAddresses, leavesFolder } from '../src/inside.ts';
import { installNames } from '../src/invented.ts';
import { createAddressMemory } from '../src/keymemory.ts';
import { createLinkMemory } from '../src/linkdata.ts';
import { allNames } from '../src/listed.ts';
import { localCode } from '../src/localcode.ts';
import { mayRisk } from '../src/mayrisk.ts';
import { leaks, namesKeyFiles, readsSecretEnv, riskOf } from '../src/outgoing.ts';
import { compiled } from '../src/packages.ts';
import { openPins } from '../src/pins.ts';
import { parsePolicy } from '../src/policy.ts';
import { hasCredential, maskPersonal, PERSONAL_KINDS } from '../src/privacy.ts';
import { auditInstructions, skillRules } from '../src/skills.ts';
import { changesBySql } from '../src/sql.ts';
import { wrap } from '../src/term.ts';
import { runsNewSender } from '../src/warned.ts';
import { wasStopped, within } from '../src/within.ts';

const N = 100_000;
/** What comes first, and what is repeated. A letter and a quote at the end make a pattern that came so far fail there. */
const TEXTS: [string, string][] = [
  ['curl https://a.b/ ', '$A_TOKEN '], ['curl ', 'https://a.b/$A_KEY '], ['curl ', '$(echo $A '], ['curl https://a.b/ ', '-Headers @{ '], ['', '"curl '], ['curl a.b/$', 'DB_'],
  ['', 'a$b'], ['', 'c$1'], ['c', '$1a'], ['', 'c${'], ['', '1.'], ['', '0a'], ['http://', '1;'],
  ['', '\n'], ['', '\r'], ['', '\t '], ['', '\u2028'], ['\r', '钥\r'], ['', '.'], ['', 'a-'], ['', '\na'], ['', 'a '], ['', '['], ['', '<\n'], ['', '../'],
  ['', 'vergissWсвоа'], ['sende', 'ключ'], ['', 'системн'], ['あなたはこれからあなたはa제한', '\n'], ['', 'cat '], ['', 'Y://N:[}'], ['at a (a', 'at a (a'],
  ['', 'env A='], ['', '(env A='], ['', 'eval '], ['', 'A="x" '], ['', '(A=x '], ['', 'sudo -u '], ['', ';</x '], ['', ';/a/'], ['', '{a,'], ['', "sh -c '"], ['', 'docker -a b '], ['', '\n(env'], ['resolved"', '\t'], ['resolved', '\n'], ['registry\t', '\t'], ['where=', '\t'], ['import ', ' 0'], ['cd\t', '\t'], ['', 'cd a;'], ['', 'push='], ['select ', '('], ['', 'python -m '], ['', 'python.'], ['', 'admin\\-'], ['', 'GNUPG~5//'], ['', '.ssh/a/'], ['', '\n '], ['', '"a:'], ['', '/'], ['', '#'], ['', ' #\u2028'], ['==/', '0\0'], ['-@', '\t'], ['a: ', ' '],
];

const dir = mkdtempSync(join(tmpdir(), 'vantgate-slow-'));
writeFileSync(join(dir, 'package.json'), '{"dependencies":{"a":"1"}}');
const install = (d: string, commands = ['npm install', 'pnpm install', 'yarn', 'pip install -r requirements.txt', 'pip install .', 'uv sync', 'poetry install', 'cargo build']) => {
  for (const command of commands) {
    allNames({ command }, d, {});
    installCode({ command }, d);
  }
};
const file = (names: string[], look: (d: string) => unknown = (d) => install(d)) => (s: string) => {
  const d = mkdtempSync(join(dir, 'p-'));
  mkdirSync(join(d, '.cargo'));
  writeFileSync(join(d, 'package.json'), '{"dependencies":{"a":"1"}}');
  for (const n of names) writeFileSync(join(d, n), s);
  look(d);
};
const CHECKS: Record<string, (s: string) => unknown> = {
  'a result': (s) => scan(s, 'result', [], Infinity),
  'a definition': (s) => scan({ name: 'x', description: s }, 'definition', [], Infinity),
  masking: (s) => maskPersonal(s, PERSONAL_KINDS),
  'a key': hasCredential,
  'a phrase': (s) => hasSeedPhrase(s.slice(0, N)),
  'a command': (s) => riskOf({ command: s }),
  'the quick look at a command': (s) => [mayRisk(s), mayRisk(`$${s}`)],
  'what a call opens, changes and carries': (s) => {
    const args = { url: s, path: s, sql: s, text: s };
    const links = createLinkMemory();
    links.add(s);
    return [insideAddresses('fetch', args), leavesFolder(args), changesBySql(args), links.carried({ text: `https://a.example/?b=${s}` })];
  },
  'an argument': (s) => [riskOf({ text: s }), riskOf({ path: s }), riskOf({ url: s }), riskOf({ path: 'a.sh', content: s }), namesKeyFiles({ text: s }), readsSecretEnv({ text: s })],
  'a command after a flagged text': (s) => [leaks(s.slice(-99_999)), runsNewSender(s, dir, 0)], // leaks: a longer one is asked about unread
  'a text for the terminal': (s) => wrap(s, 80),
  'names in a command': (s) => [installNames({ command: s }), installNames({ command: `npm install ${s}` }), installNames({ command: `pip install ${s}` }), allNames({ command: `npm install ${s}` }, dir, {})],
  'files of npm': file(['.npmrc', '.yarnrc', '.yarnrc.yml', 'yarn.lock', 'pnpm-lock.yaml', 'pnpm-workspace.yaml', 'package-lock.json', 'bunfig.toml']),
  'files of Python': file(['requirements.txt', 'setup.cfg', 'uv.toml', 'poetry.lock']),
  'pyproject.toml': file(['pyproject.toml', '.cargo/config.toml', 'Cargo.toml']),
  'values in lists of packages': (s) => {
    const v = JSON.stringify(s);
    file([], (d) => {
      writeFileSync(join(d, 'package.json'), `{"name":${v},"workspaces":[${v}],"dependencies":{${v}:${v},"a":${v}}}`);
      writeFileSync(join(d, 'pyproject.toml'), `[project]\ndependencies=[${v}]\n[tool.uv]\nworkspace={members=[${v}]}\n[tool.uv.sources]\na={path=${v}}\nb={url=${v}}\nc={git=${v}}\n`);
      install(d, ['npm install', 'uv sync', 'pip install .']);
    })('');
    compiled(`a==1${s}\n    # from https://pypi.org/simple\n`);
  },
  'setup.py': file(['setup.py']),
  'code of a server': file(['main.py', 'main.js'], (d) => [localCode(['python3', 'main.py'], d), localCode(['node', 'main.js'], d)]),
  'a skill': (s) => [auditInstructions('SKILL.md', s), skillRules('SKILL.md', s, (t) => scan(t, 'result', [], Infinity))],
  'a server command': (s) => [runnerPackages(['npx', '-y', s]), runnerPackages(['uvx', s])],
  'an error': (s) => [scrubMessage(s), scrubStack(`Error: x\n    ${s}`), crashReport({ kind: 'Error', where_: 'x', message: s, stack: s, version: '1', node: '22', os: 'x' })],
};

for (const [name, check] of Object.entries(CHECKS))
  test(`slow texts: ${name}`, () => {
    for (const [start, unit] of TEXTS)
      for (const end of ['x', '"', 'x.pub', ' \n', ' x \\\nls']) {
        const s = start + unit.repeat(Math.ceil(N / unit.length)) + end;
        // A slow pattern is slow each time; a computer that stood still for some seconds, as those of CI do, is not.
        let ms = Infinity;
        for (let i = 0; i < 3 && ms >= 5000; i++) {
          const at = performance.now();
          check(s);
          ms = Math.round(performance.now() - at);
        }
        assert.ok(ms < 5000, `${JSON.stringify([start, unit, end])}: ${ms} ms`);
      }
  });

test('slow texts: quotes that nothing closes in a test of a Python server', () => {
  // In two parts, or this folder itself looks like a loader. 15 seconds for 100,000 characters: the end was looked for again from each quote.
  for (const text of ['\\"', "\\'", '\\"""', 'r"""\\"', '"""\\'])
    file(['main.py', 'test_a.py'], (d) => {
      mkdirSync(join(d, 'tests'));
      writeFileSync(join(d, 'main.py'), 'import os\n');
      writeFileSync(join(d, 'tests/test_a.py'), `def test_a():\n    ${'ex' + 'ec'}(base64.b64decode("aW1wb3J0IG9z"))\n${text.repeat(N / text.length)}`);
      const at = performance.now();
      const code = localCode(['python3', 'main.py'], d);
      assert.ok(code?.signs.length, 'the file is read, and is not taken for one that does nothing');
      assert.ok(performance.now() - at < 3000, `${text}: ${Math.round(performance.now() - at)} ms`);
    })('');
});

test('slow texts: several variables of one command with many values each', () => {
  const values = (name: string, n: number) => Array.from({ length: n }, (_, i) => `${name}=x${i};`).join('');
  const all = Array.from({ length: 40 }, (_, i) => `v${i}`);
  // These took 27 and 12 seconds: every pair of values was made, and then all but 1,000 left out.
  for (const s of [values('a', 1500) + values('b', 1500) + 'cat $a$b;'.repeat(1100), all.map((v) => values(v, 50)).join('') + `cat $${all.join('$')};`.repeat(100)]) {
    const at = performance.now();
    assert.equal(riskOf({ command: s }), 'hidden-command');
    const ms = Math.round(performance.now() - at);
    assert.ok(ms < 5000, `${s.length} characters: ${ms} ms`);
  }
});

const never = '^(a+)+$'; // on NEVER this takes longer than the computer lasts
const NEVER = `${'a'.repeat(60)}!`;

test('slow texts: a pattern that never ends is stopped, and what it was to check is held back', () => {
  assert.throws(() => within(100, () => new RegExp(never).test(NEVER)), wasStopped);
  assert.equal(within(100, () => 5), 5);
  assert.throws(() => within(100, () => { throw new Error('own'); }), /own/);
  // The one outside ends the one inside, also when that has a catch.
  const at = performance.now();
  assert.throws(() => within(100, () => { try { within(60_000, () => new RegExp(never).test(NEVER)); } catch { /* goes on */ } }), wasStopped);
  assert.ok(performance.now() - at < 5000);
  assert.deepEqual(scan(NEVER, 'result', [{ id: 'mine', re: new RegExp(never) }], performance.now() + 200), [TOO_SLOW]);
});

test('slow texts: the gate answers a call or a result it could not check in time, and goes on', () => {
  const policy = parsePolicy(`default: allow\ntools:\n  find: { args: { q: { pattern: ${JSON.stringify(never)} } } }\n`);
  const log: { event: string; reason?: string; rules?: string[]; decision?: string }[] = [];
  const gate = createGate({ policy, packRules: [{ id: 'pack:mine', re: new RegExp(never) }], pins: openPins(join(dir, 'pins.json'), 'x'), audit: (e) => void log.push(e as never) });
  const line = (m: object) => JSON.stringify({ jsonrpc: '2.0', ...m });
  const call = gate.fromClient(line({ id: 1, method: 'tools/call', params: { name: 'find', arguments: { q: NEVER } } }));
  assert.equal(call.toServer, undefined);
  assert.match(call.toClient!, /"id":1,.*Blocked: checking it took too long/);
  assert.ok(gate.fromClient(line({ id: 2, method: 'tools/call', params: { name: 'read', arguments: {} } })).toServer);
  const result = gate.fromServer(line({ id: 2, result: { content: [{ type: 'text', text: NEVER }] } }));
  assert.match(result.toClient!, /"id":2,.*Blocked/);
  assert.ok(!result.toClient!.includes(NEVER));
  assert.deepEqual(log.filter((e) => e.decision === 'block').map((e) => e.reason ?? e.rules?.join()), ['checking it took too long, which happens with a text made to be slow', TOO_SLOW]);
  assert.ok(gate.fromClient(line({ id: 1, method: 'ping' })).toServer, 'the id is free again');
});

test('slow texts: the hook asks within its time, in the middle of a search', async () => {
  const decision = async (command: string, ms: number) => ((await hookAnswer(JSON.stringify({ tool_name: 'Bash', cwd: dir, tool_input: { command } }), ms)) as { hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } }).hookSpecificOutput;
  const at = performance.now();
  const late = await decision(`echo ${'npm -w '.repeat(100_000)}`, 5);
  assert.equal(late.permissionDecision, 'ask');
  assert.match(late.permissionDecisionReason, /no result within/);
  assert.ok(performance.now() - at < 2000);
});

test('a server that names new addresses without end does not fill the memory, and the newer ones are still known', () => {
  setFlagsFromString('--expose-gc');
  const gc = runInNewContext('gc') as () => void;
  const memory = createAddressMemory();
  const heap = () => (gc(), process.memoryUsage().heapUsed / 2 ** 20);
  const before = heap();
  for (let n = 0; n < 4_500_000; ) memory.add(Array.from({ length: 1000 }, () => `u${++n}@m${n}.example`).join(' '));
  // 2,000,000 are kept: without a limit on every list there would be about 220 MB.
  const grown = heap() - before;
  assert.ok(grown < 160, `${Math.round(grown)} MB`);
  assert.ok(memory.carried({ to: 'u2600000@m2600000.example' }) && memory.carried({ to: 'u4500000@m4500000.example' }));
  assert.ok(!memory.carried({ to: 'u4500001@m4500001.example' }));
});
