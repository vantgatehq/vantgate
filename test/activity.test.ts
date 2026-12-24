import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { activityText, summarize } from '../src/activity.ts';
import { RISKS } from '../src/gate.ts';
import { plain } from '../src/names.ts';
import { resolveSetup } from '../src/setup.ts';
import { startUi } from '../src/ui.ts';

const NOW = Date.now();
const line = (e: object, hoursAgo = 1) => JSON.stringify({ ts: new Date(NOW - hoursAgo * 36e5).toISOString(), ...e, prev: 'x' });
const LOG = [
  line({ event: 'call', tool: 'old', decision: 'block', reason: 'this tool is not listed in the policy' }, 24 * 9),
  line({ event: 'call', tool: 'read_file', decision: 'allow' }),
  line({ event: 'call', tool: 'send', decision: 'block', reason: 'this tool is not listed in the policy' }),
  line({ event: 'call', tool: 'send', decision: 'block', reason: 'this tool is not listed in the policy' }),
  line({ event: 'call', tool: 'read_file', decision: 'block', reason: 'argument "path" is not inside the folders the policy allows' }),
  line({ program: 'npm:srv', event: 'result', tool: 'fetch', decision: 'block', rules: ['override'] }),
  line({ event: 'list', tool: 'rm', decision: 'block', reason: 'denied by the policy' }),
  line({ event: 'list', tool: 'rm', decision: 'block', reason: 'denied by the policy' }),
  line({ event: 'server', decision: 'warn', reason: 'server package not pinned to an exact release' }),
  line({ event: 'confirm', tool: 'send', decision: 'ask' }),
  line({ event: 'confirm', tool: 'send', decision: 'allow' }),
  line({ event: 'confirm', tool: 'send', decision: 'block' }),
  line({ event: 'confirm', tool: 'send', decision: 'block', reason: 'client cannot ask the user' }),
  line({ event: 'redact', from: 'server', count: 3 }),
  line({ event: 'call', tool: 'a\u001b[2J\u202e\nStopped nothing', decision: 'block', reason: 'this tool is denied by the policy' }),
  'half a li',
  'null',
  '7',
  '{"event":"call"}',
].join('\n');

test('activity: counts, reasons and what to do, attacks first', () => {
  const a = summarize(LOG, NOW - 7 * 864e5);
  assert.equal(a.calls, 8, 'with the one allowed when asked and the two refused, which have no line of their own');
  assert.deepEqual(a.asked, { allowed: 1, denied: 1, notPossible: 1 });
  assert.equal(a.masked, 3);
  assert.equal(a.flagged, 1);
  assert.equal(a.hidden, 1);
  assert.deepEqual(a.groups.map((g) => [g.stopped, g.count, g.names[0]?.name.slice(0, 9)]), [[true, 1, 'fetch'], [true, 2, 'send'], [true, 1, 'read_file'], [true, 1, 'send'], [true, 1, '“a\\u{1b}['], [false, 1, undefined]]);
  const text = activityText(a, 7);
  assert.match(text, /fetch on srv\n/);
  assert.match(text, /hidden instructions: 1 of 8 tool calls \(12\.5%\)/);
  assert.match(text, /2 {2}Tools that are not in your policy: send \(2\)\n.*vantgate learn/);
  assert.doesNotMatch(text, /[^\n\P{C}]/u, 'no control characters from tool names');
  assert.match(activityText(summarize('', 0), 1), /Last 1 day: 0 tool calls[^]*Nothing was stopped/);
  assert.equal(plain('x'.repeat(100)).length, 60);
  assert.equal(plain('파일 읽기'), '파일 읽기');
});

test('activity: every warning about a server is listed under its own title', () => {
  const src = ['cli.ts', 'gate.ts'].map((f) => readFileSync(new URL(`../src/${f}`, import.meta.url), 'utf8')).join('\n');
  const reasons = [...src.matchAll(/audit\(\{ event: 'server',.*?reason: (.*?)(?:, \w+: |, rules|, signs| \}\))/g)].flatMap((m) => [...m[1]!.matchAll(/'([^']+)'/g)].map((q) => q[1]!));
  assert.ok(new Set(reasons).size >= 8, reasons.join());
  const title = (reason: string) => summarize(line({ event: 'server', decision: 'warn', reason }), 0).groups[0]!.what;
  for (const r of new Set(reasons)) assert.equal(title(r) === 'Servers whose instructions look like an attack', r === 'instructions look like a prompt injection', r);
  assert.equal(title('server code in a local folder looks like a malware loader'), 'Server code that looks like malware');
});

test('activity: the settings page shows it, only with its token', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-activity-'));
  const setup = resolveSetup({ dir }, []);
  const ui = await startUi(setup);
  try {
    const url = new URL(ui.url);
    const get = (token: string) => fetch(`${url.origin}/api/activity`, { headers: { 'x-vantgate-token': token } });
    const token = url.hash.slice(3);
    assert.equal((await get('x')).status, 403);
    assert.equal(((await (await get(token)).json()) as { activity: { calls: number } }).activity.calls, 0, 'no log yet');
    writeFileSync(setup.auditFile, LOG);
    const { activity } = (await (await get(token)).json()) as { activity: { calls: number; groups: { list: string }[] } };
    assert.equal(activity.calls, 8);
    assert.equal(activity.groups[1]!.list, 'send (2)');
  } finally {
    ui.close();
  }
});

test('activity: a call stopped by a no to a question is listed under the reason for the question', () => {
  const ts = new Date().toISOString();
  const log = [
    { ts, program: 'p', event: 'confirm', tool: 'echo', decision: 'ask', reason: 'carries a key or password' },
    { ts, program: 'p', event: 'confirm', tool: 'echo', decision: 'block' },
    { ts, program: 'p', event: 'confirm', tool: 'send', decision: 'ask' },
    { ts, program: 'p', event: 'confirm', tool: 'send', decision: 'block' },
  ].map((e) => JSON.stringify(e)).join('\n');
  const a = summarize(log, 0);
  assert.deepEqual(a.groups.map((g) => [g.what, g.stopped, g.names[0]!.name]), [['Calls that carry a key, open a key file or hide what they run', true, 'echo'], ['Calls you were asked about and did not allow', true, 'send']]);
  assert.doesNotMatch(activityText(a, 7), /Nothing was stopped/);
});

test('activity: a yes stands under the reason of its own question', () => {
  const ts = new Date().toISOString();
  const yes = (...log: object[]) => summarize(log.map((e) => JSON.stringify({ ts, event: 'confirm', ...e })).join('\n'), 0).allowed.map((g) => g.what);
  const KEY = 'Calls that carry a key, open a key file or hide what they run';
  const [key, change] = [{ decision: 'ask', reason: 'names a file where keys are kept' }, { decision: 'ask', reason: 'the tool can change things' }];
  assert.deepEqual(yes({ program: 'p', tool: 'sh', ask: '1', ...key }, { program: 'p', tool: 'sh', ask: '2', ...change }, { program: 'p', tool: 'sh', ask: '1', decision: 'allow' }), [KEY], 'two questions open at once');
  assert.deepEqual(yes({ program: 'p', tool: 'q sh', ...key }, { program: 'p q', tool: 'sh', ...change }, { program: 'p', tool: 'q sh', decision: 'allow' }), [KEY], 'names that run together');
  assert.deepEqual(yes({ program: 'p', tool: 'sh', ...key }, { program: 'p', tool: 'sh', decision: 'allow' }), [KEY], 'a log from before 0.1.16');
});

test('activity: each day in local time, with what can have been a false alarm', () => {
  const at = (day: number, h: number, m = 0, s = 0) => new Date(2026, 11, day, h, m, s).toISOString();
  const p = { program: 'p', tool: 'send' };
  const log = [
    { ts: at(20, 0, 5), ...p, event: 'call', decision: 'allow' },
    // A warning and the call it is about are one call.
    { ts: at(20, 9), ...p, event: 'call', decision: 'warn', reason: 'carries a key or password' },
    { ts: at(20, 9), ...p, event: 'call', decision: 'allow' },
    { ts: at(20, 10), ...p, event: 'result', decision: 'block', rules: ['override'] },
    // Asked before midnight, answered after it: the day of the question. Protocol 2026-07-28 logs the call as well.
    { ts: at(20, 23, 59, 50), ...p, event: 'confirm', decision: 'ask', reason: 'carries a key or password' },
    { ts: at(21, 0, 0, 5), ...p, event: 'confirm', decision: 'allow' },
    { ts: at(21, 0, 0, 5), ...p, event: 'call', decision: 'allow' },
    // The older protocol logs the yes alone; the next call is another one.
    { ts: at(21, 8), ...p, event: 'confirm', decision: 'ask' },
    { ts: at(21, 8, 0, 9), ...p, event: 'confirm', decision: 'allow' },
    { ts: at(21, 8, 1), ...p, event: 'call', decision: 'allow' },
    { ts: at(22, 8), ...p, event: 'confirm', decision: 'ask' },
    { ts: at(22, 8, 1), ...p, event: 'confirm', decision: 'block' },
    { ts: at(22, 9), ...p, event: 'confirm', decision: 'block', reason: 'client cannot ask the user' },
    { ts: at(22, 10), ...p, event: 'stopped', decision: 'block' },
    { ts: at(22, 11), event: 'confirm', tool: 'Bash', decision: 'ask', reason: 'installs with code of the project itself', via: 'hook' },
    // Of the hook every line is a command of its own.
    { ts: at(22, 11, 1), event: 'confirm', tool: 'Bash', decision: 'ask', reason: 'installs with code of the project itself', via: 'hook' },
    { ts: at(22, 11, 2), event: 'confirm', tool: 'Bash', decision: 'allow', via: 'hook' },
    { ts: at(22, 11, 2), event: 'call', tool: 'Bash', decision: 'allow', via: 'hook' },
    { ts: at(23, 1), event: 'resume' },
  ].map((e) => JSON.stringify(e)).join('\n');
  const a = summarize(log, 0);
  assert.deepEqual(a.days, [
    { day: '2026-12-20', calls: 2, asked: 1, yes: 1, blocked: 1 },
    { day: '2026-12-21', calls: 3, asked: 1, yes: 1, blocked: 0 },
    { day: '2026-12-22', calls: 4, asked: 3, yes: 1, blocked: 1 },
  ]);
  assert.equal(a.calls, 9);
  assert.deepEqual(a.asked, { allowed: 3, denied: 2, notPossible: 1 }, 'a hook question without a yes is a no');
  assert.deepEqual(a.allowed.map((g) => [g.what, g.count]), [['Calls that carry a key, open a key file or hide what they run', 1], ['Tools your policy asks you about', 1], ['Installs that run code of the project itself', 1]]);
  const text = activityText(a, 7);
  assert.match(text, /^Day {9}Calls  Asked  Yes  No or no answer  Blocked\n2026-12-20 {6}2 {6}1 {4}1 {16}0 {8}1\n/m);
  // The policy asks before every call of that tool: a yes to it says nothing about an alarm.
  assert.equal(a.routine, 1);
  assert.match(text, /At most 4 of 9 calls \(44\.4%\) were false alarms: .* Not counted: 1 you said yes to that/);
  assert.match(text, /Asked about, and you said yes\n/);
});

test('activity: every risk that a question names has a title that says so', () => {
  for (const { reason, refuse } of Object.values(RISKS))
    for (const why of [reason, refuse]) {
      const [group] = summarize(JSON.stringify({ ts: new Date().toISOString(), tool: 't', event: 'call', decision: 'block', reason: why }), 0).groups;
      assert.match(group!.what, /looked dangerous|carry a key|own files/, why);
    }
});
