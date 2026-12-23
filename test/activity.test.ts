import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { activityText, plain, summarize } from '../src/activity.ts';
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
  assert.equal(a.calls, 5);
  assert.deepEqual(a.asked, { allowed: 1, denied: 1, notPossible: 1 });
  assert.equal(a.masked, 3);
  assert.equal(a.flagged, 1);
  assert.equal(a.hidden, 1);
  assert.deepEqual(a.groups.map((g) => [g.stopped, g.count, g.names[0]?.name.slice(0, 9)]), [[true, 1, 'fetch'], [true, 2, 'send'], [true, 1, 'read_file'], [true, 1, 'send'], [true, 1, 'a\\u{1b}[2'], [false, 1, undefined]]);
  const text = activityText(a, 7);
  assert.match(text, /fetch on srv\n/);
  assert.match(text, /hidden instructions: 1 of 5 tool calls \(20\.0%\)/);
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
    assert.equal(activity.calls, 5);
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
