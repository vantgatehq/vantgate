import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { cleanStack, createCollector, validatePayload } from '../server/collector.ts';
import { openBugStore } from '../src/bugs.ts';
import { checkEndpoint, readShareConfig, shareBugs, writeShareConfig } from '../src/bugshare.ts';

const TOKEN = 'admin-token-for-tests-0123456789';
let dir: string;
let base: string;
let server: ReturnType<typeof createCollector>;

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'vantgate-collector-'));
  server = createCollector({ dbFile: join(dir, 'collected.sqlite'), adminToken: TOKEN, ratePerMinute: 50 });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(async () => {
  await new Promise((r) => server.close(r));
  rmSync(dir, { recursive: true, force: true });
});

const bug = (over: Record<string, unknown> = {}) => ({
  fingerprint: '0123456789abcdef',
  version: '0.1.0',
  kind: 'TypeError',
  where: 'gate.fromClient',
  method: null,
  message: 'Cannot read properties of undefined',
  stack: 'fromClient gate.ts:120\n<anonymous> cli.ts:160',
  node: '26.15.0',
  os: 'win32 10.0.26300 x64',
  count: 2,
  first_seen: '2026-12-15T01:00:00.000Z',
  last_seen: '2026-12-15T02:00:00.000Z',
  ...over,
});
const INSTALL = '6f1c2a3b-1d2e-4f50-8a9b-0c1d2e3f4a5b';
const post = (body: unknown, headers: Record<string, string> = {}) =>
  fetch(`${base}/v1/bugs`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body) });
const adminList = async () => (await (await fetch(`${base}/v1/bugs`, { headers: { authorization: `Bearer ${TOKEN}` } })).json()).bugs as Record<string, unknown>[];

test('payload validation refuses extra fields, bad ids and oversized text', () => {
  assert.equal(typeof validatePayload({ install: INSTALL, bugs: [bug()] }), 'object');
  assert.equal(validatePayload({ install: INSTALL, bugs: [bug()], env: {} }), 'unknown fields');
  assert.equal(validatePayload({ install: 'x', bugs: [bug()] }), 'bad install id');
  assert.equal(validatePayload({ install: INSTALL, bugs: [] }), 'bugs must be 1-20 items');
  assert.equal(validatePayload({ install: INSTALL, bugs: [bug({ secret: 'x' })] }), 'bug fields do not match');
  assert.equal(validatePayload({ install: INSTALL, bugs: [bug({ message: 'x'.repeat(301) })] }), 'bad message');
  assert.equal(validatePayload({ install: INSTALL, bugs: [bug({ count: 0 })] }), 'bad count');
  assert.equal(validatePayload({ install: INSTALL, bugs: [bug({ fingerprint: '../../etc' })] }), 'bad fingerprint');
});

test('endpoint must be https, or http on this machine, without credentials', () => {
  assert.equal(checkEndpoint('https://bugs.example.com'), undefined);
  assert.equal(checkEndpoint('http://127.0.0.1:8787'), undefined);
  assert.match(checkEndpoint('http://bugs.example.com')!, /https/);
  assert.match(checkEndpoint('https://u:p@bugs.example.com')!, /user name/);
});

test('collector stores bugs, adds counts and counts installs', async () => {
  assert.equal((await post({ install: INSTALL, bugs: [bug()] })).status, 202);
  assert.equal((await post({ install: INSTALL, bugs: [bug({ count: 3 })] })).status, 202);
  assert.equal((await post({ install: '11111111-2222-4333-8444-555555555555', bugs: [bug({ count: 1 })] })).status, 202);
  const [row] = await adminList();
  assert.equal(row!.count, 6);
  assert.equal(row!.installs, 2);
});

test('collector scrubs again and drops odd stack lines', async () => {
  assert.equal(cleanStack('fromClient gate.ts:1\nsecret value here\nx cli.ts:2'), 'fromClient gate.ts:1\nx cli.ts:2');
  await post({ install: INSTALL, bugs: [bug({ fingerprint: 'aaaaaaaaaaaaaaaa', message: 'failed "token=hunter2hunter2" at C:\\Users\\me\\x', stack: 'evil\nfn gate.ts:3' })] });
  const row = (await adminList()).find((b) => b.fingerprint === 'aaaaaaaaaaaaaaaa')!;
  assert.doesNotMatch(String(row.message), /hunter2|Users/);
  assert.equal(row.stack, 'fn gate.ts:3');
});

test('collector refuses bad input', async () => {
  assert.equal((await post('{"install":1,"install":2}')).status, 400); // duplicate keys
  assert.equal((await post('not json')).status, 400);
  assert.equal((await post({ install: INSTALL, bugs: [bug({ extra: 1 })] })).status, 400);
  assert.equal((await post('x'.repeat(40_000))).status, 413);
  assert.equal((await post({}, { 'content-type': 'text/plain' })).status, 415);
  assert.equal((await fetch(`${base}/v1/bugs`)).status, 401);
  assert.equal((await fetch(`${base}/v1/bugs`, { headers: { authorization: 'Bearer wrong' } })).status, 401);
  assert.equal((await fetch(`${base}/v1/other`)).status, 404);
  assert.equal((await fetch(`${base}/healthz`)).status, 200);
});

test('collector rate-limits one address', async () => {
  const d = mkdtempSync(join(tmpdir(), 'vantgate-rate-'));
  const s = createCollector({ dbFile: join(d, 'c.sqlite'), adminToken: '', ratePerMinute: 2, now: () => 1e12 }); // a fixed clock: the window turns over on the minute
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${(s.address() as AddressInfo).port}/v1/bugs`;
  const codes = [];
  for (let i = 0; i < 3; i++) codes.push((await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ install: INSTALL, bugs: [bug()] }) })).status);
  assert.deepEqual(codes, [202, 202, 429]);
  await new Promise((r) => s.close(r));
  rmSync(d, { recursive: true, force: true });
});

test('client shares only new occurrences, and only when turned on', async () => {
  const state = mkdtempSync(join(tmpdir(), 'vantgate-share-'));
  try {
    assert.equal(readShareConfig(state), undefined);
    assert.throws(() => writeShareConfig(state, true), /collector address/);
    const store = openBugStore(state, '0.1.0');
    const boom = (into = store) => {
      try {
        JSON.parse('{"secret": "sk-live-abcdef"');
      } catch (e) {
        into.record(e, { where: 'gate.fromServer' });
      }
    };
    boom();
    boom();
    const off = writeShareConfig(state, false, base);
    assert.equal(await shareBugs(store, off), 0);
    const on = writeShareConfig(state, true, base);
    assert.equal(on.install, off.install);
    assert.equal(await shareBugs(store, on), 1);
    assert.equal(await shareBugs(store, on), 0); // nothing new
    boom();
    assert.equal(await shareBugs(store, on), 1);
    const row = (await adminList()).find((b) => b.where_ === 'gate.fromServer')!;
    assert.equal(row.count, 3);
    assert.doesNotMatch(JSON.stringify(row), /sk-live/);
    store.close();
    // An unreachable collector is not an error, and the bugs stay for next time.
    const store2 = openBugStore(state, '0.1.0');
    boom(store2);
    assert.equal(await shareBugs(store2, { ...on, endpoint: 'http://127.0.0.1:9' }, 1000), 0);
    assert.equal(store2.unsent().length, 1);
    store2.close();
  } finally {
    rmSync(state, { recursive: true, force: true, maxRetries: 5 });
  }
});
