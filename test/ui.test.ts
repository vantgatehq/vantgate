import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { parsePolicy } from '../src/policy.ts';
import { resolveSetup } from '../src/setup.ts';
import { applySwitch, startUi, switches } from '../src/ui.ts';

const POLICY = `# my policy
default: deny # keep this
redact: [credentials, email]
tools:
  read_file: {}
  fetch:
  send_email:
    sink: true
`;

test('ui: switches read the policy and a change keeps the comments and stays valid', () => {
  const on = (text: string, id: string) => switches(text).find((s) => s.id === id)!.on;
  assert.equal(on(POLICY, 'default-deny'), true);
  assert.equal(on(POLICY, 'mask-phone'), false);
  assert.equal(on('{}', 'mask-credentials'), true, 'credentials are masked when redact is absent');

  let t = applySwitch(POLICY, 'mask-email', false);
  assert.deepEqual(parsePolicy(t).redact, ['credentials']);
  assert.match(t, /# my policy/);
  assert.match(t, /# keep this/);
  t = applySwitch(t, 'injection', false);
  assert.equal(parsePolicy(t).onInjection, 'warn');
  t = applySwitch(t, 'tool-deny:fetch', true); // `fetch:` has no mapping yet
  t = applySwitch(t, 'tool-confirm:send_email', true);
  t = applySwitch(t, 'private-network', false);
  const p = parsePolicy(t);
  assert.equal(p.tools.get('fetch')!.action, 'deny');
  assert.equal(p.tools.get('send_email')!.confirm, true);
  assert.equal(p.tools.get('send_email')!.sink, true, 'other keys stay');
  assert.equal(p.server.allowPrivateNetwork, true);
  t = applySwitch(applySwitch(t, 'tool-deny:fetch', false), 'private-network', true);
  assert.equal(parsePolicy(t).tools.get('fetch')!.action, 'allow');
  assert.equal(parsePolicy(t).server.allowPrivateNetwork, false);
  assert.throws(() => applySwitch(POLICY, 'tool-deny:not_in_policy', true), /unknown switch/);
});

test('ui: the page needs its token and its own host, and every change is audited', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-ui-'));
  writeFileSync(join(dir, 'policy.yaml'), POLICY);
  const ui = await startUi(resolveSetup({ dir }, []), {});
  const { host, hash } = new URL(ui.url);
  const token = new URLSearchParams(hash.slice(1)).get('t')!;
  const send = (method: string, headers: Record<string, string>, body?: string) =>
    new Promise<{ status: number; body: string }>((ok, fail) => {
      const req = request({ host: '127.0.0.1', port: Number(host.split(':')[1]), path: '/api/switches', method, headers: { host, ...headers } }, (res) => {
        let b = '';
        res.on('data', (c) => (b += c)).on('end', () => ok({ status: res.statusCode!, body: b }));
      });
      req.on('error', fail).end(body);
    });
  try {
    assert.equal((await send('GET', {})).status, 403, 'no token');
    assert.equal((await send('GET', { 'x-vantgate-token': token, host: 'evil.example:80' })).status, 421, 'rebinding host');
    const json = { 'x-vantgate-token': token, 'content-type': 'application/json' };
    assert.equal((await send('POST', { 'x-vantgate-token': token, 'content-type': 'text/plain' }, '{"id":"injection","on":false}')).status, 405);
    const r = await send('POST', json, JSON.stringify({ id: 'injection', on: false }));
    assert.equal(r.status, 200);
    assert.equal(JSON.parse(r.body).switches.find((s: { id: string }) => s.id === 'injection').on, false);
    assert.equal(parsePolicy(readFileSync(join(dir, 'policy.yaml'), 'utf8')).onInjection, 'warn');
    assert.match(readFileSync(join(dir, 'audit.jsonl'), 'utf8'), /"event":"policy-change","via":"ui","switch":"injection","on":false/);
    assert.equal((await send('POST', json, JSON.stringify({ id: 'nope', on: true }))).status, 400);
  } finally {
    ui.close();
  }
});
