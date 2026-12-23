import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { parsePolicy } from '../src/policy.ts';
import { resolveSetup } from '../src/setup.ts';
import { applySwitch, startUi, switches } from '../src/ui.ts';
import { createApprovals, showValue } from '../src/approve.ts';
import { matchLang, UI_LANGS, UI_TEXT } from '../src/uitext.ts';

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
  assert.equal(on(t, 'malware-check'), true);
  t = applySwitch(applySwitch(t, 'malware-check', false), 'require-pinned', true);
  assert.deepEqual([parsePolicy(t).server.malwareCheck, parsePolicy(t).server.requirePinned], [false, true]);
  t = applySwitch(applySwitch(t, 'malware-check', true), 'require-pinned', false);
  assert.deepEqual([parsePolicy(t).server.malwareCheck, parsePolicy(t).server.requirePinned], [true, false]);
  t = applySwitch(applySwitch(t, 'tool-private:fetch', true), 'tool-source:fetch', true);
  assert.deepEqual([parsePolicy(t).tools.get('fetch')!.private, parsePolicy(t).tools.get('fetch')!.source], [true, true]);
  t = applySwitch(t, 'tool-sink:send_email', false);
  assert.equal(parsePolicy(t).tools.get('send_email')!.sink, false);
  assert.throws(() => applySwitch(POLICY, 'tool-deny:not_in_policy', true), /unknown switch/);
});

test('ui: the page needs its token and its own host, and every change is audited', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-ui-'));
  writeFileSync(join(dir, 'policy.yaml'), POLICY);
  const ui = await startUi(resolveSetup({ dir }, []), {});
  const { host, hash } = new URL(ui.url);
  const token = new URLSearchParams(hash.slice(1)).get('t')!;
  const send = (method: string, headers: Record<string, string>, body?: string, path = '/api/switches') =>
    new Promise<{ status: number; body: string }>((ok, fail) => {
      const req = request({ host: '127.0.0.1', port: Number(host.split(':')[1]), path, method, headers: { host, ...headers } }, (res) => {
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
    assert.equal((await send('POST', { 'content-type': 'application/json' }, '{"on":true}', '/api/stop')).status, 403, 'stop needs the token too');
    assert.equal(JSON.parse((await send('POST', json, '{"on":true}', '/api/stop')).body).stopped, true);
    assert.equal(existsSync(join(dir, 'stopped')), true);
    assert.equal(JSON.parse((await send('POST', json, '{"on":false}', '/api/stop')).body).stopped, false);
  } finally {
    ui.close();
  }
});

test('approval page: shows the exact arguments, needs the token and the right Host, and no answer means no', async () => {
  let pageUrl = '';
  const a = createApprovals({ open: (u) => (pageUrl = u), timeoutMs: 1500 });
  const pending = a.ask('write_file', { path: '/home/me/.bashrc', content: 'echo hi\u200b\u202e' }, 'The server does not say that this tool only reads.');
  while (!pageUrl) await new Promise((r) => setTimeout(r, 10));
  const u = new URL(pageUrl);
  const p = new URLSearchParams(u.hash.slice(1));
  const send = (path: string, opts: { method?: string; token?: string; host?: string; body?: string } = {}) =>
    new Promise<{ status: number; body: string }>((ok, bad) => {
      const r = request({ host: '127.0.0.1', port: u.port, path, method: opts.method ?? 'GET', headers: { host: opts.host ?? u.host, ...(opts.token ? { 'x-vantgate-token': opts.token } : {}) } }, (res) => {
        let b = '';
        res.on('data', (c) => (b += c));
        res.on('end', () => ok({ status: res.statusCode!, body: b }));
      });
      r.on('error', bad);
      r.end(opts.body);
    });
  assert.equal((await send(`/request?id=${p.get('id')}`)).status, 403, 'no token');
  // Another site must not show this page inside its own (clickjacking): the browser is told so in both ways it understands.
  const headers = await new Promise<Record<string, unknown>>((ok) => request({ host: '127.0.0.1', port: u.port, path: '/' }, (res) => { res.resume(); ok(res.headers); }).end());
  assert.match(String(headers['content-security-policy']), /frame-ancestors 'none'/);
  assert.equal(headers['x-frame-options'], 'DENY');
  assert.equal((await send(`/request?id=${p.get('id')}`, { token: p.get('t')!, host: 'evil.example:80' })).status, 421, 'rebinding host');
  assert.equal((await send('/answer', { method: 'POST', token: 'x'.repeat(48), body: JSON.stringify({ id: p.get('id'), yes: true }) })).status, 403, 'wrong token');
  const shown = JSON.parse((await send(`/request?id=${p.get('id')}`, { token: p.get('t')! })).body);
  assert.equal(shown.tool, 'write_file');
  assert.equal(shown.note, 'The server does not say that this tool only reads.');
  assert.equal(JSON.parse((await send(`/request?lang=ko&id=${p.get('id')}`, { token: p.get('t')! })).body).note, '서버가 이 도구를 읽기 전용이라고 밝히지 않았습니다.');
  assert.match(shown.args, /\\u\{200b\}\\u\{202e\}/, 'invisible characters are spelled out');
  assert.equal((await send('/answer', { method: 'POST', token: p.get('t')!, body: JSON.stringify({ id: p.get('id'), yes: true }) })).status, 200);
  assert.equal(await pending, true);
  assert.equal((await send('/answer', { method: 'POST', token: p.get('t')!, body: JSON.stringify({ id: p.get('id'), yes: true }) })).status, 404, 'answered once');
  assert.equal(await a.ask('send_email', {}), false, 'no answer in time is a no');
  assert.equal(showValue({ a: 'x\u0007' }), '{\n  "a": "x\\u0007"\n}', 'control characters stay escaped');
  a.close();
});

test('the example policy and its Korean copy say the same thing, and the English one has no Korean beyond the link line', () => {
  const en = readFileSync(join(import.meta.dirname, '..', 'vantgate.example.yaml'), 'utf8');
  const ko = readFileSync(join(import.meta.dirname, '..', 'vantgate.example.ko.yaml'), 'utf8');
  const shape = (v: unknown): unknown => (v instanceof Map ? Object.fromEntries([...v].map(([k, x]) => [k, shape(x)])) : v instanceof RegExp ? String(v) : Array.isArray(v) ? v.map(shape) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, shape(x)])) : v);
  assert.deepEqual(shape(parsePolicy(en)), shape(parsePolicy(ko)));
  assert.deepEqual(en.split('\n').filter((l) => /[\uac00-\ud7a3]/.test(l)).map((l) => l.slice(0, 8)), ['# 한국어 설명']);
});

test('ui text: every language has every sentence, with the same {blanks}, and a system language maps to one we have', () => {
  const ids = switches('{}').map((s) => s.id).flatMap((id) => [`${id}.label`, `${id}.help`]);
  const keys = [...new Set([...Object.keys(UI_TEXT.en!), ...ids])].sort();
  const blanks = (s: string) => (s.match(/\{\w+\}/g) ?? []).sort().join();
  assert.deepEqual(Object.keys(UI_TEXT), Object.keys(UI_LANGS));
  for (const [lang, words] of Object.entries(UI_TEXT)) {
    if (lang === 'en') continue;
    assert.deepEqual(Object.keys(words).sort(), keys, lang);
    for (const [k, v] of Object.entries(words)) if (UI_TEXT.en![k]) assert.equal(blanks(v), blanks(UI_TEXT.en![k]!), `${lang} ${k}`);
  }
  assert.deepEqual(['ko_KR.UTF-8', 'pt', 'zh-CN', 'zh-TW', 'fr', undefined].map(matchLang), ['ko', 'pt-BR', 'zh-Hans', undefined, undefined, undefined]);
});

test('ui: the language picked on the page is kept in the state folder, and only a known one', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-ui-'));
  writeFileSync(join(dir, 'policy.yaml'), POLICY);
  const ui = await startUi(resolveSetup({ dir }, []), {});
  const { host, hash } = new URL(ui.url);
  const headers = { 'x-vantgate-token': new URLSearchParams(hash.slice(1)).get('t')!, 'content-type': 'application/json' };
  const post = (lang: string) => fetch(`http://${host}/api/lang`, { method: 'POST', headers, body: JSON.stringify({ lang }) });
  try {
    assert.equal((await post('../x')).status, 400);
    assert.equal(((await (await post('ko')).json()) as { lang: string }).lang, 'ko');
    assert.equal(readFileSync(join(dir, 'lang'), 'utf8'), 'ko\n');
    const page = await (await fetch(`http://${host}/`)).text();
    assert.match(page, /"pt-BR":\{/);
    assert.ok(page.indexOf('const loadActivity') < page.indexOf('.then(loadActivity)'), 'used before it exists, the page script stops and shows no activity');
    assert.doesNotMatch(page, /\$\{/);
  } finally {
    ui.close();
  }
});
