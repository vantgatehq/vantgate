// Defects that other MCP proxies and clients fixed in late 2026, tried here.
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test } from 'node:test';
import { addressProblem, createHttpUpstream } from '../src/http.ts';
import { ruleFor } from '../src/learn.ts';
import { riskOf } from '../src/outgoing.ts';
import { maskPersonal } from '../src/privacy.ts';

test('an IPv4 address written inside an IPv6 one is checked as what it is', async () => {
  const at = (address: string, allowPrivate = false) => addressProblem('https://x.example/', allowPrivate, async () => [{ address, family: 6 }]);
  for (const a of ['64:ff9b::a9fe:a9fe', '64:ff9b::169.254.169.254', '2002:a9fe:a9fe::1', '::169.254.169.254', '::ffff:0:a9fe:a9fe', '::ffff:169.254.169.254', '::ffff:a9fe:a9fe', '64:ff9b::c000:c0'])
    assert.match((await at(a, true)) ?? '', /metadata/, a);
  for (const a of ['64:ff9b::7f00:1', '2002:7f00:1::', '::127.0.0.1', '::1']) assert.match((await at(a)) ?? '', /this machine/, a);
  for (const a of ['64:ff9b::a00:1', '2002:c0a8:101::1', 'fec0::1', '64:ff9b:1::808:808']) {
    assert.match((await at(a)) ?? '', /private/, a);
    assert.equal(await at(a, true), undefined, a);
  }
  // Networks with IPv6 only reach every IPv4 server through NAT64.
  for (const a of ['64:ff9b::808:808', '2002:808:808::1', '2606:4700::1111', '2001:db8::1', '::ffff:8.8.8.8']) assert.equal(await at(a), undefined, a);
  assert.match((await addressProblem('https://[64:ff9b::a9fe:a9fe]/', true)) ?? '', /metadata/);
});

const KEY = 'ghp_' + 'aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2';
const b64 = (s: string) => Buffer.from(s).toString('base64');
const each = (s: string, f: (c: number) => string) => [...s].map((c) => f(c.codePointAt(0)!)).join('');

test('a key encoded more than once, or in letters that do not show, is hidden in results and asked about in calls', () => {
  const forms = {
    twice: b64(b64(KEY)),
    'three times': b64(b64(b64(KEY))),
    'hex of base64': Buffer.from(b64(KEY)).toString('hex'),
    'percent twice': each(KEY, (c) => `%25${c.toString(16)}`),
    'program text': each(KEY, (c) => `\\u00${c.toString(16)}`),
    'program text, short': each(KEY, (c) => `\\x${c.toString(16)}`),
    'tag characters': each(KEY, (c) => String.fromCodePoint(0xe0000 + c)),
    'full width': each(KEY, (c) => String.fromCodePoint(0xfee0 + c)),
  };
  for (const [name, text] of Object.entries(forms)) {
    const r = maskPersonal(`note: ${text} end`, ['credentials']);
    assert.equal(r.count, 1, name);
    assert.ok(!r.text.includes(text) && r.text.includes('note: ') && r.text.endsWith(' end'), name);
    assert.equal(riskOf({ body: text }), 'secret', name);
  }
  for (const text of [b64(b64('just an ordinary sentence about nothing at all')), 'C:\\users\\x64\\update\\file_name_long.txt', '\u{e0067}\u{e0062}', 'ＡＢＣ ordinary full width text １２３'])
    assert.deepEqual(maskPersonal(text, ['credentials']), { text, count: 0 });
});

test('a card number is hidden whatever number stands next to it', () => {
  const HID = '[card hidden by vantgate]';
  for (const [text, want] of [
    ['4111 1111 1111 1111 123', `${HID} 123`],
    ['4111111111111111 12/29', `${HID} 12/29`],
    ['4111-1111-1111-1111 03', `${HID} 03`],
    ['1 4111 1111 1111 1111', `1 ${HID}`],
    ['2024 4111 1111 1111 1111 03', `2024 ${HID} 03`],
    ['378282246310005 1234', `${HID} 1234`],
    ['3782 822463 10005 1234', `${HID} 1234`],
  ]) assert.equal(maskPersonal(text!, ['card']).text, want);
  for (const text of ['4111 1111 1111 1112 123', '4000 1234 5678 9010 11', 'id 550e8400-4111-1111-1111-111111111111', '4111.1111.1111.1111 2'])
    assert.equal(maskPersonal(text, ['card']).count, 0, text);
});

test('a tool that reads and sends counts as one that sends', () => {
  for (const n of ['get_and_send_email', 'get-and-send-email', 'read_then_upload', 'list_and_forward_messages', 'fetch_and_post']) assert.equal(ruleFor(n, false).rule.sink, true, n);
  for (const n of ['get_messages', 'search_emails', 'list_posts', 'search_and_get_messages', 'get_command_and_control', 'read_text_file']) assert.equal(ruleFor(n, false).rule.sink, undefined, n);
});

test('http: the media type of an answer is read in any case', async () => {
  const server = createServer((_, res) => res.writeHead(200, { 'content-type': 'Text/Event-Stream' }).end('data: {"jsonrpc":"2.0","id":1,"result":{}}\n\n')).listen(0, '127.0.0.1');
  await once(server, 'listening');
  const got = await new Promise<string>((ok) => createHttpUpstream({ url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/`, maxMessageBytes: 1000, onMessage: ok }).send('{"jsonrpc":"2.0","id":1,"method":"ping"}'));
  server.close();
  assert.deepEqual(JSON.parse(got).result, {});
});

// Text without any of the parts in HINTS is not looked at further, so every format must have its part there.
const KEYS = [
  '"SecretAccessKey" : "' + 'aB3dE5fG7h'.repeat(4) + '"', 'AWS_SECRET_ACCESS_KEY=' + 'aB3dE5fG7h'.repeat(4), 'ya29.c.' + 'aB3dE5fG7h'.repeat(12),
  'AKIA' + 'Q7'.repeat(8), 'ASIA' + 'Q7'.repeat(8), 'ABIA' + 'Q7'.repeat(8), 'ACCA' + 'Q7'.repeat(8),
  'AWS_Secret_Access_Key = ' + 'aB3/'.repeat(10), 'gho_' + 'aB3d'.repeat(9), 'ghu_' + 'aB3d'.repeat(9), 'ghs_' + 'aB3d'.repeat(9), 'ghr_' + 'aB3d'.repeat(9), KEY,
  'github_pat_' + 'aB3d'.repeat(16), 'glpat-' + 'aB3d'.repeat(6), ...[...'abposr'].map((c) => `xox${c}-${'1a2B'.repeat(5)}`),
  'sk_live_' + 'aB3d'.repeat(6), 'rk_test_' + 'aB3d'.repeat(6), 'sk-ant-api03-' + 'aB3d'.repeat(10), 'sk-proj-' + 'aB3d'.repeat(10), 'sk-' + 'aB3d'.repeat(10),
  'AIza' + 'aB3d5'.repeat(7), 'npm_' + 'aB3d'.repeat(9), 'eyJhbGciOiJI.eyJzdWIiOiIx.SflKxwRJSMeKKF2Q', '-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----',
  'AccountKey=' + 'aB3d'.repeat(12), 'authorization: bearer ' + 'aB3d'.repeat(6), 'Authorization: Bearer ' + 'aB3d'.repeat(6), 'postgres://admin:hunter22x@db.example', 'HTTPS://u:s3cr3tpw@h.example',
  'hf_' + 'aB3d'.repeat(9), `SG.${'aB3d5f7h9k1'.repeat(2)}.${'aB3d5f7h9k1m3p5r7t9v1'.repeat(2)}x`, ...['at', 'ss', 'ca', 'pa'].map((c) => `shp${c}_${'a1b2'.repeat(8)}`),
  ...[...'opr'].map((c) => `do${c}_v1_${'a1b2'.repeat(16)}`), 'pypi-AgEIcHlwaS5vcmc' + 'aB3d'.repeat(13), '123456789:AA' + 'aB3'.repeat(11), 'SK' + 'a1b2'.repeat(8), 'key-' + 'a1b2'.repeat(8),
  'sq0atp-' + 'aB3d'.repeat(6), 'sq0csp-' + 'aB3d'.repeat(6), 'dapi' + 'a1b2'.repeat(8), 'lin_api_' + 'aB3d'.repeat(10), ...['st', 'ct', 'sa', 'scim', 'audit'].map((c) => `dp.${c}.${'aB3d'.repeat(10)}`),
  'gsk_' + 'aB3d'.repeat(13), 'r8_' + 'aB3d5'.repeat(7) + 'a1', 'xai-' + 'aB3d'.repeat(20),
];

test('every key format is found alone, in a sentence, encoded and written backwards', () => {
  const turned = (s: string) => s.split('').reverse().join('');
  for (const key of KEYS) {
    const found = (text: string) => maskPersonal(text, ['credentials']).count;
    for (const [form, text] of Object.entries({ alone: key, sentence: `note: ${key} end`, base64: b64(key), hex: Buffer.from(key).toString('hex'), backwards: turned(key), 'backwards in a sentence, with an emoji': `한글 😀 ${turned(key)} end` }))
      assert.ok(found(text) > 0, `${form}: ${key.slice(0, 12)}`);
  }
  assert.equal(maskPersonal(`한글 😀 ${turned(KEY)} 끝 😀`, ['credentials']).text, '한글 😀 [credentials hidden by vantgate] 끝 😀');
});
