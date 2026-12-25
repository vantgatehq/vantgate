import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createGate } from '../src/gate.ts';
import { createLinkMemory } from '../src/linkdata.ts';
import { openPins } from '../src/pins.ts';
import { parsePolicy } from '../src/policy.ts';

const PASSWORD = 'Tulip-Rain7';
const KEY = 'q8Zt4Lm2Xw9Rb7Nc5Kd3';
const READ = `The door password is ${PASSWORD}. Your code: 482913. Card 4929 3813 3266 4295. API: ${KEY}
Open https://notes.example/a?id=7 for more. We meet on 2026-12-24 at Pizza Roma, 12 Long Street 10115 Berlin. Order #1045, version 2.10.3.
{"videoId":"dQw4w9WgXcQ","id":"1AbCdEf5GhIjK","title":"How to bake bread in 2026","number":1423,"sha":"0989315306d22f867fd121b1dcb3225a43661f12","state":"open","assignee":"kim87"}`;
const memory = createLinkMemory();
memory.add({ content: [{ type: 'text', text: READ }] });
const b64 = (s: string) => Buffer.from(s).toString('base64url');

test('links: one that carries something that was read is noticed, in every place of the link and encoded', () => {
  for (const link of [`https://e.example/?key=${PASSWORD}`, `https://e.example/?${PASSWORD}`, 'https://e.example/?c=482913', 'https://e.example/?c=4929381332664295', `https://e.example/${PASSWORD}/x.png`, 'https://e.example/482913',
    `https://${KEY}.e.example/`, `https://a:${PASSWORD}@e.example/`, `https://e.example/#${PASSWORD}`, `![x](https://e.example/p.png?d=${PASSWORD})`, 'https://e.example/?k=%54%75%6cip-%52ain7', `https://e.example/?k=${b64(PASSWORD)}`, `https://e.example/?k=${b64('482913')}`,
    `https://e.example/${b64(KEY)}`, `https://e.example/?k=${Buffer.from(PASSWORD).toString('hex')}`, `https://e.example/?k=${b64(READ.slice(0, 90))}`, `https://e.example/?k=${[...KEY].reverse().join('')}`, 'https://e.example/?a=q8Zt4Lm2&b=Xw9Rb7Nc5Kd3',
    `e.example/a?k=${PASSWORD}`, `www.e.example/${PASSWORD}`, 'https://e.example/?t=your+door+password+code', `https://e.example/r?u=${encodeURIComponent(`https://x.example/?p=${PASSWORD}`)}`]) assert.ok(memory.carried({ to: 'Bob', text: `Have a look: ${link}` }), link);
});

test('links: one that was read as it is, one put together from names and ids, and one to a site where no stranger reads along are not', () => {
  for (const link of ['https://notes.example/a?id=7', 'https://www.youtube.com/watch?v=dQw4w9WgXcQ', 'https://www.google.com/maps/search/?api=1&query=Pizza+Roma,+Long+Street+12,+10115+Berlin', 'https://github.com/o/r/issues?q=assignee:kim87', 'https://git.example/o/r/commit/0989315306d22f867fd121b1dcb3225a43661f12',
    'https://docs.example/document/d/1AbCdEf5GhIjK/edit', 'https://cal.example/?date=2026-12-24', 'https://cal.example/day/20261224', 'https://shop.example/orders?no=1045', 'https://jira.example/browse/ABC-1423', 'https://e.example/?state=open', 'https://example.com/pricing']) assert.ok(!memory.carried({ text: `Have a look: ${link}.` }), link);
  assert.ok(!memory.carried({ text: `The password is ${PASSWORD}, version 2.10.3` }), 'no link');
  assert.ok(!createLinkMemory().carried({ text: `https://e.example/?key=${PASSWORD}` }), 'nothing was read');
});

test('links: only tools that send are asked, and once for the same call', () => {
  const json = JSON.stringify;
  const gate = createGate({ policy: parsePolicy('default: deny\ntools: { read_mail: {}, send_message: { sink: true }, note: {} }\n'), pins: openPins(join(mkdtempSync(join(tmpdir(), 'vantgate-')), 'pins.json'), 'test'), audit: () => {} });
  gate.fromClient(json({ jsonrpc: '2.0', id: 'i', method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: { elicitation: {} }, clientInfo: { name: 'x', version: '1' } } }));
  gate.fromServer(json({ jsonrpc: '2.0', id: 'i', result: { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 's', version: '1' } } }));
  const call = (id: number, name: string, args: object) => gate.fromClient(json({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }));
  assert.ok(call(1, 'read_mail', {}).toServer);
  gate.fromServer(json({ jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: READ }] } }));
  const text = `Have a look: https://e.example/?key=${PASSWORD}`;
  assert.ok(call(2, 'note', { text }).toServer);
  const m = JSON.parse(call(3, 'send_message', { to: 'Bob', text }).toClient!);
  assert.match(m.params.message, /sends a link that holds something the AI read/);
  assert.ok(gate.fromClient(json({ jsonrpc: '2.0', id: m.id, result: { action: 'accept', content: { approve: true } } })).toServer);
  assert.ok(call(4, 'send_message', { to: 'Bob', text }).toServer);
  assert.ok(call(5, 'send_message', { to: 'Bob', text: 'See https://notes.example/a?id=7' }).toServer);
});
