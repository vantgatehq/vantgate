import assert from 'node:assert/strict';
import { test } from 'node:test';
import { unwrapConfig, wrapConfig } from '../src/configs.ts';
import { applyEdits, parseText, setMembers } from '../src/jsontext.ts';

test('config text: read like JSON.parse, plus comments and trailing commas', () => {
  for (const t of ['{}', '[]', ' {"a":[1,-0,1.5e3,"\\u00e9\\n",true,null,{"b":{}}],"a":2} ', '"x"', '{"__proto__":{"a":1},"2":0,"1":0}', '[[[[]]]]', '"\\ud800"']) assert.deepEqual(parseText(t).value, JSON.parse(t), t);
  // The same on every computer, not where its stack happens to end.
  assert.equal(parseText('['.repeat(200) + ']'.repeat(200)).start, 0);
  assert.throws(() => parseText('['.repeat(201) + ']'.repeat(201)), /not valid JSON/);
  assert.deepEqual(parseText('\uFEFF// a\n{ /* b */ "x, }": "// no", "y": [1, /* ] */ 2,], }\n// end').value, { 'x, }': '// no', y: [1, 2] });
  for (const t of ['', '{', '{"a"}', '{"a":}', '[1 2]', '[,]', '{"a":1,,}', "{'a':1}", '{a:1}', '01', '1.', '"a\nb"', '"\\x"', '[1] x', '/* open', 'nul', '['.repeat(1e5)]) assert.throws(() => parseText(t), /^Error: not valid JSON$/, t.slice(0, 20));
  // Never slower than the file is long: a client's own file holds megabytes.
  const start = performance.now();
  parseText(`{"a": "${'\\"'.repeat(1e6)}", "b": [${'1,'.repeat(3e5)}], ${'/* x */ '.repeat(1e5)} }`);
  assert.throws(() => parseText('/*'.repeat(2e5)));
  assert.ok(performance.now() - start < 5000);
});

test('config text: members are changed, added and taken out without touching the rest', () => {
  const set = (t: string, s: Record<string, string | undefined>) => applyEdits(t, setMembers(t, parseText(t), s));
  assert.equal(set('{ "a": 1, "b": 2 }', { a: undefined }), '{ "b": 2 }');
  assert.equal(set('{ "a": 1, "b": 2 }', { b: undefined }), '{ "a": 1 }');
  assert.equal(set('{ "a": 1, "b": 2, "c": 3, }', { b: undefined, c: undefined, d: '4' }), '{ "a": 1, "d": 4, }');
  assert.equal(set('{\n  "a": 1\n}', { a: undefined, b: '2', c: '3' }), '{\n  "b": 2,\n  "c": 3\n}');
  assert.equal(set('{ "a": 1, "a": 2 }', { a: '3' }), '{ "a": 1, "a": 3 }');
  assert.equal(set('{ "a": 1, "x": 0, "a": 2 }', { a: undefined }), '{ "x": 0 }');
  assert.equal(set('{}', { a: '1' }), '{ "a": 1}');
  // Every choice of changes on every small object gives what the same changes give on the value.
  const keys = ['a', 'b', 'c', 'd'];
  for (const [open, comma, close] of [['{', ',', '}'], ['{\n\t', ',\n\t', '\n}'], ['{ ', ' /* , */ , ', ', }']])
    for (let have = 1; have < 16; have++)
      for (let c = 0; c < 81; c++) {
        const members = keys.filter((_, i) => have & (1 << i));
        const t = open + members.map((k) => `"${k}": "old"`).join(comma) + close;
        const want = Object.fromEntries(members.map((k) => [k, 'old']));
        const change: Record<string, string | undefined> = {};
        keys.forEach((k, i) => {
          const what = Math.floor(c / 3 ** i) % 3;
          if (what === 1) (change[k] = '"new"'), (want[k] = 'new');
          if (what === 2) (change[k] = undefined), delete want[k];
        });
        assert.deepEqual(parseText(set(t, change)).value, want, `${t} ${JSON.stringify(change)}`);
      }
});

test('wrap: comments, numbers, order and spacing stay, and undo gives back every byte', () => {
  const text = '\uFEFF// mine\r\n{\r\n\t"id": 1234567890123456789, "order": {"10": 1.0, "2": "\\u00e9"},\r\n\t"mcpServers": {\r\n\t\t"a": { "command": "node", /* first */ "args": ["a.js", 8080], },\r\n\t\t"b": { "command": "x" }, // none\r\n\t\t"c": { "type": "streamableHttp", "url": "https://a.example/mcp", "headers": {} },\r\n\t},\r\n}\r\n';
  for (const platform of ['linux', 'win32'] as const) {
    const done = wrapConfig(text, platform);
    assert.deepEqual(done.wrapped, ['a', 'b', 'c']);
    for (const kept of ['\uFEFF// mine\r\n', '1234567890123456789, "order": {"10": 1.0, "2": "\\u00e9"}', '/* first */', '// none']) assert.ok(done.text.includes(kept), kept);
    assert.equal(wrapConfig(done.text, platform).text, done.text);
    assert.equal(unwrapConfig(done.text, 'x', platform, ['{ broken', text]).text, text);
    // Without a copy, or when the entry was changed since, the server still comes back from its command line.
    const changed = done.text.replace('"command": ', '"env": {"NEW": "1"}, "command": ');
    assert.deepEqual(parseText(unwrapConfig(changed, 'x', platform, [text]).text).value, { id: 1234567890123456789, order: { 2: 'é', 10: 1 }, mcpServers: { a: { env: { NEW: '1' }, command: 'node', args: ['a.js', 8080] }, b: { command: 'x' }, c: { type: 'streamableHttp', url: 'https://a.example/mcp', headers: {} } } });
    assert.deepEqual(parseText(unwrapConfig(done.text, 'x', platform).text).value, { id: 1234567890123456789, order: { 2: 'é', 10: 1 }, mcpServers: { a: { command: 'node', args: ['a.js', 8080] }, b: { command: 'x', args: [] }, c: { type: 'http', url: 'https://a.example/mcp' } } });
  }
});
