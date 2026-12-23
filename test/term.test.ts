import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { KINDS, summarize } from '../src/activity.ts';
import { ACT_TEXT, actText, NOTE_TEXT, noteText } from '../src/acttext.ts';
import { activityView, columns, doctorView, explainView, pickLang, wrap } from '../src/term.ts';
import { UI_TEXT } from '../src/uitext.ts';

test('activity text: every title and advice has all five languages, and commands and policy keys are kept', () => {
  const sentences = [...new Set(KINDS.flatMap((k) => [k[2], k[3]]))];
  assert.deepEqual(Object.keys(ACT_TEXT).sort(), [...sentences].sort());
  // Words a user types or finds in the policy must come through every translation unchanged.
  const fixed = /vantgate [a-z-]+(?: --[a-z-]+)?|\b(?:onInjection: warn|options: true|risky: true|action: allow|perMinute|limits\.\w+|name@1\.2\.3|npmjs\.com|pypi\.org)\b/g;
  for (const s of sentences)
    for (const lang of ['ko', 'ja', 'zh-Hans', 'es', 'pt-BR']) {
      const t = actText(lang, s);
      assert.notEqual(t, s, `${lang}: ${s}`);
      for (const word of s.match(fixed) ?? []) assert.ok(t.includes(word), `${lang} lost "${word}" in: ${s}`);
    }
  assert.equal(actText('fr', 'Errors inside Vantgate'), 'Errors inside Vantgate');
});

test('approval notes: every fixed note of the gate is translated, and no translation is of a sentence that is gone', () => {
  const source = ['gate', 'invented', 'used', 'young'].map((f) => readFileSync(join(import.meta.dirname, '..', 'src', `${f}.ts`), 'utf8')).join('\n');
  const notes = [...source.matchAll(/\bnote: '([^']+)'/g)].map((m) => m[1]!);
  assert.ok(notes.length >= 15, `found ${notes.length} notes`);
  for (const s of notes) assert.ok(NOTE_TEXT[s], `no translation: ${s}`);
  for (const [s, words] of Object.entries(NOTE_TEXT)) {
    assert.ok(source.includes(s), `not in the source any more: ${s}`);
    assert.equal(words.filter(Boolean).length, 5, s);
  }
  assert.equal(noteText('en', notes[0]!), notes[0]);
  // What a policy line or a project says is shown as it is, even when it looks like a replacement pattern.
  assert.equal(noteText('ko', 'Before that: The policy file was changed:\n+ a: $& Yes means you did this yourself.'), '먼저 확인하세요. 정책 파일이 바뀌었습니다:\n+ a: $& 허용하면 이 변경을 직접 했다는 뜻이 됩니다.');
});

test('Chinese text uses full-width punctuation beside Chinese characters', () => {
  for (const s of [...Object.values(UI_TEXT['zh-Hans']!), ...[ACT_TEXT, NOTE_TEXT].flatMap((of) => Object.values(of).map((w) => w[2]))]) assert.doesNotMatch(s, /[\u4e00-\u9fff][,:;?!(]|[,:;?!)][\u4e00-\u9fff]/, s);
});

test('terminal: wrapping counts wide characters, doctor lines are aligned and counted, activity is translated', () => {
  assert.equal(columns('도구 a'), 6);
  assert.deepEqual(wrap('one two three', 7), ['one two', 'three']);
  assert.ok(wrap('这是一个很长的句子,需要换行。', 10).every((l) => columns(l) <= 10));
  let out = '';
  const view = doctorView((t) => (out += t));
  for (const l of ['[ ok ] policy loads without errors', '[warn] tool get_weather: hidden', '[FAIL] secrets: missing', '', 'What this covers', '[info]   fetch_page: { source: true }']) view.line(l);
  view.end();
  const plain = out.replace(/\x1b\[[0-9;]*m/g, '');
  assert.match(plain, /^ {2}ok {4}policy loads without errors\n {2}warn {2}get_weather {15}hidden\n {2}FAIL {2}secrets: missing\n\nWhat this covers\n {8}fetch_page: \{ source: true \}\n\n1 failed {3}1 warning {3}1 ok\n$/);

  const now = Date.now();
  const log = [{ event: 'call', decision: 'block', reason: 'tool is not listed in the policy', tool: 'delete\u202enote' }, { event: 'call', decision: 'allow', tool: 'x' }].map((e) => JSON.stringify({ ...e, ts: new Date(now).toISOString() })).join('\n');
  const ko = activityView(summarize(log, now - 1000), 7, 'ko').replace(/\x1b\[[0-9;]*m/g, '');
  assert.match(ko, /최근 7일\n2 도구 호출 {3}1 막음/);
  assert.match(ko, /정책에 없는 도구\n {7}delete\\u\{202e\}note\n {7}필요한 도구라면/);
  assert.match(activityView(summarize(log, now - 1000), 7, 'en').replace(/\x1b\[[0-9;]*m/g, ''), /Tools that are not in your policy/);
  const [head, row] = ko.split('\n').slice(ko.split('\n').findIndex((l) => l.startsWith('날짜')));
  assert.equal(columns(head!), columns(row!), 'the table lines up with wide letters');
  assert.match(explainView({ verdict: 'BLOCKED', why: 'this tool is denied by the policy.' }, 'run_query', '/p/policy.yaml').replace(/\x1b\[[0-9;]*m/g, ''), /^BLOCKED {2}run_query\n {2}why {5}this tool is denied by the policy\.\n {2}policy {2}\/p\/policy\.yaml\n/);
});

test('terminal language: the flag, then VANTGATE_LANG, then the settings page choice', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-lang-'));
  const before = process.env.VANTGATE_LANG;
  try {
    delete process.env.VANTGATE_LANG;
    writeFileSync(join(dir, 'lang'), 'ja\n');
    assert.equal(pickLang(dir), 'ja');
    process.env.VANTGATE_LANG = 'es_ES.UTF-8';
    assert.equal(pickLang(dir), 'es');
    assert.equal(pickLang(dir, 'pt'), 'pt-BR');
    assert.equal(pickLang(dir, 'xx'), 'es', 'an unknown flag falls through');
  } finally {
    if (before === undefined) delete process.env.VANTGATE_LANG;
    else process.env.VANTGATE_LANG = before;
  }
});
