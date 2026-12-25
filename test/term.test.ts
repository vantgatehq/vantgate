import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { activityText, KINDS, summarize } from '../src/activity.ts';
import { comesFrom } from '../src/outgoing.ts';
import { ACT_TEXT, actText, NOTE_TEXT, noteText } from '../src/acttext.ts';
import { doctorSummary, learnText, setupView, when } from '../src/summary.ts';
import { activityView, columns, doctorView, explainView, pickLang, wrap } from '../src/term.ts';
import { inFiles, inFileWhy } from '../src/gate.ts';
import { runs } from '../src/invented.ts';
import { fill, UI_TEXT } from '../src/uitext.ts';
import { askYoung } from '../src/young.ts';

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
  for (const s of notes) {
    assert.ok(NOTE_TEXT[s], `no translation: ${s}`);
    assert.ok(s.length <= 74, `cut in a window of 80 columns: ${s}`);
  }
  for (const [s, words] of Object.entries(NOTE_TEXT)) {
    assert.ok(source.replaceAll("\\'", "'").includes(s), `not in the source any more: ${s}`);
    assert.equal(words.filter(Boolean).length, 5, s);
  }
  assert.equal(noteText('en', notes[0]!), notes[0]);
  // A note written another way would not be found above, and would reach the page in English.
  assert.doesNotMatch(source, /\bnote: (?:"|`(?!\$\{))/);
  // What a policy line or a project says is shown as it is, even when it looks like a replacement pattern.
  assert.equal(noteText('ko', 'The policy file was changed:\n+ a: $& \n'), '정책 파일이 바뀌었습니다:\n+ a: $& \n');
});

test('questions: wherever the hook asks from, the first line is the same and says what is allowed', () => {
  for (const f of ['src/hook.ts', 'src/start.ts', 'plugins/vantgate/hooks/check.mjs']) {
    const source = readFileSync(join(import.meta.dirname, '..', f), 'utf8');
    assert.ok(source.includes("Vantgate: allow this command? Say no if unsure.\\n"), f);
    assert.doesNotMatch(source, /Allow it only if/, f);
  }
});

type Lines = Parameters<typeof inFiles>[0];
const RISKY: Lines[number]['risk'][] = ['deletes-all', 'switches-off', 'runs-download', 'hidden-code', 'hidden-command', 'sends-file', 'sends-env', 'whole-repo', 'rewrites-branch', 'makes-public', 'cloud-keys', 'shows-login', 'unread', 'wants-logins', 'key-file'];

test('question about project files: the worst danger stands in the first line or the next, and every line fits in Claude Code', () => {
  const line = (risk: Lines[number]['risk']) => ({ where: 'scripts/x.sh line 2', risk, from: [] });
  const short = (risk: Lines[number]['risk']) => inFileWhy([line(risk)]).short.replace('starts a file that ', '');
  // Every set of up to three, the gravest last in the files.
  for (let set = 1; set < 2 ** RISKY.length; set++) {
    const risks = RISKY.filter((_, i) => set & (1 << i));
    if (risks.length > 3) continue;
    const why = inFileWhy(risks.toReversed().map(line));
    const shown = why.ask!.split('\n');
    assert.ok(shown.every((l) => l.length <= 74), why.ask);
    assert.ok(shown.slice(0, 2).join(' ').includes(short(risks[0]!)), why.ask);
    assert.ok(shown.length <= 3, why.ask);
    for (const r of risks) assert.ok(why.ask!.includes(short(r)), why.ask);
    assert.ok(why.note.split('\n')[1]!.length < 120 && why.reason === 'runs a project file with a risky line in it');
  }
  assert.equal(inFileWhy([line('deletes-all')]).ask, 'A project file it starts deletes a whole home folder or drive.\nDo you trust it? See scripts/x.sh line 2.');
  assert.equal(inFileWhy([line('key-file'), line('deletes-all')]).ask, 'It starts scripts/x.sh, with 2 risks:\ndeletes a whole home folder or drive; names a key file.');
  assert.match(inFileWhy([line('key-file'), { ...line('unread'), where: 'y.sh' }]).ask!, /^A project file it starts has 2 risks: could not be read; names a key file\.$/);
  assert.equal(inFileWhy([{ where: 'What it runs', risk: 'unread', from: [] }]).ask, 'A project file it starts could not be read.\nDo you trust it?');
});

test('approval notes: what is put together at the time of the call is translated too, and no English is left', () => {
  const pkg = (name: string, hours: number, more = {}) => ({ name, release: { version: '1.2.0', hours, ...more } }) as Parameters<typeof askYoung>[0][number];
  const own = (...what: string[]) => runs({ key: '', what });
  const seven = [0, 1, 2, 3, 4, 5, 6].map((i) => pkg(`p${i}`, i));
  const young = 'It installs a package less than 30 days old. Fake ones are often that new.';
  const notes = [
    askYoung([pkg('axios', 5)]),
    askYoung([pkg('axios', 0, { closes: 'GHSA-1-2-3', unsafe: '1.1.0' }), pkg('left-pad', 1)]),
    `${young}\n${askYoung(seven)}\n${own('files that Vantgate could not read')}`,
    own('.npmrc: names another package registry, https://npm.example.org/, so the public one was not asked whether the packages exist', 'uv.lock: holds hidden letters', 'a.json: too large for Vantgate to read', 'b: 1', 'c: 2', 'd: 3'),
    `First: Vantgate's settings changed. Say yes only if you changed them.\nThe policy file was changed: (the same lines in another order) The list of approved tools of this server was deleted.`,
    askYoung([pkg('axios', 23)]),
    'The policy file was changed:\n- a\n+ b\n(and 3 more lines)\n',
    `Hardly anyone downloaded this package last week. Do you know it?\nThat is a, b, c and 2 more.\n${young}\nThat is @a/b.`,
    ...RISKY.map((risk) => inFiles([{ where: 'a/b.sh line 12', risk, from: risk === 'runs-download' ? ['e.example/i.sh'] : [] }])),
    inFiles([...Array.from({ length: 5 }, (_, i) => ({ where: `x.sh line ${i}`, risk: 'deletes-all' as const, from: [] })), { where: 'What it runs', risk: 'unread', from: [] }]),
    ...[['e.example/i.sh'], ['a.example/1', ''], [''], ['a.example/1', 'b.example/2', 'c.example/3', 'd.example/4']].map((a) => comesFrom(a).trim()),
  ];
  for (const lang of ['ko', 'ja', 'zh-Hans', 'es', 'pt-BR'])
    for (const note of notes) {
      const text = noteText(lang, note);
      assert.doesNotMatch(text, /\b(?:the|is|are|it|installs|with|that|which|more|for|has|out|not|was|hours?|files|names|holds|lines)\b/i, `${lang}: ${text}`);
      assert.equal(text.split('\n').length, note.split('\n').length);
    }
  assert.equal(noteText('ko', notes[1]!).split('\n')[0], '설치하는 것: axios 1.2.0 (나온 지 1시간이 안 됨; 1.1.0의 보안 구멍(GHSA-1-2-3)을 막은 버전), left-pad 1.2.0 (나온 지 1시간).');
  assert.equal(noteText('es', askYoung(seven)).split('\n')[0]!.slice(-41), 'p4 1.2.0 (publicada hace 4 horas) y 2 más.'.slice(-41));
  // Lines of the policy, scripts and names stay as they are, and a name cannot bring a replacement pattern with it.
  const line = '+ note: It installs a $1 $& (out for 5 hours).';
  assert.ok(noteText('ko', `The policy file was changed:\n${line}\n`).includes(line));
  assert.ok(noteText('ja', own('package.json: postinstall runs node $1 $&.js')).endsWith('\npackage.json: postinstall runs node $1 $&.js.'));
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

const bare = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, '').replace(/\n +/g, ' '); // wrapped lines joined
const two = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, '').split('\n').slice(0, 2);

test('doctor in short: the first line says whether the servers are protected, the second what to do', () => {
  const look = (names: string[], lines: Record<string, string[]>, { outside = [] as string[], started = true, general = [] as string[], learn = undefined as number | undefined } = {}) => {
    const s = doctorSummary();
    for (const l of general) s.line(l);
    for (const name of names) {
      s.server({ name, pins: `vantgate pins -- ${name}`, started });
      for (const l of lines[name] ?? ['[ ok ] server: x 1.0.0, protocol before 2026-07-28', '[ ok ] tool a: allowed']) s.line(l);
    }
    return s.end(outside, learn);
  };
  assert.deepEqual(two(look(['a', 'b'], {})), ['Protected: all 2 of your MCP servers are behind Vantgate.', 'Nothing to do.']);
  assert.deepEqual(two(look(['a'], {})), ['Protected: your MCP server is behind Vantgate.', 'Nothing to do.']);
  assert.match(two(look(['a'], {}, { started: false }))[0]!, /^Almost: .* no app has used it/);
  assert.deepEqual(two(look(['a'], {}, { outside: ['b'] })), ['Partly protected: 1 of 2 MCP servers is behind Vantgate.', '1 thing to do:']);
  assert.deepEqual(two(look([], {}, { outside: ['b', 'c'] })), ['Not protected: none of your 2 MCP servers is behind Vantgate.', '1 thing to do:']);
  assert.match(two(look([], {}))[0]!, /^No MCP server was found/);
  assert.match(two(look(['a'], {}, { general: ['[FAIL] /p/policy.yaml: default must be allow or deny'] }))[0]!, /^Not working/);
  const none0 = { general: ['[FAIL] no policy file at /p/policy.yaml; run "vantgate setup"'] };
  assert.deepEqual(two(look([], {}, { ...none0, outside: ['b'] })), ['Not protected yet: no MCP server is behind Vantgate.', 'To set it up, run: vantgate setup']);
  assert.match(two(look(['a'], {}, none0))[0]!, /^Not working/);
  assert.match(two(look(['a'], {}, { general: ['[warn] everything is stopped (vantgate stop): every tool call is blocked'] }))[0]!, /^Stopped/);

  const bad = bare(look(['a', 'b', 'c'], {
    a: ['[FAIL] the program x was not found'],
    b: ['[FAIL] server: b 2.0.0 (CHANGED since it was pinned; see vantgate pins), protocol before 2026-07-28'],
    c: ['[warn] tool one: hidden (its definition looks like an injection)', '[warn] tool two: hidden (its definition looks like an injection)', '[warn] tool three: another server in this settings folder has a tool with the same name', '[warn] the server package "c" is not pinned to one exact release; write'],
  }, { outside: ['d\u202e'] }));
  assert.match(bad, /4 things to do:/);
  assert.match(bad, /a: the program x was not found/);
  assert.match(bad, /b: its name or version changed \(now b 2\.0\.0\), so Vantgate blocks it until you approve that\. If you updated it: vantgate pins -- b/);
  assert.match(bad, /c: 2 tools hidden from the AI \(one, two\).*approve: vantgate pins -- c/);
  assert.match(bad, /Notes +Same tool name on two servers[^:]*: three/);
  assert.ok(!bad.includes('\u202e'), 'a name cannot turn the text around');

  // After learning mode ran out nothing works, though every server starts.
  const none = ['[ ok ] server: x 1.0.0', '[info] tool one: not in the policy, so blocked and hidden'];
  const ended = bare(look(['a', 'b'], { a: none, b: [...none, '[ ok ] tool two: allowed'] }, { general: ['[warn] learning mode has ended, so tools the policy does not list are blocked; to keep them'] }));
  assert.match(ended, /1 thing to do: 1\. a: every tool is blocked.*vantgate learn --write.*vantgate learn --start/);
  assert.match(ended, /Works +b \(1 tool, 1 blocked\)/);

  // The same warning of twelve servers is one line, and a time is written as setup and learn write it.
  const names = Array.from({ length: 12 }, (_, i) => `s${i}`);
  const until = Date.now() + 5 * 864e5;
  const many = look(names, Object.fromEntries(names.map((n) => [n, [`[warn] the server package "${n}" is not pinned to one exact release; write`]])), { learn: until });
  assert.ok(many.split('\n').length < 18, many);
  assert.match(bare(many), /No fixed version[^:]*: s0, s1, s2, s3, s4 \+7/);
  assert.ok(bare(many).includes(when(until)) && learnText(until).includes(when(until)));
});

test('activity in short: what to look at is counted, marked and never folded away', () => {
  const now = Date.now();
  const line = (reason: string, i: number) => ({ event: 'call', decision: 'block', reason, tool: `t${i}`, ts: new Date(now - i).toISOString() });
  const reasons = ['tool is not listed in the policy', 'tool is denied by the policy', 'called 30 times in the last minute', 'checking it took too long', 'the registry does not know it', 'could not be looked up', 'argument "x" is wrong', 'the session read untrusted content'];
  const a = summarize(reasons.map((r, i) => JSON.stringify(line(r, i))).join('\n'), now - 1000);
  const short = activityView(a, 7, 'en');
  assert.deepEqual(two(short), ['Vantgate checked 8 tool calls in the last 7 days and stopped 8.', 'Look at 1 point below, marked with !.']);
  assert.match(bare(short), /! {3}1 {2}Sending data out/);
  assert.match(short, /3 more kinds\. To see all: vantgate activity --all/);
  assert.doesNotMatch(activityView(a, 7, 'en', true), /more kinds/);
  assert.equal(two(activityView(summarize(JSON.stringify({ event: 'call', decision: 'allow', tool: 'x', ts: new Date(now).toISOString() }), 0), 7, 'en'))[1], 'Nothing for you to do.');
  assert.match(two(activityView(summarize('', 0), 7, 'ko'))[0]!, /거친 도구 호출이 없습니다/);
  // A log that was changed is said first, and not followed by "nothing to do".
  const broken = activityView(summarize('', 0), 7, 'en', false, 'line 3');
  assert.match(broken, /^[^\n]*The audit log was changed by something else \(line 3\)/);
  for (const [lang, words] of Object.entries(UI_TEXT)) assert.ok(activityView(summarize('', 0), 7, lang, false, 'line 3').includes(words['a.v.changed']!.slice(0, 12)), lang);
  assert.doesNotMatch(broken, /Nothing for you/);
});

test('activity: one is said as one, and more as more, in every language that tells them apart', () => {
  const now = Date.now();
  const of = (n: number) => {
    const a = summarize(Array.from({ length: n }, (_, i) => JSON.stringify({ event: 'call', decision: 'block', reason: 'the session read untrusted content', tool: `t${i}`, ts: new Date(now - 1).toISOString() })).join('\n'), 0);
    return { ...a, masked: n, flagged: n, asked: { allowed: n, denied: n, notPossible: n } };
  };
  const one = { en: /1 (tool )?(calls|details|days|points|were)/, es: /1 (llamadas|datos|días|puntos|bloqueadas|permitidas|denegadas)|fueron/, 'pt-BR': /1 (chamadas|dados|dias|pontos|bloqueadas|permitidas|negadas)|foram/ };
  const more = { en: /2 (tool )?(call|detail|day)\b|was a/, es: /2 (llamada|dato|día|bloqueada|permitida|denegada)\b|fue una/, 'pt-BR': /2 (chamada|dado|dia|bloqueada|permitida|negada)\b|foi um/ };
  for (const lang of ['en', 'es', 'pt-BR'] as const) {
    assert.doesNotMatch(bare(activityView(of(1), 1, lang)), one[lang], lang);
    assert.doesNotMatch(bare(activityView(of(2), 2, lang)), more[lang], lang);
  }
  assert.match(two(activityView(of(1), 7, 'en'))[0]!, /^Vantgate checked 1 tool call in the last 7 days and stopped 1\.$/);
  assert.match(activityText(of(1), 1), /^Last 1 day: 1 tool call, 1 secret or personal detail masked\./);
  assert.match(activityText(of(2), 2), /^Last 2 days: 2 tool calls, 2 secrets or personal details masked\./);
  // No half of a pair is left on the screen, whatever the language.
  for (const lang of Object.keys(UI_TEXT)) assert.doesNotMatch(activityView(of(1), 1, lang, true) + activityView(of(2), 7, lang, true), /[{}]/, lang);
  // Every pair in the texts is one that fill() reads.
  for (const [lang, words] of Object.entries(UI_TEXT)) for (const [key, text] of Object.entries(words)) {
    const names = Object.fromEntries([...text.matchAll(/\{(\w+)/g)].map((m) => [m[1]!, 1]));
    assert.doesNotMatch(fill(text, names), /[{}]/, `${lang} ${key}`);
  }
});

test('setup in short: what is protected, what to do, and one moment for the end of learning', () => {
  const file = { file: '/home/u/.claude.json', put: ['a', 'b'], already: [] as string[], left: [] as { name: string; reason: string }[] };
  const facts = { undo: false, write: false, missing: false, files: [file], backups: [], logins: [], policy: { file: '/home/u/p.yaml', fresh: true, next: true, env: [], notes: [], learnUntil: Date.now() + 7 * 864e5 } };
  const look = setupView(facts, '/home/u');
  assert.deepEqual(two(look), ['Not protected yet: none of your 2 MCP servers is behind Vantgate.', 'Close your AI apps and run: vantgate setup --write']);
  const how = `claude mcp remove ${'v'.repeat(90)} --scope user`;
  const left = setupView({ ...facts, undo: true, files: [], stays: [{ what: 'vantgate, the entry that runs vantgate mcp', folder: '/home/u/shop', how }] }, '/home/u');
  assert.deepEqual(two(left), ['No server is behind Vantgate.', 'What you put in without setup is still there, see below.']);
  assert.match(left, /in ~\/shop/);
  assert.ok(left.split('\n').some((l) => bare(l).trim() === how), 'a command to copy stays on one line');
  assert.match(look, /~\/\.claude\.json/);
  assert.equal(bare(look).split('Until ').length, 2, 'the end is said once');
  assert.match(two(setupView({ ...facts, write: true }, '/home/u'))[0]!, /^Done: 2 of 2/);
  assert.deepEqual(two(setupView({ ...facts, policy: undefined, files: [{ ...file, put: [], already: ['a', 'b'] }] }, '/home/u')), ['Protected: all 2 of your MCP servers are behind Vantgate.', 'Nothing to do. To see whether each one starts: vantgate doctor']);
  assert.match(two(setupView({ ...facts, files: [{ ...file, put: [], already: ['a'], left: [{ name: 'c', reason: 'why' }] }] }, '/home/u'))[0]!, /^Partly protected: 1 of 2/);
  assert.match(two(setupView({ ...facts, policy: undefined, own: true, files: [{ ...file, put: [] }] }, '/home/u')).join(' '), /^Not protected yet: .*vantgate setup --write$/);
  assert.match(two(setupView({ ...facts, undo: true, write: true }, '/home/u'))[0]!, /^Done: 2 servers no longer go through Vantgate/);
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
