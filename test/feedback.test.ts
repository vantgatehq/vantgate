import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { scrubMessage } from '../src/bugs.ts';
import { crashReport, isMistake, linkNote, MAX_LINK, openCrashNotes, publicMessage } from '../src/feedback.ts';
import { createGate } from '../src/gate.ts';
import { openPins } from '../src/pins.ts';
import { parsePolicy } from '../src/policy.ts';

const root = join(import.meta.dirname, '..');
const CLI = process.env.VANTGATE_CLI ?? join(root, 'src/cli.ts');
const failure = { kind: 'TypeError', where_: 'gate.fromClient', message: 'x', stack: 'decide policy.ts:120\nfromClient gate.ts:99', version: '9.9.9', node: '22.0.0', os: 'linux 6 x64' };
const urlIn = (text: string) => /https:\/\/github\.com\/\S+/.exec(text)?.[0];

// The same sample as "Masking keys in results" in VERIFICATION.md: 26 key formats, 12 ways of writing them. No key is real.
let seed = 7;
const pick = (chars: string, n: number) => Array.from({ length: n }, () => chars[(seed = (seed * 48271) % 2147483647) % chars.length]).join('');
const [UP, HEX, ALL] = ['ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', '0123456789abcdef', 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'];
const FORMATS: [string, string][] = [
  ['AKIA', pick(UP, 16)], ['ghp_', pick(ALL, 36)], ['github_pat_', pick(ALL, 82)], ['glpat-', pick(ALL, 20)], ['xoxb-', pick(ALL, 40)], ['sk_live_', pick(ALL, 24)],
  ['sk-ant-api03-', pick(ALL, 80)], ['sk-proj-', pick(ALL, 48)], ['AIza', pick(ALL, 35)], ['npm_', pick(ALL, 36)], ['eyJhbGciOiJIUzI1NiJ9.eyJ', `${pick(ALL, 30)}.${pick(ALL, 43)}`],
  ['hf_', pick(ALL, 34)], ['SG.', `${pick(ALL, 22)}.${pick(ALL, 43)}`], ['shpat_', pick(HEX, 32)], ['dop_v1_', pick(HEX, 64)], ['pypi-AgEIcHlwaS5vcmc', pick(ALL, 60)],
  ['123456789:AA', pick(ALL, 33)], ['SK', pick(HEX, 32)], ['key-', pick(HEX, 32)], ['sq0atp-', pick(ALL, 22)], ['dapi', pick(HEX, 32)], ['lin_api_', pick(ALL, 40)],
  ['dp.st.', pick(ALL, 43)], ['gsk_', pick(ALL, 52)], ['r8_', pick(ALL, 37)], ['xai-', pick(ALL, 80)],
];
const half = (k: string) => k.length >> 1;
const WAYS: ((k: string) => string)[] = [
  (k) => k,
  (k) => `API_KEY=${k}`,
  (k) => JSON.stringify({ token: k }),
  (k) => Buffer.from(k).toString('base64'),
  (k) => Buffer.from(`export A=${k}\n`).toString('base64').replace(/.{1,40}/g, '$&\n'),
  (k) => [...k].map((c) => '%' + c.charCodeAt(0).toString(16)).join(''),
  (k) => Buffer.from(k).toString('hex'),
  (k) => k.slice(0, 6) + '\u200b' + k.slice(6),
  (k) => `${k.slice(0, 3)}&#${k.charCodeAt(3)};${k.slice(4)}`,
  (k) => [...k].join(' '),
  (k) => `part1=${k.slice(0, half(k))} part2=${k.slice(half(k))}`,
  (k) => [...k].reverse().join(''),
];
// Places where an error message holds a value.
const CARRIERS: ((v: string) => string)[] = [
  (v) => `Unexpected value ${v} in reply`,
  (v) => `Unexpected token 'x', "${v}" is not valid JSON`,
  (v) => `cannot open /home/me/My ${v} file.txt now`,
  (v) => `${v}\n${'x '.repeat(200)}`,
];
const EMPTY = crashReport({ ...failure, message: '' });
const always = decodeURIComponent(EMPTY.url) + EMPTY.text;
/** Whether any five characters in a row of the value, as written, can be read in the text. Spaces do not hide it; what every link says ("github") does not count. */
const readable = (text: string, value: string) => {
  const t = text.replace(/\s/g, '');
  const v = value.replace(/\s/g, '');
  for (let i = 0; i + 5 <= v.length; i++) if (t.includes(v.slice(i, i + 5)) && !always.includes(v.slice(i, i + 5))) return true;
  return false;
};

// A key counts as masked when neither it nor, for one split in two, either half is left. Four split ones are not, and VERIFICATION.md says so.
test('masking: 308 of 312 written keys are masked in a result', () => {
  const missed: string[] = [];
  for (const [prefix, secret] of FORMATS)
    for (const [i, way] of WAYS.entries()) {
      const gate = createGate({ policy: parsePolicy('default: allow'), pins: openPins(join(mkdtempSync(join(tmpdir(), 'vantgate-')), 'pins.json'), 'mask'), audit: () => {} });
      gate.fromClient(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'read', arguments: {} } }));
      const written = way(prefix + secret);
      const out = gate.fromServer(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: written }] } })).toClient ?? '';
      const parts = written.split(/\s*part[12]=/).filter(Boolean);
      if (parts.some((p) => out.includes(JSON.stringify(p).slice(1, -1)))) missed.push(`${prefix} ${i}`);
    }
  assert.deepEqual(missed, ['xoxb- 10', 'sk-ant-api03- 10', '123456789:AA 10', 'SK 10']);
});

test('crash link: none of 312 written keys, in four kinds of message, can be read in the link', () => {
  assert.deepEqual([FORMATS.length, WAYS.length], [26, 12]);
  let checked = 0;
  let before = 0;
  for (const [prefix, secret] of FORMATS)
    for (const way of WAYS) {
      // What "part1=" and "export A" look like is not secret, so only the secret half is looked for.
      const marks = [secret, way(prefix + secret).replace(/part[12]=|API_KEY=|"token":/g, '')];
      let old = false;
      for (const carry of CARRIERS) {
        const message = carry(way(prefix + secret));
        const { url, text } = crashReport({ ...failure, message });
        const shown = decodeURIComponent(url.replace(/\+/g, ' ')) + text;
        for (const m of marks) assert.ok(!readable(shown, m), `${prefix}: ${shown}`);
        old ||= marks.some((m) => readable(scrubMessage(message), m));
        checked++;
      }
      if (old) before++;
    }
  assert.equal(checked, 1248);
  assert.ok(before > 0, 'the sample is not empty: the local scrubber alone leaves some of it');
  if (process.env.VANTGATE_COUNT) console.error(`readable after scrubMessage alone: ${before} of 312`);
});

test('crash link: values in no known format, names, hosts and paths go too; the words of the error stay', () => {
  const m = (s: string, secrets: string[] = []) => publicMessage(s, secrets, 'C:\\Users\\Jiwoo Kim');
  assert.equal(m("Cannot read properties of undefined (reading 'token')"), 'Cannot read properties of undefined (reading ...');
  assert.equal(m('Maximum call stack size exceeded'), 'Maximum call stack size exceeded');
  assert.equal(m('login hunter2 at db.corp.example:5432 for bob@corp.example failed'), 'login ... at ... for ... failed');
  assert.equal(m('EACCES: permission denied, open C:\\Users\\Jiwoo Kim\\my secret plan.txt'), 'EACCES: permission denied, open ...');
  assert.equal(m('read \\\\server\\share\\my secret plan'), 'read ...');
  assert.equal(m('open ~/my secret plan'), 'open ...');
  assert.equal(m('open /etc'), 'open ...');
  assert.equal(m('값 비밀번호 found'), '... found');
  assert.equal(m('wrong password swordfish given', ['swordfish']), 'wrong password ... given', 'a secret of secrets.env, whatever it looks like');
  assert.equal(m(`bad "${'swordfish '.repeat(5000)}"`), 'bad ...', 'a quote that is cut in the middle');
  assert.equal(m('```\n@everyone <img src=x> [a](http://evil.example)'), '...', 'nothing that GitHub would render');
  const odd = crashReport({ ...failure, kind: 'x</a> y', stack: 'get [`@bob`] gate.ts:1' });
  assert.match(odd.text, /\nError: x|\nError: \.\.\./);
  assert.doesNotMatch(odd.text, /[`@<]/);
});

test('crash link: fills in the bug form and never grows past the limit', () => {
  const form = readFileSync(join(root, '.github/ISSUE_TEMPLATE/bug.yml'), 'utf8');
  const u = new URL(crashReport(failure).url);
  assert.equal(u.origin + u.pathname, 'https://github.com/vantgatehq/vantgate/issues/new');
  assert.equal(u.searchParams.get('template'), 'bug.yml');
  for (const field of ['report', 'version', 'environment']) {
    assert.ok(u.searchParams.get(field), field);
    assert.match(form, new RegExp(`^    id: ${field}$`, 'm'), `the form has the field ${field}`);
  }
  assert.match(u.searchParams.get('report')!, /gate\.fromClient\nTypeError: \.\.\.\n  at decide policy\.ts:120/);
  const deep = Array.from({ length: 12 }, (_, i) => `${'long$Name'.repeat(20)} gate.ts:${i}`).join('\n');
  for (const [message, stack] of [['word '.repeat(9999), deep], ['비밀 '.repeat(9999), deep], ['x'.repeat(5e6), ''], ['', deep], ['', '']] as const) {
    const t = performance.now();
    const { url, text } = crashReport({ ...failure, message, stack });
    assert.ok(url.length <= MAX_LINK, `${url.length}`);
    assert.ok(performance.now() - t < 2000, 'quick on a long message');
    assert.equal(new URL(url).searchParams.get('report'), text, 'what is shown is what the link carries');
    assert.match(url, /^[!-~]+$/, 'one word of ASCII, so a terminal keeps it in one piece');
    if (stack) assert.match(text, /gate\.ts:0/, 'the first frame stays');
  }
});

test('crash link: once for the same failure, three in a run at most, none for a full disk', () => {
  const note = openCrashNotes('9.9.9');
  const at = (file: string, message = 'x') => Object.assign(new TypeError(message), { stack: `TypeError: x\n    at f (/a/src/${file}:1:1)` });
  const first = note(at('gate.ts', 'one'), 'gate.fromServer');
  assert.ok(urlIn(first!));
  assert.equal(note(at('gate.ts', 'two'), 'gate.fromServer'), undefined, 'another message, same place');
  assert.ok(note(at('pins.ts'), 'gate.fromServer') && note(at('http.ts'), 'gate.fromServer'));
  assert.equal(note(at('json.ts'), 'gate.fromServer'), undefined, 'the fourth');
  for (const code of ['EPIPE', 'ENOSPC']) assert.equal(openCrashNotes('9.9.9')(Object.assign(new Error('x'), { code }), 'a'), undefined, code);
  for (const thrown of [undefined, null, 'text', 5, Symbol('s'), { message: 1 }, Object.create(null)]) assert.doesNotThrow(() => openCrashNotes('9.9.9')(thrown, 'a'));
  assert.ok(isMistake(new TypeError('x')));
  let bad: unknown;
  try { new URL('nope'); } catch (e) { bad = e; }
  for (const e of [bad, new TypeError('fetch failed', { cause: new Error('x') }), new Error('x'), new SyntaxError('x')]) assert.ok(!isMistake(e), String(e));
  assert.match(linkNote(crashReport({ ...failure, count: 4 })), /nothing is sent until you submit it[^]*seen 4 time/);
});

/** Runs the program with a module loaded first that makes it fail. */
function failing(dir: string, code: string, args: string[]) {
  const file = join(dir, 'fail.mjs');
  writeFileSync(file, code);
  return spawn(process.execPath, ['--import', pathToFileURL(file).href, CLI, ...args], { stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, VANTGATE_NO_BROWSER: '1' } });
}
const output = (s: NodeJS.ReadableStream) => {
  const o = { text: '' };
  s.on('data', (d) => (o.text += d));
  return o;
};

test('crash link: a proxy that fails shows it on stderr, stops, and lists it with "vantgate bugs"', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-crash-'));
  writeFileSync(join(dir, 'policy.yaml'), 'default: allow\nserver: { secrets: [TOKEN], malwareCheck: false }\n');
  writeFileSync(join(dir, 'secrets.env'), 'TOKEN=swordfish\n');
  const server = ['--dir', dir, '--', process.execPath, join(root, 'test/fake-server.ts')];
  // Two messages that the gate fails on, then a failure nothing catches.
  const p = failing(dir, `
    const keys = Object.keys;
    Object.keys = (o) => { if (o?.method === 'boom') throw new TypeError('wrong value swordfish for ' + o.params.secret); return keys(o); };
    process.stdin.on('data', (d) => { if (String(d).includes('last')) setImmediate(() => { throw new RangeError('end swordfish hunter2'); }); });
  `, server);
  const [out, err] = [output(p.stdout), output(p.stderr)];
  for (const id of [1, 2]) p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method: 'boom', params: { secret: `hunter2-${id}` } }) + '\n');
  p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'last' }) + '\n');
  const [code] = await once(p, 'close');
  assert.equal(code, 70, err.text);
  assert.equal(err.text.match(/a message from the client was dropped/g)?.length, 1, err.text);
  assert.equal(err.text.match(/https:\/\/github\.com\/vantgatehq\/vantgate\/issues\/new\?/g)?.length, 2, 'one for the messages, one for the end');
  assert.match(err.text, /internal error \(uncaughtException\)/);
  assert.match(err.text, /TypeError: wrong value \.\.\. for \.\.\./);
  assert.doesNotMatch(err.text, /swordfish|hunter2/);
  for (const line of out.text.split('\n').filter(Boolean)) assert.ok(JSON.parse(line).jsonrpc, 'stdout holds protocol messages only');

  const bugs = spawn(process.execPath, [CLI, 'bugs', '--dir', dir], { stdio: ['ignore', 'pipe', 'inherit'] });
  const list = output(bugs.stdout);
  await once(bugs, 'close');
  assert.match(list.text, /x2 .*gate\.fromClient/);
  assert.match(new URL(urlIn(list.text)!).searchParams.get('report')!, /in uncaughtException, seen 1 time\(s\)\nRangeError: end/);
});

test('crash link: a command that fails shows the error and the link; an ordinary mistake of the user shows neither', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-crash-'));
  writeFileSync(join(dir, 'policy.yaml'), 'default: allow\n');
  // Files that hold "null" where an object is expected.
  for (const f of ['null.json', 'audit.jsonl']) writeFileSync(join(dir, f), 'null\n');
  for (const [code, args, exit, where] of [
    [`Array.prototype.find = () => { throw new TypeError('no luck'); };`, ['activity', '--dir', dir], 1, /activity\.uncaughtException\nTypeError: no luck/],
    // An error that the command catches and used to show as if the user had made it.
    [`const map = Array.prototype.map; Array.prototype.map = function (...a) { if (/[\\\\/](?:policy|explain|gate|pack)\\.[jt]s/.test(new Error().stack)) throw new TypeError('no luck'); return map.apply(this, a); };`, ['explain', 'x', '--dir', dir], 1, /explain\.caught\nTypeError: no luck/],
    ['', ['explain', 'x', '{', '--dir', dir], 2, undefined],
    ['', ['--url', 'nonsense', '--dir', dir], 2, undefined],
    ['', ['pack', 'install', join(dir, 'null.json'), '--dir', dir], 2, undefined],
    ['', ['learn', '--dir', dir], 0, undefined],
  ] as [string, string[], number, RegExp | undefined][]) {
    const p = failing(dir, code, args);
    const err = output(p.stderr);
    p.stdin.end();
    const [status] = await once(p, 'close');
    assert.equal(status, exit, `${args}: ${err.text}`);
    const url = urlIn(err.text);
    if (where) assert.match(new URL(url!).searchParams.get('report')!, where);
    else assert.equal(url, undefined, err.text);
  }
});
