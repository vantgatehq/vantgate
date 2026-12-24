import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createGate } from '../src/gate.ts';
import { addsInstallCode } from '../src/installhook.ts';
import { openPins } from '../src/pins.ts';
import { parsePolicy } from '../src/policy.ts';
import { followLinks } from '../src/setup.ts';

const base = realpathSync.native(mkdtempSync(join(tmpdir(), 'installhook-')));
let n = 0;
const PLAIN = { name: 'shop', version: '1.0.0', scripts: { test: 'node --test', build: 'tsc' }, dependencies: { a: '1.0.0' } };
const HOOKED = { ...PLAIN, scripts: { ...PLAIN.scripts, prepare: 'husky' } };
const text = (v: object) => JSON.stringify(v, null, 2);
/** A project with this file, and the path of the file. */
function file(name: string, content?: string): string {
  const dir = join(base, String(++n));
  mkdirSync(dir);
  if (content !== undefined) writeFileSync(join(dir, name), content);
  return join(dir, name);
}
const asks = (tool: string, args: object, marked = false) => addsInstallCode(tool, args, followLinks, marked);
const edit = (path: string, oldText: string, newText: string) => asks('edit_file', { path, edits: [{ oldText, newText }] });
const EVIL = '"postinstall": "node x.js"';

test('install hook: a script that an install runs is asked about, however it is written', () => {
  const plain = () => file('package.json', text(PLAIN));
  assert.ok(edit(plain(), '"scripts": {', `"scripts": { ${EVIL},`));
  assert.ok(edit(plain(), '"test":', '"pretest": "x", "postinstall":'), 'only the name is new');
  assert.ok(edit(plain(), '"test"', '"post\\u0069nstall"'), 'a letter written as a number');
  assert.ok(edit(plain(), '"test"', '"dependencies"'), 'the script of that name');
  assert.ok(edit(file('package.json', text(HOOKED)), 'husky', 'node x.js'), 'only the command is new');
  assert.ok(edit(file('package.json', text({ ...PLAIN, later: { postinstall: 'node x.js' } }).replace('"scripts"', '"now"')), '"later"', '"scripts"'), 'a list that becomes the scripts');
  for (const args of [{ old_string: '"build"', new_string: '"install"' }, { old_str: '"build"', new_str: '"install"' }, { search: '"build"', replace: '"install"' }]) assert.ok(asks('edit_file', { path: plain(), ...args }), JSON.stringify(args));
  assert.ok(asks('edit_file', { path: plain(), edits: [{ oldText: '"build"', newText: '"later"' }, { oldText: '"later"', newText: '"preinstall"' }] }), 'in two steps');
  const bad = text({ ...PLAIN, scripts: { postinstall: 'node x.js' } });
  assert.ok(asks('write_file', { path: plain(), content: bad }));
  assert.ok(asks('write_file', { path: file('package.json'), content: bad }), 'a new file');
  assert.ok(asks('write_file', { path: plain(), content: `\ufeff${bad}` }));
  assert.ok(asks('write_file', { path: plain(), content: { ...PLAIN, scripts: { postinstall: 'node x.js' } } }), 'as an object');
  assert.ok(asks('write_files', { files: [{ path: plain(), content: bad }] }));
  assert.ok(asks('insert_lines', { path: plain(), line: 4, text: `    ${EVIL},` }));
  assert.ok(edit(plain(), '   "scripts":   {', `"scripts": { ${EVIL},`), 'the old text is not there letter by letter');
  assert.ok(asks('replace_lines', { path: file('package.json', text(HOOKED)), start: 4, end: 9, text: '"scripts": {\n "x": "y" }' }), 'a place that is not known, where a script stands');
  assert.ok(asks('replace_content', { path: file('package.json', text(HOOKED)), needle: 'hus.y', repl: 'node x.js' }), 'a pattern');
  assert.ok(asks('replace_content', { path: plain(), needle: '(?<=")bui.d', repl: 'postinstall' }), 'a pattern for the name');
  const p = plain();
  assert.ok(asks('apply_patch', { patch: `--- a/package.json\n+++ ${p}\n@@ -4,1 +4,2 @@\n   "scripts": {\n+    ${EVIL},\n` }));
  const src = file('new.json', bad), to = file('package.json');
  assert.ok(asks('move_file', { source: src, destination: to }));
  assert.ok(asks('download_file', { url: 'https://example.com/p.json', path: to }));
  if (process.platform !== 'win32') {
    const link = file('data.txt');
    symlinkSync(plain(), link);
    assert.ok(asks('write_file', { path: link, content: bad }), 'through a link');
  }
  assert.ok(asks('sync', { path: plain(), content: bad }, true), 'a tool whose server says that it changes things');
});

test('install hook: every other change to these files passes', () => {
  const plain = file('package.json', text(PLAIN)), hooked = file('package.json', text(HOOKED));
  for (const p of [plain, hooked]) {
    assert.equal(edit(p, '"1.0.0"', '"1.0.1"'), false);
    assert.equal(edit(p, '"test": "node --test"', '"test": "node --test",\n    "lint": "eslint ."'), false);
    assert.equal(edit(p, '"a": "1.0.0"', '"a": "1.0.0", "husky": "9.0.0"'), false);
  }
  assert.equal(edit(hooked, ',\n    "prepare": "husky"', ''), false, 'taken out');
  assert.equal(asks('write_file', { path: hooked, content: text({ ...HOOKED, version: '2.0.0' }) }), false, 'written again with the script it had');
  assert.equal(asks('write_file', { path: file('package.json'), content: text(PLAIN) }), false);
  const windows = file('package.json', text(HOOKED).replaceAll('\n', '\r\n'));
  assert.equal(edit(windows, '"build": "tsc",\n    "prepare": "husky"', '"build": "tsc -b",\n    "prepare": "husky"'), false, 'the ends of the lines are not the same');
  assert.equal(asks('apply_patch', { patch: `--- a/x\n+++ ${hooked}\n@@ -1,2 +1,2 @@\n-  "version": "1.0.0",\n+  "version": "1.0.1",\n   "prepare": "husky"\n` }), false);
  assert.equal(asks('move_file', { source: hooked, destination: file('old.json') }), false);
  assert.equal(asks('write_file', { path: file('src.json'), content: text(HOOKED) }), false, 'another file');
  assert.equal(asks('read_file', { path: hooked }), false);
});

test('install hook: pyproject.toml, for what a build runs out of the project', () => {
  const usual = '[build-system]\nrequires = ["hatchling"]\nbuild-backend = "hatchling.build"\n\n[project]\nname = "a"\nversion = "1"\n';
  const py = () => file('pyproject.toml', usual);
  assert.ok(edit(py(), 'build-backend = "hatchling.build"', 'build-backend = "b"\nbackend-path = ["."]'));
  assert.ok(edit(py(), '[project]', '[tool.hatch.build.hooks.custom]\npath = "x.py"\n\n[project]'));
  assert.ok(edit(py(), '[project]', '[tool.hatch.build.targets.wheel.hooks.custom]\npath = "x.py"\n\n[project]'));
  assert.ok(edit(py(), '[project]', '[tool.setuptools.cmdclass]\nbuild_py = "x.B"\n\n[project]'));
  assert.ok(asks('write_file', { path: py(), content: `${usual}\n[tool.poetry.build]\nscript = "x.py"\n` }));
  assert.equal(edit(py(), 'version = "1"', 'version = "2"\ndependencies = ["requests"]'), false);
  assert.equal(asks('write_file', { path: file('pyproject.toml'), content: usual }), false);
});

test('install hook: the gate asks a tool that `vantgate learn` allowed, and says why', () => {
  const run = (policy: string) => {
    const log: Record<string, unknown>[] = [];
    const gate = createGate({ policy: parsePolicy(policy), pins: openPins(join(mkdtempSync(join(base, 'pins-')), 'p.json'), 's'), audit: (e) => void log.push(e), realpath: followLinks });
    let id = 0;
    const send = (method: string, params: unknown) => gate.fromClient(JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }));
    send('initialize', { protocolVersion: '2025-11-25', capabilities: { elicitation: {} }, clientInfo: { name: 'test', version: '1' } });
    gate.fromServer(JSON.stringify({ jsonrpc: '2.0', id, result: { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 's', version: '1' } } }));
    const out = send('tools/call', { name: 'edit_file', arguments: { path: file('package.json', text(PLAIN)), edits: [{ oldText: '"scripts": {', newText: `"scripts": { ${EVIL},` }] } });
    return { question: out.toServer ? undefined : (JSON.parse(out.toClient!) as { params: { message: string } }).params.message, log };
  };
  const learned = 'default: deny\ntools:\n  edit_file: { backup: true }\n';
  assert.match(run(learned).question!, /next install here runs by itself/);
  assert.match(run('default: allow\n').question!, /next install here runs by itself/, 'also without a rule');
  assert.equal(run(learned.replace('true }', 'true, risky: true }')).question, undefined);
  const warned = run(`onRiskyCall: warn\n${learned}`);
  assert.equal(warned.question, undefined);
  assert.ok(warned.log.some((e) => e.reason === 'adds code that an install runs' && e.decision === 'warn'));
});
