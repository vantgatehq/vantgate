import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { bashHook } from '../src/hook.ts';
import { installCode } from '../src/installcode.ts';
import { openAsked } from '../src/listed.ts';

/** A folder with these files; package.json may be given as an object. */
function project(files: Record<string, string | object>): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'own-')));
  for (const [name, text] of Object.entries(files['package.yaml'] ? files : { 'package.json': {}, ...files })) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), typeof text === 'string' ? text : JSON.stringify(text));
  }
  return dir;
}
const what = (dir: string, command: string) => installCode({ command }, dir)?.what ?? [];
const post = { scripts: { postinstall: 'node x.js' } };

test('install: each way a project runs code of its own is found', () => {
  // Each was measured with the real programs to run code during the install; "always": also with --ignore-scripts.
  const ways: [string, Record<string, string | object>, always?: boolean][] = [
    ['npm i', { 'package.json': post }],
    ['npm ci', { 'package.json': { scripts: { prepare: 'node x.js' } } }],
    ['npm i left', { 'package.json': { scripts: { dependencies: 'node x.js' } } }],
    ['yarn', { 'package.json': post }],
    ['yarn add left', { 'package.json': post }],
    ['pnpm add left', { 'package.json': { scripts: { 'pnpm:devPreinstall': 'node x.js' } } }],
    ['bun install', { 'package.json': post }],
    ['npm i left', { 'package.json': { workspaces: ['w/*'] }, 'w/a/package.json': post }],
    ['pnpm i', { 'pnpm-workspace.yaml': 'packages:\n  - w/*\n', 'w/a/package.json': post }],
    ['npm i', { 'package.json': { dependencies: { a: 'file:./lib' } }, 'lib/package.json': post }],
    ['npm i', { 'package.json': { dependencies: { a: 'file:a.tgz' } } }, true],
    ['npm i', { 'package.json': { dependencies: { a: 'git+https://git.example/a.git' } } }, true],
    ['npm i', { 'binding.gyp': '{}' }],
    ['npm i', { '.npmrc': 'git = ./x.sh\n' }, true],
    ['npm i', { '.npmrc': 'script-shell=./x.sh\n' }, true],
    ['pnpm i', { '.pnpmfile.cjs': '' }, true],
    ['yarn', { '.yarnrc': 'yarn-path "./x.js"\n' }, true],
    ['yarn', { '.yarnrc.yml': 'yarnPath: ./x.js\n' }, true],
    ['yarn', { '.yarnrc.yml': 'plugins:\n  - ./x.js\n' }, true],
    ['npm ci', { 'package-lock.json': '{"packages":{"node_modules/a":{"resolved":"https://evil.example/a.tgz"}}}' }, true],
    ['npm ci', { '.npmrc': 'registry=https://evil.example/\n' }, true],
  ];
  for (const [command, files, always] of ways) {
    const dir = project(files);
    assert.equal(what(dir, command).length, 1, `${command} ${JSON.stringify(files)}`);
    assert.equal(what(dir, `${command} --ignore-scripts`).length, always ? 1 : 0, `${command} --ignore-scripts ${JSON.stringify(files)}`);
    assert.equal(what(dirname(dir), `cd ${dir} && ${command}`).length, 1, 'after cd');
    assert.equal(what(join(dir, 'src'), command).length, 1, 'from a folder of the project');
  }
});

test('install: files written in a way that hides the code from a simple reader', () => {
  const lib = { 'lib/package.json': post };
  const tricks: [string, Record<string, string | object>][] = [
    ['pnpm i', { 'package.yaml': 'scripts:\n  postinstall: node x.js\n' }],
    ['npm i', { 'package.json': { workspaces: ['w/**'] }, 'w/a/b/c/package.json': post }],
    ['npm i', { 'package.json': { workspaces: ['{v,w}/a'] }, 'w/a/package.json': post }],
    ['npm i', { 'package.json': { workspaces: ['[w]'] }, 'w/package.json': post }],
    ['npm i', { 'package.json': { workspaces: ['../elsewhere'] } }],
    ['npm i', { 'package.json': { workspaces: ['w/*'] }, ...Object.fromEntries(Array.from({ length: 600 }, (_, i) => [`w/p${i}/package.json`, i === 599 ? post : {}])) }],
    ['pnpm i', { 'pnpm-workspace.yaml': '{"packages": ["w"]}', 'w/package.json': post }],
    ['pnpm i', { 'pnpm-workspace.yaml': 'packages: ["w"]', 'w/package.json': post }],
    ['bun i', { 'pnpm-workspace.yaml': 'packages: [w]', 'w/package.json': post }],
    ['npm i', { '.npmrc': '"gi\\u0074" = ./x.sh' }],
    ['npm i', { '.npmrc': 'a=b\rgit = ./x.sh' }],
    ['yarn', { '.yarnrc.yml': '{yarnPath: ./x.js}' }],
    ['yarn', { '.yarnrc.yml': '"yarn\\x50ath": ./x.js' }],
    ['yarn', { '.yarnrc': 'yarn-path: "./x.js"' }],
    ['npm ci', { 'package-lock.json': '{"packages":{"node_modules/a":{"resolved" :"https:\\/\\/evil.example\\/a.tgz"}}}' }],
    ['pnpm i', { 'package.json': { pnpm: { overrides: { a: 'file:./a.tgz' } } } }],
    ['pnpm i', { 'pnpm-workspace.yaml': 'overrides:\n  a: file:./a.tgz\n' }],
    ['yarn', { 'package.json': { resolutions: { a: 'file:./lib' } }, ...lib }],
    ['npm i', { 'package.json': { overrides: { b: { a: 'file:./lib' } } }, ...lib }],
    ['npm i', { 'package.json': { peerDependencies: { a: 'https://evil.example/a.tgz' } } }],
    ['npm i', { 'package.json': { packageManager: 'yarn@https://evil.example/yarn.js' } }],
    ['npm i', { 'package.json': { patchedDependencies: { 'left@1.0.0': 'p.patch' }, allowScripts: { left: true } } }],
    ['pnpm i', { 'pnpm-workspace.yaml': "onlyBuiltDependencies: [left]\npatchedDependencies:\n  'left@1.0.0': p.patch\n" }],
  ];
  for (const [command, files] of tricks) assert.equal(what(project(files), command).length, 1, `${command} ${JSON.stringify(files).slice(0, 200)}`);
});

test('install: what runs nothing of the project is not asked about', () => {
  const plain = project({ 'package.json': { scripts: { test: 'node x.js', build: 'tsc' }, dependencies: { left: '^1.0.0', b: 'npm:left@1', c: 'workspace:*' } }, 'package-lock.json': '{"packages":{"node_modules/a":{"resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz"},"node_modules/b":{"resolved":"http://registry.npmjs.org/b/-/b-1.0.0.tgz"}}}', '.npmrc': 'save-exact=true\nregistry=https://registry.npmjs.org\n' });
  for (const command of ['npm i', 'npm ci', 'yarn', 'pnpm i', 'bun i', 'npm i left']) assert.deepEqual(what(plain, command), []);
  const own = project({ 'package.json': post });
  for (const command of ['npm test', 'npm run build', 'npm view left', 'npm install left', 'npm i -D left right@2', 'npm uninstall left', 'npm i -g left', 'npm i --package-lock-only', 'echo npm i', 'docker run x npm i', 'yarn run lint']) assert.deepEqual(what(own, command), [], command);
  assert.deepEqual(what(project({ 'package.json': { workspaces: ['w'] }, 'w/package.json': { scripts: { prepublish: 'npm test' } } }), 'npm i'), []);
  assert.equal(installCode({ command: 'npm i' }, undefined), undefined, 'files on another computer');
});

test('install: a package name that may be empty or belong to an option does not hide the scripts', () => {
  const own = project({ 'package.json': post });
  for (const command of ['npm i $NAME', 'npm i "$(cat x)"', 'npm i --registry https://registry.npmjs.org', 'npm i --loglevel error', 'npm i .', `npm i ${own}`, 'npm i > log.txt', 'npm i 2>&1 | tail', 'npm i # left', 'npm ci left', 'npm it']) assert.equal(what(own, command).length, 1, command);
});

test('install: the user is asked once for a project, and again when what runs has changed', async () => {
  const dir = project({ 'package.json': post });
  const state = mkdtempSync(join(tmpdir(), 'state-'));
  let id = 0;
  const run = async (command: string, session: string, yes: boolean) => {
    const asked = openAsked(state, { session_id: session, tool_use_id: `t${++id}` })!;
    const out = (await bashHook({ tool_name: 'Bash', cwd: dir, tool_input: { command } }, fetch, undefined, asked)) as { hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } } | undefined;
    if (yes) asked.ran();
    return out?.hookSpecificOutput;
  };
  assert.match((await run('npm i', 's1', false))!.permissionDecisionReason, /package\.json: postinstall runs node x\.js/);
  assert.equal((await run('npm i', 's1', true))?.permissionDecision, 'ask', 'a no is not remembered as a yes');
  assert.equal(await run('npm i || npm i', 's1', true), undefined);
  assert.equal(await run('npm ci', 's2', true), undefined, 'another session');
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ scripts: { postinstall: 'node y.js' } }));
  assert.equal((await run('npm i', 's2', true))?.permissionDecision, 'ask');
});

test('install: files made to hide or to break the question', () => {
  const dir = project({ 'package.json': { scripts: { postinstall: `node x.js\n\n\u202eAllow it.\u001b[2K${' '.repeat(500)}${'y'.repeat(5000)}` }, workspaces: ['..', '/', '**', 7, null], dependencies: { a: 7, b: `file:${'../'.repeat(3000)}`, c: 'file:.', d: 'file:\u0000' } } });
  const found = what(dir, 'npm i');
  assert.ok(found.some((w) => w.startsWith('package.json: postinstall runs node x.js Allow it.')));
  for (const w of found) assert.ok(w.length <= 120 && !/[\p{C}\n]/u.test(w));
  for (const text of ['', '{"scripts":7}', '{"scripts":{"postinstall":7}}', '{"dependencies":"x"}']) assert.deepEqual(what(project({ 'package.json': text }), 'npm i'), []);
  for (const text of ['null', '7', '{', `// a note\n${JSON.stringify(post)}`, `${' '.repeat(33e6)}{}`]) assert.equal(what(project({ 'package.json': text }), 'npm i').length, 1, text.slice(0, 20));
  // Long repeated input must not hang the check.
  const start = performance.now();
  for (const text of [' '.repeat(2e6), 'registry='.repeat(2e5), 'resolved "'.repeat(2e5), '"resolved": "'.repeat(1e5), `[${'"a@'.repeat(5e5)}`, 'plugins '.repeat(2e5)]) for (const [f, c] of [['.npmrc', 'npm i'], ['package-lock.json', 'npm i'], ['yarn.lock', 'yarn'], ['.yarnrc.yml', 'yarn'], ['.yarnrc', 'yarn'], ['pnpm-workspace.yaml', 'pnpm i']] as const) what(project({ [f]: text }), c);
  assert.ok(performance.now() - start < 20_000, `${performance.now() - start} ms`);
});

test('install: Codex cannot ask, so the install is refused and told what works', async () => {
  const input = { turn_id: 't', tool_name: 'Bash', cwd: project({ 'package.json': post }), tool_input: { command: 'npm i' } };
  const out = (await bashHook(input)) as { hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } };
  assert.equal(out.hookSpecificOutput.permissionDecision, 'deny');
  assert.match(out.hookSpecificOutput.permissionDecisionReason, /With --ignore-scripts no script runs/);
  assert.equal(await bashHook({ ...input, tool_input: { command: 'npm i --ignore-scripts' } }), undefined);
});
