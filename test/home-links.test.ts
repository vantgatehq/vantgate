import assert from 'node:assert/strict';
import fs, { mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { followed } from '../src/links.ts';
import { bashHook } from '../src/hook.ts';
import { namesKeyFiles, riskOf, risksOf } from '../src/outgoing.ts';
import { elsewhere, leadsTo, protectPaths, undotted } from '../src/paths.ts';
import { decide, normalizePath, parsePolicy, pathUnder } from '../src/policy.ts';
import { mayName } from '../src/project.ts';
import { followLinks } from '../src/setup.ts';

test('policy: "under" also follows a link to a file that is not there yet', (t) => {
  const base = realpathSync.native(mkdtempSync(join(tmpdir(), 'links-')));
  const root = join(base, 'app');
  const folder = process.platform === 'win32' ? root.toLowerCase() : root; // as a policy holds it
  const at = (p: string) => join(root, p);
  mkdirSync(at('src'), { recursive: true });
  try {
    symlinkSync(join(base, 'new.txt'), at('src/dangling'));
  } catch {
    return t.skip('this system cannot make links here');
  }
  symlinkSync('dangling', at('src/twice'));
  symlinkSync('fresh.ts', at('src/inside'));
  symlinkSync('loop2', at('src/loop1'));
  symlinkSync('loop1', at('src/loop2'));
  for (const p of ['dangling', 'twice', 'loop1']) assert.equal(pathUnder(at(`src/${p}`), [normalizePath(folder)], followLinks), false, p);
  assert.equal(pathUnder(at(`src/${'./'.repeat(17_000)}dangling`), [normalizePath(folder)], followLinks), false, 'long, but not for a server that takes the ./ out');
  for (const p of ['inside', 'new/deep.ts']) assert.equal(pathUnder(at(`src/${p}`), [normalizePath(folder)], followLinks), true, p);
});

test('links: Windows is not sent to another computer by a name in a call', { skip: process.platform !== 'win32' }, (t) => {
  const seen: string[] = [];
  const look = (args: unknown, cwd?: string) => (followed(args, (p) => (seen.push(p), p), cwd), seen.filter((p) => /^[\\/]{2}/.test(p)));
  const far = '\\\\files.example\\s\\a.txt';
  for (const p of [far, '//files.example/s/a.txt', '\\\\?\\UNC\\files.example\\s\\a.txt', '\\\\files.example@SSL\\s\\a.txt', '\\\\.\\pipe\\a']) for (const args of [{ path: p }, { command: `type ${p}` }, { command: `cd ${p} && type b` }, { command: `type ${p}\\*` }, { cwd: p, command: 'type b' }, { files: ['b', p] }, { path: p, cwd: 'src' }, { files: ['b', p], root: 'src' }]) assert.deepEqual(look(args), [], JSON.stringify(args));
  // Nor to see whether a folder of it is there.
  const stats: string[] = [];
  const real = fs.statSync;
  t.mock.method(fs, 'statSync', (p: string, ...rest: []) => (stats.push(String(p)), real(p, ...rest)));
  syncBuiltinESMExports();
  try {
    for (const args of [{ path: far, cwd: 'src' }, { command: `type ${far}`, cwd: 'src' }, { command: `cd src; type ${far}` }, { command: 'type a/b', cwd: far }, { command: `cd ${far}; cd b; type c` }]) followed(args, (p) => p);
  } finally {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  }
  assert.ok(stats.length);
  assert.deepEqual(stats.filter((p) => /^[\\/]{2}/.test(p)), []);
  assert.ok(look({ path: '\\\\?\\C:\\a.txt' }).length, 'a drive in its long form is of this computer');
  seen.length = 0;
  assert.ok(look({ path: 'b.txt' }, '\\\\files.example\\s\\work').includes('\\\\files.example\\s\\work\\b.txt'), 'the share a project lies on is looked at');
});

test('paths: another computer is one on Windows only, and the share that is in use already is not', () => {
  const near = ['C:\\work', 'C:\\Users\\u'];
  const far = ['//h/s/a', '\\\\h\\s\\a', '/\\h/s/a', '\\/h\\s', '\\\\?\\UNC\\h\\s\\a', '//?/UNC/h/s/a', '\\\\.\\UNC\\h\\s', '\\\\h@SSL\\s\\a', '//h', '\\\\.\\pipe\\a', '\\\\?\\GLOBALROOT\\Device\\Mup\\h\\s', '//192.0.2.1/x'];
  for (const p of far) {
    assert.equal(elsewhere(p, near, 'win32'), true, p);
    for (const os of ['linux', 'darwin'] as const) assert.equal(elsewhere(p, near, os), false, p);
  }
  for (const p of ['C:\\a', 'c:/a', '\\\\?\\C:\\a', '//?/c:/a', '\\\\.\\C:\\a', 'a//b', '/tmp/a', '..\\a', '']) assert.equal(elsewhere(p, near, 'win32'), false, p);
  assert.equal(elsewhere('//H/S/other', ['\\\\h\\s\\work'], 'win32'), false);
  assert.equal(elsewhere('\\\\?\\UNC\\h\\s\\other', ['\\\\h\\s\\work'], 'win32'), false);
  for (const p of ['//h/t/a', '//evil/s/a', '\\\\?\\UNC\\evil\\s']) for (const n of ['\\\\h\\s\\work', '\\\\?\\UNC\\h\\s\\work']) assert.equal(elsewhere(p, [n], 'win32'), true, p);
});

test('paths: a link that leads to another computer is seen before anything looks through it', () => {
  const links: Record<string, string | null> = { 'C:\\p\\far': '\\\\h\\s\\d', 'C:\\p\\near': 'real', 'C:\\p\\up': '..\\p\\near', 'C:\\p\\real\\in': '\\\\?\\UNC\\h\\s', 'C:\\p\\disk': 'D:\\x', 'D:\\x\\far': '//h/s', 'C:\\p\\volume': '\\\\?\\Volume{1b3b1146-4076-11e1-84aa-806e6f6e6963}\\', 'C:\\p\\a': 'b', 'C:\\p\\b': 'a', 'C:\\p\\none': null, 'C:\\p\\mup': '\\\\?\\GLOBALROOT\\Device\\Mup\\h\\s' };
  const looked: string[] = [];
  const to = (p: string, near = ['C:\\p']) => leadsTo(p, near, 'win32', (at) => (looked.push(at), links[at]));
  for (const [p, away] of [['C:\\p\\far', '\\\\h\\s\\d'], ['C:/p/far/x/.ssh/id_rsa', '\\\\h\\s\\d\\x\\.ssh\\id_rsa'], ['C:\\p\\up\\in\\f', '\\\\?\\UNC\\h\\s\\f'], ['C:\\p\\disk\\far\\f', '\\\\h\\s\\f'], ['C:\\p\\mup\\f', '\\\\?\\GLOBALROOT\\Device\\Mup\\h\\s\\f']] as const) assert.equal(to(p), away, p);
  assert.ok(looked.every((p) => /^[CD]:/.test(p) && !/far\\/.test(p)), 'nothing behind the link is looked at');
  for (const p of ['C:\\p\\near\\f', 'C:\\p\\volume\\f', 'C:\\p\\a\\f', 'C:\\p\\none\\f', 'C:\\p\\f']) assert.equal(to(p), undefined, p);
  assert.equal(to('C:\\p\\far', ['\\\\h\\s\\work']), undefined, 'a share that is in use already');
  looked.length = 0;
  to(`C:\\p\\none${'\\x'.repeat(5000)}`);
  assert.equal(looked.length, 2, 'below what is not there nothing is looked for');
});

const reason = async (command: string) => ((await bashHook({ tool_name: 'Bash', tool_input: { command } }, (async () => Response.json({}, { status: 404 })) as unknown as typeof fetch)) as { hookSpecificOutput?: { permissionDecisionReason: string } } | undefined)?.hookSpecificOutput?.permissionDecisionReason ?? '';

test('hook: Windows is not sent to another computer by an install, and the user is asked', { skip: process.platform !== 'win32' }, async () => {
  const start = performance.now();
  // 192.0.2.1 answers nobody: one look there takes Windows about 21 seconds.
  for (const c of ['pip install -r //192.0.2.1/s/requirements.txt', 'pip install -r file://192.0.2.1/s/requirements.txt', 'cd //192.0.2.1/s && npm install', String.raw`cd \\192.0.2.1\s && npm install`, 'cd //192.0.2.1/s/a/.. && npm install', 'cd //192.0.2.1/s; cd ../..; npm install', 'cd //192.0.2.1; cd s && npm ci', 'uv sync --project //192.0.2.1/s']) assert.match(await reason(c), /another computer/, c);
  assert.ok(performance.now() - start < 10_000);
});

test('hook: Windows is not sent to another computer by a program that is started there', { skip: process.platform !== 'win32' }, async () => {
  // An address of its own for each: Windows remembers one that did not answer, and the next look there is quick.
  const commands = ['node //H/s/x.js', 'python //H/s/x.py', 'bash //H/s/x.sh', 'make -C //H/s', 'uv sync --project //H/s', 'npm --prefix //H/s test'];
  for (const [i, c] of commands.entries()) {
    const start = performance.now();
    await reason(c.replace('H', `192.0.2.${i + 101}`));
    assert.ok(performance.now() - start < 10_000, c);
  }
});

test('hook: elsewhere // before a path is that path, and a file: address is read', { skip: process.platform === 'win32' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'req-'));
  writeFileSync(join(dir, 'requirements.txt'), 'madeup-name-zz\n');
  for (const p of [`/${dir}`, `file://${dir}`, `file://localhost${dir}`]) assert.match(await reason(`pip install -r ${p}/requirements.txt`), /madeup-name-zz \(PyPI\) does not exist/, p);
});

test('risk: writing the settings of git or ssh in the home folder counts as a file that runs by itself', () => {
  for (const p of ['.gitconfig', '.ssh/config', '.config/git/config']) {
    assert.equal(riskOf({ path: join(homedir(), p), content: 'x' }), 'autostart', p);
    assert.equal(riskOf({ path: join(homedir(), p) }), undefined, `${p} is only read`);
  }
  assert.equal(riskOf({ path: '/app/src/config', content: 'x' }), undefined);
});

test('links: a file that is to be made in a folder that is a link is known by the place where it will be', (t) => {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), 'links-')));
  for (const d of ['.git/hooks', 'src']) mkdirSync(join(root, d), { recursive: true });
  try {
    symlinkSync(join('.git', 'hooks'), join(root, 'build'), 'junction');
  } catch {
    return t.skip('this system cannot make links here');
  }
  writeFileSync(join(root, '.git/hooks/old'), '');
  const at = (path: string) => {
    const seen: string[] = [];
    const args = followed({ path, content: 'x' }, followLinks, root, join(root, 'home'), (_, to) => seen.push(to));
    return { risks: risksOf(args), seen, path: (args as { path: string }).path };
  };
  for (const name of ['pre-commit', 'old', 'sub/x']) {
    const is = at(`build/${name}`);
    assert.deepEqual(is.risks, ['autostart'], name);
    assert.deepEqual(is.seen, [join(root, '.git/hooks', name)], 'the question can say where it leads');
    assert.deepEqual(at(join(root, 'build', name)).risks, ['autostart'], name);
  }
  assert.deepEqual(risksOf(followed({ directory: 'build', filename: 'pre-commit', content: 'x' }, followLinks, root, join(root, 'home'))), ['autostart']);
  for (const name of ['src/new.ts', 'new/deep/a.ts', 'and/or', 'text with a / in it']) assert.deepEqual(at(name), { risks: [], seen: [], path: name });
});

test('links: one is followed in every way that a command or an address names it, also when another argument said the same words before', (t) => {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), 'links-')));
  for (const d of ['.codex', 'docs', 'shared', '.git/hooks']) mkdirSync(join(root, d), { recursive: true });
  for (const f of ['.codex/auth.json', 'shared/.env', 'docs/plain.md']) writeFileSync(join(root, f), '');
  try {
    symlinkSync(join('..', '.codex', 'auth.json'), join(root, 'docs/notes.md'));
    symlinkSync(join('shared', '.env'), join(root, '.env.local'));
    symlinkSync(join('.git', 'hooks'), join(root, 'build'), 'junction');
  } catch {
    return t.skip('this system cannot make links here');
  }
  const risks = (args: object) => risksOf(followed(args, followLinks, root, join(root, 'home')));
  for (const args of [{ command: 'cat docs/*' }, { description: 'docs/*', command: 'cat docs/*' }, { command: 'cat docs/n*' }, { command: 'cat docs/note?.md' }, { command: 'cat docs/{plain,notes}.md' }, { command: 'cat $PWD/docs/notes.md' },
    { command: 'cat "$(pwd)/docs/notes.md"' }, { uri: 'file://./docs/notes.md' }, { uri: 'file:docs/notes.md' }]) assert.deepEqual(risks(args), ['key-file'], JSON.stringify(args));
  assert.deepEqual(risks({ command: 'cp a.sh build/' }), risks({ command: 'cp a.sh .git/hooks/' }), 'into the folder');
  // Not a list of files, or one without the link.
  for (const command of ['grep -rn "[a-z]foo" docs', 'grep -rn [a-z]foo docs', 'find . -name a | xargs -I{} cat {}', "awk '{print $1}' docs/plain.md", 'cat docs/p*', 'mv docs/{plain,b}.md', 'mkdir -p dist/{a,b}', 'jq ".[0]" x']) assert.deepEqual(risks({ command }), [], command);
});

test('links: a command is written twice only for a link that its variables hide, and $PWD keeps one meaning', () => {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), 'links-')));
  const says = (command: string) => (followed({ command }, followLinks, root, join(root, 'home')) as { command: string }).command;
  const install = 'N=1; cd "../$(basename "$PWD")-$N-audit" && npm install';
  assert.deepEqual(risksOf({ command: says(install) }), []);
  assert.equal(says(install).split('npm install').length, 2);
});

test('links: a place that a variable hides is seen also when the command names it before, when it is no link, and as $PWD after a cd that fails', () => {
  const home = realpathSync.native(mkdtempSync(join(tmpdir(), 'links-')));
  const root = join(home, 'proj');
  for (const d of ['.git/hooks', 'src']) mkdirSync(join(root, d), { recursive: true });
  symlinkSync(join(root, '.git', 'hooks'), join(root, 'build'), 'junction');
  symlinkSync(join(root, '.git', 'hooks'), join(root, 'src', 'up'), 'junction');
  const risks = (command: string) => risksOf(followed({ command }, followLinks, root, home));
  for (const command of ['ls build; X=build; cp x $X', 'ls build; X=build; cd $X; cp ../../x pre-commit', 'ls src/up; D=src; cd $D/up; cp ../../x pre-commit', 'cd nope; cd .git/hooks; cp -t "$PWD" ~/proj/pre-commit']) assert.deepEqual(risks(command), ['autostart'], command);
  for (const command of ['X=../.; rm -rf $X', 'X=src/../..; rm -rf "$X"', 'ls ../.; X=../.; find $X -delete', 'cd ..; P=$PWD; rm -rf $P']) assert.deepEqual(risks(command), ['deletes-all'], command);
  for (const command of ['ls build; X=src; cp x $X', 'ls ..; X=src; rm -rf $X/a', 'cd nope; cd src; cp -t "$PWD" ~/proj/x']) assert.deepEqual(risks(command), [], command);
});

test('links: a new file is known by its place also after a cd, below a folder that is not there yet, and after many folders', (t) => {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), 'links-')));
  for (const d of ['.git/hooks', 'src/deep', 'docs']) mkdirSync(join(root, d), { recursive: true });
  try {
    symlinkSync(join('.git', 'hooks'), join(root, 'build'), 'junction');
    symlinkSync('src', join(root, 'app'), 'junction');
    symlinkSync(join(root, '.git', 'hooks'), join(root, 'src', 'up'), 'junction');
  } catch {
    return t.skip('this system cannot make links here');
  }
  const risks = (args: object) => risksOf(followed(args, followLinks, root, join(root, 'home')));
  for (const args of [{ command: 'cd build && cp /tmp/x pre-commit' }, { command: `awk 'BEGIN { system("cd build && cp /tmp/x pre-commit") }'` }, { command: "cd docs; cd ..; C='cd build\ncp /tmp/x pre-commit'; bash -c \"$C\"" }, { command: `echo '${Array.from({ length: 30 }, (_, i) => `cd x${i}`).join('; ')}'; cd src; cd up && cp /tmp/x pre-commit` }, { command: 'cp /tmp/x pre-commit', cwd: 'build' }, { command: 'cd src; cd ../docs; cd ..; cd src; cd deep; cd ../..; cd docs; cd ..; cd build; cp a pre-commit' }, { root: 'build', path: 'sub/dir/x', content: 'x' }])
    assert.deepEqual(risks(args), ['autostart'], JSON.stringify(args));
  // More folders than are always looked in, a cd that fails, and a folder that a name holds.
  for (const n of [25, 60]) assert.deepEqual(risks({ command: `${Array.from({ length: n }, (_, i) => `cd src/d${i}; cd ../..`).join('; ')}; cd docs; cd ..; cd src; cp /tmp/x up/pre-commit` }), ['autostart'], `${n} folders`);
  for (const command of ['cd gone; cd src; cd up; cp /tmp/x pre-commit', 'X=build; cd $X; cp /tmp/x pre-commit', 'D=src; cat /tmp/x > $D/up/pre-commit']) assert.deepEqual(risks({ command }), ['autostart'], command);
  for (const command of ['cd gone; cd src; cp /tmp/x new.ts', 'X=docs; cd $X; cp /tmp/x new.md', 'D=src; cat /tmp/x > $D/new.ts; ls build']) assert.deepEqual(risks({ command }), [], command);
  for (const args of [{ command: 'cd build && ls' }, { command: 'cd app && cp a.ts b.ts' }, { root: 'app', path: 'new/deep/a.ts', content: 'x' }, { root: 'docs', path: 'new/x.md', content: 'x' }]) assert.deepEqual(risks(args), [], JSON.stringify(args));
});

test('links: below a link to a folder that is not there, a long path still leads to where the link points', () => {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), 'vantgate-')));
  symlinkSync(join(dir, 'gone'), join(dir, 'link'), 'junction');
  mkdirSync(join(dir, 'real'));
  for (const deep of ['a/'.repeat(3), 'a/'.repeat(900), 'a/'.repeat(9000), `${'a'.repeat(200)}/`.repeat(40)]) {
    assert.equal(followLinks(join(dir, 'link', deep, 'b'), false), join(dir, 'gone', deep, 'b'));
    assert.equal(followLinks(join(dir, 'real', deep, 'b'), false), join(dir, 'real', deep, 'b'));
  }
});

test('links: a path of 300,000 characters is answered at once, not folder by folder', () => {
  const long = join(tmpdir(), 'a/'.repeat(150_000), 'b');
  const start = performance.now();
  assert.equal(followLinks(long, true), undefined);
  assert.ok(followLinks(long, false) === join(realpathSync.native(tmpdir()), 'a/'.repeat(150_000), 'b'));
  assert.ok(performance.now() - start < 5000);
});

test('policy: "under" reads a path in every way a server may: with the "/" at its end taken off, and with ".." taken out before or after a link is followed', (t) => {
  const base = realpathSync.native(mkdtempSync(join(tmpdir(), 'links-')));
  const project = join(base, 'project');
  for (const d of ['project/src', 'outside/sub']) mkdirSync(join(base, d), { recursive: true });
  writeFileSync(join(base, 'outside/secret'), '');
  try {
    symlinkSync(join(base, 'outside/secret'), join(project, 'file'));
    symlinkSync(join(base, 'outside/sub'), join(project, 'link'), 'junction');
  } catch {
    return t.skip('this system cannot make links here');
  }
  const allowed = (p: string) => pathUnder(`${project}/${p}`, [normalizePath(project)], followLinks);
  const far = './'.repeat(17_000); // longer than any system opens, until a server takes the ./ out
  for (const p of ['file', 'file/', 'file//', 'link', 'link/', 'gone/../file', 'gone/../link/x', 'src/gone/../../link/x', `${far}file/`, `${far}link/x`]) assert.ok(!allowed(p), p.slice(-40));
  // On Windows itself ".." is taken out first.
  if (process.platform !== 'win32') for (const p of ['link/../secret', `${far}link/../secret`, `link/${far}../secret`]) assert.ok(!allowed(p), p.slice(-40));
  for (const p of ['src', 'src/', 'src/new.ts', 'src/../src/a', 'gone/../src/a', 'new/deep/', `${far}src/a`]) assert.ok(allowed(p), p.slice(-40));
});

test('policy: "under" also follows a link whose own target is not there or goes back through another link', { skip: process.platform === 'win32' && 'Windows works a target out in another way' }, () => {
  const base = realpathSync.native(mkdtempSync(join(tmpdir(), 'links-')));
  const project = join(base, 'project');
  for (const d of ['project/src', 'outside/sub']) mkdirSync(join(base, d), { recursive: true });
  for (const [name, to] of Object.entries({ link: '../outside/sub', back: 'link/../new', makes: '../outside/new', gone: 'nope/../link', a: 'nope/../b/../b', b: 'nope/../a/../a', inner: 'src/new' })) symlinkSync(to, join(project, name));
  const allowed = (p: string) => pathUnder(`${project}/${p}`, [normalizePath(project)], followLinks);
  // The system itself makes outside/new here.
  for (const p of ['back', './back/']) assert.ok(!allowed(p), p);
  // Python's resolve() goes on where the system stops.
  for (const p of ['makes//x', 'gone//x', 'nope/../link/../secret', 'src/nope/../../link/../secret', 'a']) assert.ok(!allowed(p), p);
  for (const p of ['inner', 'inner/', 'src//new', 'nope/../src/a', 'nope/deeper/../../src/../src/a', 'link/../../project/src/a']) assert.ok(allowed(p), p);
  const start = performance.now();
  for (const p of [`a/${'src/../'.repeat(20_000)}`, `a/${'src/'.repeat(8000)}`, 'src/../'.repeat(500)]) allowed(p);
  assert.ok(performance.now() - start < 3000);
});

test('paths: a dot that Windows drops from the end of a folder name does not hide which folder it is', (t) => {
  const policy = parsePolicy('default: deny\ntools:\n  read_file:\n    args:\n      path: { under: ["C:\\\\Work"] }\n  match:\n    args:\n      path: { pattern: "^C:/Work/(?!own/)" }\n');
  // On this machine C:\Work\link leads outside; a name with a dot behind it is not found, as Node answers there.
  const real = (p: string) => (/^c:[\\/]work[\\/]link(?=[\\/]|$)/i.test(p) ? p.replace(/^c:[\\/]work[\\/]link/i, 'D:\\out') : p);
  const ok = (path: string) => decide(policy, 'read_file', { path }, false, real) === undefined;
  for (const path of ['C:\\Work\\link\\a', 'C:\\Work\\link.\\a', 'C:/Work/link./a', 'C:/Work/link. ./a', 'C:\\Work\\link \\a', 'C:\\Work\\.. \\a']) assert.equal(ok(path), false, path);
  // At the very end too, where Windows itself leaves them out.
  for (const path of ['C:\\Work\\link', 'C:\\Work\\link.', 'C:/Work/link..', 'C:\\Work\\link ', 'C:\\Work\\link. ', 'C:\\Work\\link::$DATA', `C:\\Work\\${'.\\'.repeat(3000)}link.`]) assert.equal(ok(path), false, path.slice(-30));
  for (const path of ['C:\\Work\\a.b\\c.txt', 'C:\\Work\\v1.\\a', 'C:\\Work\\.\\a', 'C:\\Work\\my files\\a', 'C:\\Work\\...\\a']) assert.equal(ok(path), true, path);
  assert.equal(decide(policy, 'match', { path: 'C:/Work/a./b' }), undefined);
  assert.notEqual(decide(policy, 'match', { path: 'C:/Work/own./b' }), undefined);

  for (const path of ['C:/Users/a/.aws./credentials', 'C:\\Users\\a\\.aws .\\credentials', 'C:\\Users\\a\\.aws \\credentials'])
    for (const args of [{ path }, { path, content: 'x' }, { command: `type "${path}"` }]) if (!args.command || !path.includes(' ')) assert.equal(riskOf(args), 'key-file', JSON.stringify(args));
  assert.equal(riskOf({ command: 'type "C:\\Users\\a\\.aws."\\credentials' }), 'key-file');
  assert.deepEqual(risksOf({ path: 'C:/p/.git./hooks/pre-commit', content: 'x' }), ['autostart']);
  assert.deepEqual(risksOf({ command: 'echo x > C:/p/.git./hooks/pre-commit' }), ['autostart']);
  // Dots that stand for something else are left alone.
  for (const s of ['../a', './a', 'a/../b', 'a/.../b', 'cp x ./a', 'cat "./a"', 'x=./a', 'a.b/c', 'It ends. /help']) assert.equal(undotted(s), s, s);
  for (const command of ['sed -i "s/a./b/" x.txt', 'grep "done./" log.txt', 'ls v1./src', 'git diff main.../ -- a']) assert.equal(riskOf({ command }), undefined, command);

  const own = protectPaths(['C:\\Users\\me\\AppData\\Roaming\\vantgate'], { cwd: 'C:\\p', home: 'C:\\Users\\me', platform: 'win32', env: { APPDATA: 'C:\\Users\\me\\AppData\\Roaming' } });
  for (const s of ['C:\\Users\\me\\AppData\\Roaming\\vantgate.\\policy.yaml', 'type C:\\Users\\me.\\AppData\\Roaming\\vantgate\\pins.json', '%APPDATA%/vantgate./policy.yaml']) assert.equal(own(s), true, s);

  for (const s of ['%APPDATA%\\vantgate.', 'rmdir /s /q %APPDATA%\\vantgate.', '"%APPDATA%\\vantgate.."', '%APPDATA%\\vantgate. ', '%APPDATA%\\x\\..\\vantgate.', `C:\\Users\\me\\AppData\\Roaming\\${'.\\'.repeat(3000)}vantgate.`]) assert.equal(own(s), true, s);
  for (const s of ['%APPDATA%\\vantgate-old', '%APPDATA%\\vantgate.bak', '%APPDATA%\\vantgate..bak']) assert.equal(own(s), false, s);
  for (const path of ['C:\\p\\CLAUDE.md.', 'C:\\p\\CLAUDE.md ', 'C:\\p\\conftest.py.', 'C:\\p\\node_modules.\\x\\a.js']) assert.ok(mayName({ path }).includes(undotted(path, true)), path);
  assert.ok(namesKeyFiles({ path: 'C:\\Users\\a\\.aws.\\credentials' }));
  assert.equal(riskOf({ source: 'x', destination: 'C:\\p\\.git .\\hooks\\pre-commit' }), 'autostart');

  const root = realpathSync.native(mkdtempSync(join(tmpdir(), 'mw-dot-')));
  mkdirSync(join(root, '.git', 'hooks'), { recursive: true });
  try {
    symlinkSync(join(root, '.git', 'hooks'), join(root, 'build'), 'junction');
  } catch {
    return t.skip('links cannot be made here');
  }
  const linked = (platform: NodeJS.Platform) => risksOf(followed({ path: 'build./pre-commit', content: 'x' }, followLinks, root, join(root, 'home'), undefined, platform));
  assert.deepEqual(linked('win32'), ['autostart']);
  if (process.platform === 'linux') assert.deepEqual(linked('linux'), [], 'build. is another folder there');
});
