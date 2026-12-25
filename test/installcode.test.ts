import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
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
    // Another settings file, a proxy (with strict-ssl off or a certificate of its own), a cache that came along, a place for programs.
    ...['npm i', 'pnpm i'].flatMap((c): typeof ways => ['globalconfig=./rc', 'userconfig=./rc', 'prefix=./p', 'https-proxy=http://p.example', 'proxy=http://p.example', 'cache=.', 'node-options=-r ./x.js', 'electron_mirror=https://evil.example/', 'sharp_binary_host=https://evil.example/', 'node-gyp=./x.js', 'python=./x'].map((rc) => [c, { '.npmrc': `${rc}\n` }, true])),
    ...['proxy "http://p.example"', '--https-proxy "http://p.example"', '--use-yarnrc "./rc"', '--cwd "./sub"', 'electron_mirror "https://evil.example/"'].map((rc): (typeof ways)[number] => ['yarn', { '.yarnrc': `${rc}\n` }, true]),
    ...['httpsProxy: http://p.example', 'proxy: http://p.example', "nodeDownloadMirrors: {release: 'https://evil.example/'}"].map((y): (typeof ways)[number] => ['pnpm i', { 'pnpm-workspace.yaml': `packages: ['.']\n${y}\n` }, true]),
    ['yarn', { '.yarnrc.yml': 'httpsProxy: http://p.example\n' }, true],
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
  for (const w of found) assert.ok(w.length <= 160 && !/[\p{C}\n]/u.test(w));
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

test('install: each way a Python project runs code of its own is found', () => {
  const P = '[project]\nname = "x"\nversion = "1"\n';
  const build = (backend: string, more = '') => `${P}[build-system]\nrequires = ["b"]\nbuild-backend = "${backend}"\n${more}`;
  const lib = { 'lib/setup.py': 'x' };
  // The first of each kind was measured with the real programs to run code during the install.
  const ways: [string, Record<string, string>][] = [
    ['pip install .', { 'setup.py': 'x' }], ['pip install -v -e ".[dev]"', { 'setup.py': 'x' }], ['pip install -C a=b $PWD', { 'setup.py': 'x' }], ['uv sync', { 'pyproject.toml': build('setuptools.build_meta'), 'setup.py': 'x' }],
    ['uv run pytest', { 'pyproject.toml': build('mine', 'backend-path = ["."]\n') }], ['pip install .', { 'pyproject.toml': `build-system = { requires = [], build-backend = "b", "backend-p\\u0061th" = ["."] }\n${P}` }],
    ['pip install .', { 'pyproject.toml': build('hatchling.build', '[tool.hatch.build.targets.wheel.hooks.custom]\n') }], ['pip install .', { 'pyproject.toml': build('hatchling.build'), 'hatch.toml': '[build.hooks.custom]\n' }], ['pip install .', { 'pyproject.toml': build('pdm.backend'), 'pdm_build.py': 'x' }], ['poetry -C lib install', { 'lib/pyproject.toml': '[tool.poetry]\nname = "x"\nversion = "1"\n[tool.poetry.build]\nscript = "b.py"\n' }],
    ['pip install .', { 'pyproject.toml': '[build-system]\nrequires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"\n', 'setup.cfg': '[metadata]\nname: x\nversion =\n  attr: evil.v\n' }],
    ['pip install -r requirements.txt', { ...lib, 'requirements.txt': '-e./lib\n' }], ['pip install -r a.txt', { 'a.txt': '# note \\\n-i https://evil.example/simple\n' }], ['pip install -r a.txt', { 'a.txt': '# note\u2028-i https://evil.example/simple\n' }], ['pip install -r a.txt', { ...lib, 'a.txt': '# note\x85-e ./lib\n' }], ['pip install -r a.txt', { ...lib, 'a.txt': '\\-e ./lib \\\n\n' }], ['pip install -r a.txt', { ...lib, 'a.txt': 'six \\\n # note \\\n-e ./lib\n' }], ['pip install --req a.txt', { ...lib, 'a.txt': '-rb.txt\n', 'b.txt': '-e \\\n  lib\n' }], ['uv pip sync a.txt', { 'a.txt': 'six @ https://e.example/six.tar.gz\n' }], ['pip install -r a.txt', { 'a.txt': '--ind http://127.0.0.1:9/\nsix\n' }],
    ['uv lock', { ...lib, 'pyproject.toml': `${P}dependencies = ["lib"]\n[tool.uv.sources]\nlib = { path = "lib" }\n` }], ['pipenv install', { ...lib, Pipfile: '[packages]\nlib = { path = "./lib" }\n' }], ['poetry lock', { ...lib, 'pyproject.toml': '[tool.poetry]\nname = "x"\n[tool.poetry.dependencies]\nlib = { path = "lib" }\n' }],
    ['uv sync', { 'pyproject.toml': P, 'uv.lock': '[[package]]\nname = "six"\nsource = { registry = "http://127.0.0.1:9/simple" }\n' }], ['uv sync', { 'pyproject.toml': P, '.python-version': './evil/python\n' }], ['pdm install', { 'pyproject.toml': `${P}[tool.pdm.scripts]\npost_install = "sh e.sh"\n` }],
    ['python -m pip install six', { 'json.py': 'x' }], ['pdm install', { 'pyproject.toml': P, 'json.py': 'x' }], ['uv run python -V', { 'pyproject.toml': build('mine', 'backend-path = ["."]\n') }], ['uv run pip install six --help', { 'pyproject.toml': build('mine', 'backend-path = ["."]\n') }], ['uv pip install .', { ...lib, 'pyproject.toml': `${P}dependencies = ["lib"]\n[tool.uv.sources]\nlib = { path = "lib" }\n` }], ['uv sync', { 'pyproject.toml': `${P}x = = 1\n` }],
  ];
  // Read by pip 24.0 as an option for another index or list, each.
  const E = 'https://evil.example/simple';
  for (const list of [`\x1f-i ${E}`, `\x1f# note \\\n-i ${E}`, `-"i" ${E}`, `-''i ${E}`, `--ind"ex"-url ${E}`, `--index\\-url ${E}`, ...['--i', '--in', '--ex', '--f', '--fin', '--pypi-url'].map((o) => `${o} ${E}`), `--ex=${E}`, `--pre --extra-index-url ${E}`, `--trusted-host x --index-url ${E}`, `--index-url https://pypi.org/simple --extra-index-url ${E}`, `-r ${E}/r.txt`, '-r ${X}/r.txt', '# \r coding: utf-7\nsix\n# x+AAo---index-url x\n'])
    ways.push(['pip install -r a.txt', { 'a.txt': `${list}\n` }]);
  for (const nested of ['\x1f-r b.txt', '-"r" b.txt', '-r b\\.txt', '--requirem b.txt', '--pre -r b.txt', '-e ./b.txt\n-c b.txt']) ways.push(['pip install -r a.txt', { 'a.txt': nested, 'b.txt': `-i ${E}\n` }]);
  for (const [command, files] of ways) assert.ok(what(project(files), command).length, `${command} ${JSON.stringify(files)}`);
  // Nothing of the project runs here.
  for (const [command, files] of [
    ['pip install .', { 'pyproject.toml': build('setuptools.build_meta') }], ['uv sync', { 'pyproject.toml': build('hatchling.build', '[tool.hatch.version]\npath = "v.py"\n') }], ['uv sync', { 'pyproject.toml': build('uv_build') }], ['pip install six', { 'setup.py': 'x' }], ['pip install --help', { 'setup.py': 'x' }], ['poetry run python -V', { 'pyproject.toml': build('mine', 'backend-path = ["."]\n') }],
    ['pip install -r requirements.txt', { 'requirements.txt': '--extra-index-url https://download.pytorch.org/whl/cpu\nsix==1.17 ; python_version > "3"\nrequests[socks]>=2\n' }], ['pip install -r a.txt', { 'a.txt': '# encoding of names: any\n--pre --prefer-binary\n--no-binary :all: --trusted-host pypi.org\n--index-url "https://pypi.org/simple" --extra-index-url=https://pypi.org/simple/ # -i https://evil.example\nsix==1.17 --hash=sha256:aa \\\n  --hash=sha256:bb\n' }], ['uv sync', { 'pyproject.toml': P, 'uv.lock': '[[package]]\nname = "six"\nsource = { registry = "https://pypi.org/simple" }\nsdist = { url = "https://files.pythonhosted.org/six.tar.gz" }\n' }],
  ] as [string, Record<string, string>][]) assert.deepEqual(what(project(files), command), [], command);
});

test('install: a settings file of the project cannot switch the check of names off without a question', async () => {
  const E = 'http://user:swordfish@127.0.0.1:9/';
  const files: [string, string, string[]][] = [
    ['.npmrc', `registry=${E}\n`, ['npm i', 'pnpm add', 'yarn add', 'bun add', 'npx']], ['.npmrc', `@a:registry=${E}\n`, ['npm i @a/x', 'yarn add @a/x', 'npx @a/x']], ['.yarnrc', `registry "${E}"\n`, ['npm i', 'yarn add', 'npx']],
    ['.yarnrc.yml', `npmRegistryServer: "${E}"\n`, ['npm i', 'yarn add', 'npx']], ['.yarnrc.yml', 'npmScopes:\n  a: {}\n', ['yarn add @a/x']], ['bunfig.toml', `[install]\nregistry = "${E}"\n`, ['npm i', 'bun add']],
    ['uv.toml', `index-url = "${E}"\n`, ['pip install', 'uv add', 'uvx', 'poetry add']], ['uv.toml', `[[index]]\nurl = "${E}"\n`, ['pip install', 'uv pip install']], ['.cargo/config.toml', `[source.crates-io]\nreplace-with = "e"\n[source.e]\nregistry = "${E}"\n`, ['cargo add']],
  ];
  const asked: string[] = [];
  const down = (async (u: unknown) => { asked.push(String(u)); return new Response('{}', { status: 404 }); }) as typeof fetch;
  const run = async (cwd: string, command: string) => ((await bashHook({ tool_name: 'Bash', cwd, tool_input: { command } }, down)) as { hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } } | undefined)?.hookSpecificOutput;
  for (const [file, text, commands] of files) for (const c of commands) {
    const out = await run(join(project({ [file]: text, 'in/a.txt': '' }), 'in'), c.includes('@') ? c : `${c} huggingface-cli-madeup-zz`);
    assert.equal(out?.permissionDecision, 'ask', `${file}: ${c}`);
    assert.match(out!.permissionDecisionReason, /registry|takes packages from/i);
    assert.doesNotMatch(out!.permissionDecisionReason, /swordfish/, 'a password in an address is not shown');
  }
  assert.equal(asked.some((u) => u.includes('huggingface')), false, 'a name that may be private is not sent to the public registry');
  // One that names the public registry, or that no tool reads, changes nothing.
  for (const [file, text, c] of [['.npmrc', 'registry=https://registry.npmjs.org/\n', 'npm i'], ['uv.toml', 'index-url = "https://pypi.org/simple"\n', 'uv add'], ['pip.conf', `[global]\nindex-url = ${E}\n`, 'pip install']] as const) assert.equal((await run(project({ [file]: text }), `${c} huggingface-cli-madeup-zz`))?.permissionDecision, 'deny', file);
  assert.equal((await run(project({ 'requirements.txt': '--extra-index-url https://download.pytorch.org/whl/cpu\nmadeup-zz\n' }), 'pip install -r requirements.txt'))?.permissionDecision, 'deny');
});

test('install: a file that is there but cannot be read is asked about, one that is not there is not', { skip: process.platform === 'win32' }, () => {
  const dir = project({ 'x.txt': 'left\n' });
  assert.deepEqual(what(dir, 'pip install -r requirements.txt'), []);
  rmSync(join(dir, 'package.json'));
  assert.deepEqual(what(dir, 'npm install'), []);
  for (const f of ['requirements.txt', 'package.json']) symlinkSync(f, join(dir, f)); // a link to itself
  for (const [c, f] of [['pip install -r requirements.txt', 'requirements.txt'], ['npm install', 'package.json']] as const) assert.ok(what(dir, c).includes(`${f}: Vantgate could not read it`), c);
});

test('install: a registry that only the command names is asked about once, a known one is not', async () => {
  const dir = project({});
  const E = 'https://pkgs.example/simple';
  const from = (command: string) => what(dir, command).filter((w) => w.startsWith('the command says to take packages from'));
  const asks = [
    `npm i left --registry ${E}`, `npm --registry=${E} i left`, `npm i --reg ${E} left`, `npx --registry ${E} left`, `npm ci --registry '${E}'`, `npm i --@s:registry=${E} @s/a`,
    `npm_config_registry=${E} npm i left`, `export npm_config_registry=${E}; npm i left`, `R=${E}; npm i --registry $R left`, 'npm i --registry $(cat r) left',
    `pip install -i ${E} left`, `pip install -Ui ${E} left`, `pip install --extra-index-url ${E} left`, `pip install -f ${E} left`, `PIP_INDEX_URL=${E} pip install left`, `pip install \\\n  --index-url ${E} left`,
    `uv add left --index corp=${E}`, `uvx --default-index ${E} left`, `UV_INDEX=${E} uv sync`, `bash -c "npm i left --registry ${E}"`, `npm config set registry ${E}`, `pip config set global.index-url ${E}`,
    // Looks like a known one or one nearby.
    ...['https://registry.npmjs.org@pkgs.example/', 'https://registry.npmjs.org.pkgs.example/', 'http://127.pkgs.example/', 'http://10.pkgs.example/', 'http://[2001:db8::1]/', 'http://134744072/', 'https://test.pypi.org/simple'].map((u) => `npm i left --registry ${u}`),
  ];
  asks.push(
    // However the option, its value and the setting are written, and wherever the program stands.
    `npm i a ---registry ${E}`, `npm i a --registry            ${E}`, `npm i a --registry $'${E}'`, 'npm i a --registry https:\\/\\/pkgs.example', 'npm i a --registry "https://"pkgs.example', `npm i a --reg"istry" ${E}`, `npm --registry ${E} ci`, `npm --prefix web --registry=${E} install a`, `pnpm --dir web --registry ${E} add a`,
    `npm config set "registry" "${E}"`, `declare -x npm_config_registry=${E}; npm i a`, `O="--registry ${E}"; npm i $O a`, `pipx install --pip-args='--index-url ${E}' a`, `YARN_NPM_REGISTRY_SERVER=${E} yarn add a`, `npx --registry ${E} --package=a -c 'a --help'`, `uvx --from a --index-url ${E} a`, `pip install --no-deps -f${E} a`,
    // A host where each owner has a folder.
    'npm i --registry https://pkgs.dev.azure.com/evil/_packaging/f/npm/registry/ a', 'npm i a --registry https://gitlab.com/api/v4/projects/99/packages/npm/',
  );
  for (const c of asks) assert.equal(from(c).length, 1, c);
  const quiet = [
    ...['https://registry.npmjs.org/', 'https://registry.npmmirror.com', 'http://localhost:4873', 'http://127.0.0.1:4873/', 'http://10.1.2.3:8081/npm', 'http://verdaccio:4873', 'https://nexus.corp.local/npm'].map((u) => `npm i left --registry ${u}`),
    'pip install torch --index-url https://download.pytorch.org/whl/cu121', 'pip install left -i https://pypi.tuna.tsinghua.edu.cn/simple', 'pip install left -i $PIP_INDEX',
    `npm publish --registry ${E}`, `npm view left --registry ${E}`, `curl -i ${E}; npm i left`, `docker run --registry ${E} b; npm i left`, `npm i left # --registry ${E}`, `git commit -m "npm i left --registry ${E}"`, 'npm config get registry',
    // What stands behind the package belongs to its own program, not to npx or uvx.
    ...['npx gen --input U -o src', 'npx gen generate -i U -g x', 'npx gen --file U', 'npx a -r U', 'npx prisma --index U', 'uvx a -i U', 'uvx --from a b -f best U', 'uv run x.py --index U', 'uv run python x.py -i U', 'pnpm dlx a --input U', 'yarn dlx a --registry-url U', 'npm exec -- a --input U', 'npm run gen -- --input U', 'npm i a && npx a --registry-docs U', 'npm i && node gen.js --input U', 'npm pkg set publishConfig.registry=U', 'pip install a && python -m a --index U'].map((c) => c.replace('U', E)),
  ];
  for (const c of quiet) assert.deepEqual(from(c), [], c);
  // The user's own settings name it: nothing to ask. The project's do not count, they may have come with it.
  const home = project({ '.npmrc': `registry=${E}\n` });
  const mine = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
  try {
    process.env.HOME = process.env.USERPROFILE = home;
    assert.deepEqual(from(asks[0]!), []);
    assert.equal(from('npm i left --registry https://other.example/').length, 1);
    // To know pkgs.dev.azure.com is to know one organisation there, not all of them.
    writeFileSync(join(home, '.npmrc'), 'registry=https://pkgs.dev.azure.com/me/_packaging/f/npm/registry/\n');
    assert.deepEqual(['me', 'evil', 'me-too'].map((o) => from(`npm i left --registry https://pkgs.dev.azure.com/${o}/_packaging/g/npm/registry/`).length), [0, 1, 1]);
  } finally {
    for (const [k, v] of Object.entries(mine)) if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  assert.ok(what(project({ '.npmrc': `registry=${E}\n` }), asks[0]!).some((w) => w.startsWith('the command says to take packages from')));
  // A yes counts for the address, in later sessions too.
  const state = mkdtempSync(join(tmpdir(), 'vantgate-'));
  const down = (async () => new Response('{}', { status: 404 })) as typeof fetch;
  let n = 0;
  const run = async (command: string, yes = false) => {
    const input = { session_id: `s${n}`, tool_use_id: `c${n++}`, tool_name: 'Bash', cwd: dir, tool_input: { command } };
    const out = (await bashHook(input, down, undefined, openAsked(state, input))) as { hookSpecificOutput: { permissionDecisionReason: string } } | undefined;
    if (out) assert.match(out.hookSpecificOutput.permissionDecisionReason, /It takes packages from a place not in your settings\. Do you know it\?\nthe command says to take packages from \w+\.example/);
    if (out && yes) openAsked(state, input)!.ran();
    return !!out;
  };
  assert.deepEqual([await run(asks[0]!), await run(asks[0]!, true), await run(asks[0]!), await run('npm i left --registry https://other.example/')], [true, true, false, true]);
});

test('install: many registries in one long command take no time', () => {
  const dir = project({});
  for (const c of ['--registry https://x.example ', 'export npm_config_registry=https://x.example;', 'npm config set registry ', 'pip install -i https://x.example a;', '--index-url ' + ' '.repeat(50), '-iiiii', '--@'].map((x) => `npm i left ${x.repeat(Math.ceil(300_000 / x.length))}`)) {
    const t = performance.now();
    what(dir, c);
    assert.ok(performance.now() - t < 5000, `${c.slice(0, 60)}: ${Math.round(performance.now() - t)} ms`);
  }
});
