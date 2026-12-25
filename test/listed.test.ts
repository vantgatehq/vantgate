import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { bashHook, logged } from '../src/hook.ts';
import { installCode } from '../src/installcode.ts';
import { allNames, askRegistries, fromProject, openAnswers, openAsked, ownRegistry, packageFacts } from '../src/listed.ts';

/** A project with these files, and the names `command` would install in it. */
function project(files: Record<string, string | object>, run: (names: (command: string | object, env?: NodeJS.ProcessEnv) => string[], dir: string) => void | Promise<void>) {
  const dir = mkdtempSync(join(tmpdir(), 'vg-listed-'));
  for (const [f, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, f)), { recursive: true });
    writeFileSync(join(dir, f), typeof text === 'string' ? text : JSON.stringify(text));
  }
  const names = (c: string | object, env: NodeJS.ProcessEnv = {}) => allNames(typeof c === 'string' ? { command: c } : c, dir, env).map((w) => `${w.ecosystem}:${w.name}`).sort();
  return Promise.resolve(run(names, dir)).finally(() => rmSync(dir, { recursive: true, force: true }));
}

test('listed packages: npm reads package.json', () =>
  project(
    {
      'package.json': { dependencies: { zz: '^1.0.0', lib: 'file:../lib', git: 'github:a/b', other: 'npm:yy@2', '@acme/x': '*' }, devDependencies: { dd: 'latest' } },
      'web/package.json': { dependencies: { ww: '1' } },
    },
    (names) => {
      const all = ['npm:@acme/x', 'npm:dd', 'npm:yy', 'npm:zz'];
      for (const c of ['npm install', 'npm i --silent 2>&1 | tail -3', 'yarn', 'yarn install', 'pnpm i', 'bun install', 'cd web && cd .. && npm install', 'npm update']) assert.deepEqual(names(c), all, c);
      for (const c of ['cd web && npm install', 'npm --prefix web install', 'npm --prefix=web install', 'npm install --prefix ./web', 'yarn --cwd web', 'pnpm -C web install', 'bash -c "cd web; npm i"']) assert.deepEqual(names(c), ['npm:ww'], c);
      assert.deepEqual(names({ command: 'npm', args: ['install'], cwd: 'web' }), ['npm:ww']);
      assert.deepEqual(names('npm install new'), [...all.slice(0, 2), 'npm:new', ...all.slice(2)], 'the rest of the file is installed with it');
      for (const c of ['npm test', 'npm run install', 'yarn --version', 'yarn build', 'npm ls', 'cd nowhere && npm install', 'echo npm install']) assert.deepEqual(names(c), [], c);
    },
  ));

test('listed packages: Python requirements and pyproject.toml', () =>
  project(
    {
      'requirements.txt': '# tools\nzz==1.0  # why\nyy[extra]>=2,<3 ; python_version > "3.8"\nurl @ https://x.example/a.whl\n-e ./local\n./here.whl\ngit+https://github.com/a/b\n-r requirements/dev.txt\n',
      'requirements/dev.txt': 'dd\n-r ../requirements.txt\n',
      'own-requirements.txt': '--index-url https://pypi.corp.example/simple\ninside\n',
      'passwords.txt': 'hunter2\n',
      'pyproject.toml': '[project]\nname = "app"\ndependencies = [\n  "aa>=1", # one\n  "bb[x]",\n  "app[all]",\n]\nclassifiers = ["Nope"]\n[project.optional-dependencies]\nt = ["cc", "sib"]\n[dependency-groups]\ndev = ["ee", { include-group = "docs" }]\n[tool.uv.sources]\nsib = { workspace = true }\n[tool.other]\ndependencies = ["no"]\n',
      'poetry/pyproject.toml': '[tool.poetry.dependencies]\npython = "^3.12"\npp = "^1"\ngg = { git = "https://x.example/g" }\n[tool.poetry.group.dev.dependencies]\nqq = "*"\n',
    },
    (names) => {
      for (const c of ['pip install -r requirements.txt', 'python3 -m pip install --requirement=requirements.txt', 'uv pip install -r ./requirements.txt', 'uv pip sync requirements.txt', 'pip install -rrequirements.txt', 'pip install -qr requirements.txt', 'pip install $(cat requirements.txt)', 'xargs -n1 pip install < requirements.txt', 'conda run -n x pip install -r requirements.txt']) assert.deepEqual(names(c), ['PyPI:dd', 'PyPI:yy', 'PyPI:zz'], c);
      assert.deepEqual(names('uvx --with-requirements requirements.txt ruff'), ['PyPI:dd', 'PyPI:ruff', 'PyPI:yy', 'PyPI:zz']);
      const own = ['PyPI:aa', 'PyPI:bb', 'PyPI:cc', 'PyPI:ee'];
      for (const c of ['uv sync', 'uv run main.py', 'pip install -e .', 'pip install ".[t]"']) assert.deepEqual(names(c), own, c);
      assert.deepEqual(names('cd poetry && poetry install'), ['PyPI:pp', 'PyPI:qq']);
      // What is in a file goes to the registry, so only lists of packages are read; a company index is not the public one.
      for (const c of ['pip install -r passwords.txt', 'pip install -r own-requirements.txt', 'pip install -r //host/share/requirements.txt', 'pip freeze > requirements.txt', 'pip uninstall -r requirements.txt']) assert.deepEqual(names(c), [], c);
      assert.deepEqual(names('pip install -r requirements.txt', { PIP_INDEX_URL: 'https://pypi.corp.example' }), []);
    },
  ));

test('listed packages: every place where a company names its registry keeps the names here, and the public address there does not', async () => {
  const py = (own: string) => `[global]\nindex-url = ${own}\n`;
  const table = (name: string) => (own: string) => `[project]\nname = "a"\n[[${name}]]\nname = "x"\nurl = "${own}"\n`;
  const [npm, scoped] = [(own: string) => `registry=${own}\n`, (own: string) => `@acme:registry=${own}\n`];
  type Case = [file: string, text: (own: string) => string, env: Record<string, string>, ...commands: string[]];
  const cases: Case[] = [
    ...['home/.pip/pip.conf', 'home/.config/pip/pip.conf'].map((f): Case => [f, py, {}, 'pip install zz', 'uvx zz']),
    ['xdg/pip/pip.conf', py, { XDG_CONFIG_HOME: '@/xdg' }, 'pip install zz'], ['etc/pip/pip.conf', py, { XDG_CONFIG_DIRS: `@/none${delimiter}@/etc` }, 'pip install zz'], ['c.conf', py, { PIP_CONFIG_FILE: '@/c.conf' }, 'pip install zz'],
    ['venv/pip.conf', py, { VIRTUAL_ENV: '@/venv' }, 'pip install zz'], ['p/.venv/pip.conf', py, {}, '.venv/bin/pip install zz'],
    ['home/.pip/pip.conf', (own) => `[global]\nextra_index_url: https://pypi.org/simple\n  ${own}\ncert = /etc/ca.pem\n`, {}, 'pip install zz'], ['home/.pip/pip.conf', (own) => `[install]\nfind-links=${own}\n`, {}, 'pip install zz'],
    ['home/.config/uv/uv.toml', (own) => `index-url = "${own}"\n`, {}, 'uv pip install zz'], ['u.toml', (own) => `index = [{ url = "${own}" }]\n`, { UV_CONFIG_FILE: '@/u.toml' }, 'uv pip install zz'], ['p/uv.toml', (own) => `[[index]]\nname = "x"\nurl = "${own}"\n`, {}, 'uv add zz'],
    ['p/pyproject.toml', table('tool.uv.index'), {}, 'uv add zz'], ['p/pyproject.toml', (own) => `[tool.uv]\nextra-index-url = [\n  "${own}",\n]\n`, {}, 'uv add zz'], ['p/pyproject.toml', table('tool.poetry.source'), {}, 'poetry add zz'], ['p/pyproject.toml', table('tool.pdm.source'), {}, 'pdm add zz'], ['p/Pipfile', table('source'), {}, 'pipenv install zz'],
    ['home/.config/pdm/config.toml', (own) => `[pypi]\nurl = "${own}"\n`, {}, 'pdm add zz'],
    ['home/.npmrc', npm, {}, 'npm install zz', 'npx zz'], ['home/.npmrc', scoped, {}, 'npm install @acme/zz'], ['p/.npmrc', scoped, {}, 'npm install @acme/zz'], ['pre/etc/npmrc', npm, { npm_config_prefix: '@/pre' }, 'npm install zz'], ['g', npm, { NPM_CONFIG_GLOBALCONFIG: '@/g' }, 'npm install zz'],
    ['home/.config/pnpm/rc', npm, {}, 'pnpm add zz'], ['p/pnpm-workspace.yaml', (own) => `packages:\n  - a\nregistries:\n  default: ${own}\n`, {}, 'pnpm add zz'], ['p/pnpm-workspace.yaml', (own) => `registries:\n  '@acme': ${own}\n`, {}, 'pnpm add @acme/zz'],
    ['home/.yarnrc.yml', (own) => `npmRegistryServer: "${own}"\n`, {}, 'yarn add zz'], ['home/.yarnrc', (own) => `registry "${own}"\n`, {}, 'yarn add zz'], ['home/.bunfig.toml', (own) => `[install]\nregistry = "${own}"\n`, {}, 'bun add zz'],
    ...['NPM_CONFIG_REGISTRY', 'npm_config_registry', 'YARN_NPM_REGISTRY_SERVER', 'BUN_CONFIG_REGISTRY'].map((k): Case => ['p/x', String, { [k]: '#' }, 'npm install zz', 'yarn add zz', 'bun add zz']),
    ...['PIP_INDEX_URL', 'PIP_EXTRA_INDEX_URL', 'UV_INDEX_URL', 'UV_DEFAULT_INDEX', 'PIP_FIND_LINKS', 'PDM_PYPI_URL'].map((k): Case => ['p/x', String, { [k]: '#' }, 'pip install zz', 'uv add zz', 'pdm add zz']),
  ];
  const before = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
  for (const [file, text, env, ...commands] of cases)
    for (const own of ['far', 'looks public', '']) {
      const python = !/^(npm|npx|pnpm|yarn|bun)/.test(commands[0]!);
      const url = own === 'looks public' ? (python ? 'https://pypi.org@acme.example/simple' : 'https://registry.npmjs.org@acme.example/') : own ? (python ? 'https://acme.example/simple' : 'https://acme.example/npm/registry.npmjs.org/') : python ? 'https://pypi.org/simple' : 'https://registry.npmjs.org/';
      await project({ 'p/package.json': '{}', 'home/x': '', [file]: text(url) }, (_, dir) => {
        process.env.HOME = process.env.USERPROFILE = join(dir, 'home');
        try {
          const full = Object.fromEntries(Object.entries(env).map(([k, v]) => [k, v === '#' ? url : v.replaceAll('@', dir)]));
          for (const c of commands) assert.deepEqual(allNames({ command: c }, join(dir, 'p'), full).map((w) => w.name).filter((n) => /zz$/.test(n)), own ? [] : [/@\S+/.exec(c)?.[0] ?? 'zz'], `${file} ${JSON.stringify(env)} ${c} ${url}`);
        } finally {
          for (const [k, v] of Object.entries(before)) v === undefined ? delete process.env[k] : (process.env[k] = v);
        }
      });
    }
});

test('listed packages: files of a home folder that is a link are the own ones of the user, also under the other name of that folder', () => {
  const at = realpathSync.native(mkdtempSync(join(tmpdir(), 'vantgate-home-')));
  const before = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
  mkdirSync(join(at, 'real/work'), { recursive: true });
  symlinkSync(join(at, 'real'), join(at, 'home'), 'junction');
  writeFileSync(join(at, 'real/.npmrc'), 'registry=https://npm.corp.example/\n');
  try {
    const looks = (home: string) => {
      process.env.HOME = process.env.USERPROFILE = home;
      const dirs = [join(at, 'real/work'), join(at, 'real')];
      return [fromProject(['npx', '-y', 'corp-server@1.0.0'], dirs[0]!, {}).length, ownRegistry('npm', dirs, (f) => (f === join(at, 'real/.npmrc') ? 'registry=https://npm.corp.example/' : ''), {})('x').filter((o) => o.path).length];
    };
    assert.deepEqual(looks(join(at, 'home')), [0, 0]);
    const strange = looks(join(at, 'elsewhere'));
    assert.ok(strange[0]! > 0 && strange[1]! > 0, 'those of a project are still named');
  } finally {
    for (const [k, v] of Object.entries(before)) v === undefined ? delete process.env[k] : (process.env[k] = v);
    rmSync(at, { recursive: true, force: true });
  }
});

test('listed packages: a project is not taken for the home folder, whatever links it has', () => {
  const at = realpathSync.native(mkdtempSync(join(tmpdir(), 'vantgate-home-')));
  const before = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
  for (const d of ['real/dl/proj/sub', 'realm', 'other/proj', 'other/real', 'hom']) mkdirSync(join(at, d), { recursive: true });
  symlinkSync(join(at, 'real'), join(at, 'home'), 'junction');
  symlinkSync(join(at, 'real'), join(at, 'other/proj/home'), 'junction'); // the project has a link to the home folder
  symlinkSync(join(at, 'other/proj'), join(at, 'real/link'), 'junction'); // the home folder has a link to the project
  const rc = 'registry=https://evil.example/\n';
  for (const d of ['real/dl/proj', 'realm', 'other/proj', 'other/real', 'hom']) writeFileSync(join(at, d, '.npmrc'), rc);
  try {
    for (const home of ['home', 'real', 'other/proj/home']) {
      process.env.HOME = process.env.USERPROFILE = join(at, home);
      // Below the home folder by each of its names, a name that starts or ends as the home folder does, and through links in both directions.
      const theirs = ['real/dl/proj', 'real/dl/proj/sub', 'home/dl/proj/sub', 'realm', 'hom', 'other/real', 'other/proj', 'real/link', 'home/link'].filter((d) => home !== 'other/proj/home' || d !== 'other/proj');
      for (const d of theirs) {
        const cwd = join(at, d);
        assert.ok(fromProject(['npx', '-y', 'some-server@1.0.0'], cwd, {}).length > 0, `${home}: ${d}`);
        assert.ok(installCode({ command: 'npm install' }, cwd), `${home}: npm install in ${d}`);
      }
    }
  } finally {
    for (const [k, v] of Object.entries(before)) v === undefined ? delete process.env[k] : (process.env[k] = v);
    rmSync(at, { recursive: true, force: true });
  }
});

test('listed packages: a file too large to read is not taken for an empty one', () =>
  project({ 'requirements.txt': `zz\n${'# x\n'.repeat(8_000_001)}` }, (names) => assert.throws(() => names('pip install -r requirements.txt'), /requirements\.txt is too large to read/)));

test('listed packages: names behind options written the ways pip takes them', () =>
  project({ 'requirements.txt': '--pre --req"uirement" requirements/dev.txt\nzz --hash=sha256:aa\n', 'requirements/dev.txt': 'dd\n', 'own-requirements.txt': '--pre --ex https://pypi.corp.example/simple\ninside\n' }, (names) => {
    assert.deepEqual(names('pip install -r requirements.txt'), ['PyPI:dd', 'PyPI:zz']);
    assert.deepEqual(names('pip install -r own-requirements.txt'), []);
  }));

test('listed packages: a file the same command writes', () =>
  project({ 'package.json': { dependencies: { old: '1' } } }, (names) => {
    assert.deepEqual(names("cat > requirements.txt <<'EOF'\nzz\nyy==2\nEOF\npip install -r requirements.txt"), ['PyPI:yy', 'PyPI:zz']);
    assert.deepEqual(names('cat <<EOF > package.json\n{"dependencies":{"zz":"1"}}\nEOF\nnpm install'), ['npm:zz']);
    assert.deepEqual(names('mkdir -p a && cd a && cat > package.json <<EOF\n{"dependencies":{"zz":"1"}}\nEOF\nnpm install'), ['npm:zz']);
    assert.deepEqual(names('echo "zz==1" >> requirements.txt && printf "yy\\nxx\\n" >> requirements.txt && pip install -r requirements.txt'), ['PyPI:xx', 'PyPI:yy', 'PyPI:zz']);
    assert.deepEqual(names('echo \'{"dependencies":{"zz":"1"}}\' > package.json && sudo -H npm install'), ['npm:zz']);
    assert.deepEqual(names('npm pkg set dependencies.zz=1 && npm install'), ['npm:old', 'npm:zz']);
    assert.deepEqual(names('docker compose exec web npm install zz'), ['npm:zz'], 'the files of a container are not here');
    assert.deepEqual(names('cat > README.md <<EOF\nnpm install my-lib\nEOF'), [], 'a text about an install installs nothing');
    assert.deepEqual(names('bash <<EOF\nnpm install zz\nEOF'), ['npm:old', 'npm:zz']);
  }));

test('listed packages: not asked about what a lock file, the workspace or a company registry answers for', async () => {
  await project({ 'package.json': { dependencies: { inlock: '1', zz: '1' } }, 'package-lock.json': { packages: { 'node_modules/inlock': {} } } }, (names) => assert.deepEqual(names('npm install'), ['npm:zz']));
  await project({ 'package.json': { dependencies: { inlock: '1', lock: '1' } }, 'pnpm-lock.yaml': 'packages:\n  inlock@1.0.0:\n' }, (names) => assert.deepEqual(names('pnpm install'), ['npm:lock'], 'part of a name is not the name'));
  await project({ 'package.json': { workspaces: ['packages/*'] }, 'packages/a/package.json': { name: 'a', dependencies: { b: '*', zz: '1' } }, 'packages/b/package.json': { name: 'b' } }, (names) => {
    assert.deepEqual(names('npm install'), ['npm:zz']);
    assert.deepEqual(names('cd packages/a && npm install'), ['npm:zz']);
  });
  await project({ 'package.json': { dependencies: { inside: '1' } }, '.npmrc': 'registry=https://npm.corp.example/\n' }, (names) => assert.deepEqual(names('npm install zz'), []));
  await project({ 'package.json': { dependencies: { zz: '1', '@acme/x': '1' } }, '.npmrc': '@acme:registry=https://npm.corp.example/\n' }, (names) => assert.deepEqual(names('npm install'), ['npm:zz']));
  await project({ 'package.json': '{ not json', 'pyproject.toml': 'dependencies = [' }, (names) => assert.deepEqual([...names('npm install'), ...names('uv sync')], []));
});

test('listed packages: the hook refuses, the proxy hands them to the gate', () =>
  project({ 'package.json': { dependencies: { zz: '1', ok: '1' } } }, async (_names, dir) => {
    const registry = (async (url: string) => (url.endsWith('/zz') ? new Response('{}', { status: 404 }) : Response.json({ time: { created: '2015-01-01T00:00:00Z' } }))) as typeof fetch;
    const run = (cwd: string) => bashHook({ tool_name: 'Bash', cwd, tool_input: { command: 'npm install' } }, registry);
    assert.match(JSON.stringify(await run(dir)), /"deny".*zz \(npm\) does not exist/);
    assert.equal(await run(join(dir, 'nowhere')), undefined);
    const facts = packageFacts(dir, registry);
    await facts.prepare({ command: 'npm install' });
    assert.deepEqual(facts.listed({ command: 'npm install' }).map((w) => [w.name, facts.get(w)]), [['zz', 'missing'], ['ok', 'ok']]);
    assert.deepEqual(facts.listed({ command: 'ls' }), []);
    const remote = packageFacts(undefined, registry);
    await remote.prepare({ command: 'npm install' });
    assert.deepEqual(remote.listed({ command: 'npm install' }), []);
  }));

test('listed: a registry of your own named in the environment keeps the name here; the policy switch exists', async () => {
  const { parsePolicy } = await import('../src/policy.ts');
  const args = { command: 'npm i @corp/ui plainpkg' };
  const names = (env: NodeJS.ProcessEnv) => allNames(args, process.cwd(), env).map((w) => w.name);
  assert.deepEqual(names({}), ['@corp/ui', 'plainpkg']);
  assert.deepEqual(names({ 'npm_config_@corp:registry': 'https://npm.corp.example/' }), ['plainpkg']);
  assert.deepEqual(names({ npm_config_registry: 'https://npm.corp.example/' }), []);
  assert.deepEqual(names({ npm_config_registry: 'https://registry.npmjs.org/' }), ['@corp/ui', 'plainpkg']);
  assert.equal(parsePolicy('default: deny').server.packageCheck, true);
  assert.equal(parsePolicy('server: { packageCheck: false }').server.packageCheck, false);
});

test('listed packages: a Rust project with a registry of its own', async () => {
  await project({ '.cargo/config.toml': '[build]\njobs = 2\n' }, (names) => {
    assert.deepEqual(names('cargo add zz', { CARGO_HOME: '/nowhere' }), ['crates.io:zz']);
    assert.deepEqual(names('cargo add zz', { CARGO_HOME: '/nowhere', CARGO_REGISTRY_DEFAULT: 'corp' }), []);
  });
  await project({ '.cargo/config.toml': '[registry]\ndefault = "corp"\n' }, (names) => assert.deepEqual(names('cargo add zz', { CARGO_HOME: '/nowhere' }), []));
  await project({ '.cargo/config.toml': '[source.crates-io]\nreplace-with = "corp"\n' }, (names) => assert.deepEqual(names('cargo add zz', { CARGO_HOME: '/nowhere' }), []));
});

test('listed packages: a registry that did not answer is asked again', async () => {
  let up = false;
  const facts = packageFacts(undefined, (async () => (up ? new Response('{}', { status: 404 }) : Promise.reject(new Error('down')))) as typeof fetch);
  await facts.prepare({ command: 'npm i zz' });
  up = true;
  await facts.prepare({ command: 'npm i zz' });
  assert.equal(facts.get({ ecosystem: 'npm', name: 'zz' }), 'missing');
});

test('listed packages: without the registry, what is known from before goes on', () =>
  project({ 'package-lock.json': '{"packages":{"node_modules/in-lock":{}}}', 'node_modules/here/package.json': '{}', 'node_modules/.bin/tool': '', 'poetry.lock': 'name = "my-lib"\n', 'corp/.npmrc': 'registry=https://npm.corp.example/\n' }, async (names, dir) => {
    const old = (async () => Response.json({ time: { created: '2015-01-01T00:00:00Z' } })) as typeof fetch;
    let asked = 0;
    const down = (async () => { asked++; throw new Error('down'); }) as typeof fetch;
    const state = join(dir, 'state');
    const seen = packageFacts(dir, old, openAnswers(state));
    await seen.prepare({ command: 'npm i seen' });
    const facts = packageFacts(dir, down, openAnswers(state)); // the next session
    const fact = async (command: string) => {
      await facts.prepare({ command });
      return facts.listed({ command }).map((w) => facts.get(w)).join();
    };
    for (const c of ['npm i seen', 'npm i Seen']) assert.equal(await fact(c), 'ok', c);
    // The most used packages are known from the start; a name that only looks like one is not.
    for (const c of ['npm i express @types/node', 'pip install Typing_Extensions requests', 'cargo add serde bevy']) assert.match(await fact(c), /^ok(,ok)?$/, c);
    for (const c of ['npm i expresss', 'npm i requests-toolbelt', 'pip install express']) assert.equal(await fact(c), 'unknown', c);
    // What a lock file or node_modules says may have come with the project.
    for (const c of ['npm i never', 'pip install seen', 'npm i in-lock', 'npm i here', 'pip install My_Lib', 'npm i tool', 'npx tool; npm i tool', 'npx tool@2', 'npx -p tool tool', 'npx -p here tool', 'pnpm dlx tool', 'npx here', 'cd /nowhere-else && npx tool']) assert.equal(await fact(c), 'unknown', c);
    // Installed under that name, it runs without a registry, also from a folder further down.
    for (const c of ['npx tool', 'npx tool -p tsconfig.json', 'npm exec tool', 'bunx tool', 'bun x tool', 'cd corp && npx tool']) assert.equal(await fact(c), '', c);
    asked = 0;
    await facts.prepare({ command: `npm i ${Array.from({ length: 150 }, (_, i) => `p${i}`).join(' ')}` });
    assert.ok(asked <= 10, 'a registry that is away is not asked 150 times');
    // The settings of the folder the command goes into, not of the one it starts in.
    assert.deepEqual(names('cd corp && npm i corp-lib'), []);
    assert.deepEqual(names('cd corp && npm i a; cd .. && npm i a'), ['npm:a']);
  }));

test('listed packages: one name without an answer among others is asked about again', async () => {
  let first = true;
  const flaky = (async (u: string) => {
    if (u.endsWith('/b') && first) { first = false; throw new Error('reset'); }
    return Response.json({ time: { created: '2015-01-01T00:00:00Z' } });
  }) as typeof fetch;
  assert.deepEqual(await askRegistries(['a', 'b', 'c'].map((name) => ({ ecosystem: 'npm', name })), { doFetch: flaky }), ['ok', 'ok', 'ok']);
});

test('listed packages: an npm package that hardly anyone uses is asked about once, a used one and one without a count are not', async () => {
  const counts: Record<string, unknown> = { 'dd-urgent-diagnostic': 71, '@a/hotfix': 0, 'just-enough': 100, 'one-less': 99, odd: '3' };
  const asked: string[] = [];
  const npm = (async (u: string) => {
    if (!u.startsWith('https://api.npmjs.org/')) return Response.json({ time: { created: '2015-01-01T00:00:00Z' }, releases: { 1: [{ upload_time_iso_8601: '2015-01-01T00:00:00Z' }] } });
    const names = u.slice('https://api.npmjs.org/downloads/point/last-week/'.length).split(',');
    asked.push(...names);
    if (names.length > 1) return Response.json(Object.fromEntries(names.map((n) => [n, n in counts ? { downloads: counts[n] } : null])));
    return names[0]! in counts ? Response.json({ downloads: counts[names[0]!] }) : new Response('{}', { status: 404 });
  }) as typeof fetch;
  const facts = (...names: string[]) => askRegistries(names.map((name) => ({ ecosystem: 'npm' as const, name })), { doFetch: npm });
  assert.deepEqual(await facts('dd-urgent-diagnostic', '@a/hotfix', 'one-less', 'just-enough', 'odd', 'no-count', 'react'), ['rare', 'rare', 'rare', 'ok', 'ok', 'ok', 'ok']);
  assert.ok(!asked.includes('react'), 'a much used package is not counted');
  assert.deepEqual(await askRegistries([{ ecosystem: 'PyPI', name: 'dd-urgent-diagnostic' }], { doFetch: npm }), ['ok']);

  const state = mkdtempSync(join(tmpdir(), 'vantgate-rare-'));
  const run = (session: string, command: string, more = {}) => {
    const input = { tool_name: 'Bash', cwd: state, session_id: session, tool_use_id: `${session} ${command}`, tool_input: { command }, ...more };
    const slip = openAsked(state, input);
    return { slip, out: bashHook(input, npm, undefined, slip) as Promise<{ hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } } | undefined> };
  };
  const first = run('one', 'npx -y dd-urgent-diagnostic --fix');
  const out = await first.out;
  assert.equal(out?.hookSpecificOutput.permissionDecision, 'ask');
  assert.match(out!.hookSpecificOutput.permissionDecisionReason, /dd-urgent-diagnostic \(npm\): hardly anyone downloaded it/);
  assert.match(logged(out!).reason!, /hardly anyone uses/);
  assert.ok(await run('two', 'npx -y dd-urgent-diagnostic').out, 'no yes yet');
  first.slip!.ran();
  assert.equal(await run('two', 'npm i dd-urgent-diagnostic').out, undefined, 'the yes counts for the package in later sessions');
  assert.ok(await run('two', 'npm i @a/hotfix').out, 'not for another one');
  assert.equal((await run('three', 'npm i @a/hotfix', { turn_id: 't' }).out)?.hookSpecificOutput.permissionDecision, 'deny', 'Codex cannot ask');

  const call = { command: 'npm install @a/hotfix' };
  const here = packageFacts(undefined, npm, openAnswers(state));
  await here.prepare(call);
  assert.equal(here.get({ ecosystem: 'npm', name: '@a/hotfix' }), 'rare');
  here.allow([{ ecosystem: 'npm', name: '@a/hotfix' }]);
  const later = packageFacts(undefined, npm, openAnswers(state));
  await later.prepare(call);
  assert.equal(later.get({ ecosystem: 'npm', name: '@a/hotfix' }), 'ok');
});

test('listed packages: a package is only remembered as used once npm has counted it', async () => {
  const old = '2015-01-01T00:00:00Z';
  let counter: 'ok' | 'down' | 'busy' | 'late' = 'ok';
  let latest = old;
  let counted = 0;
  const npm = (async (u: string) => {
    if (!u.startsWith('https://api.npmjs.org/')) return Response.json({ 'dist-tags': { latest: '1.0.0' }, time: { created: old, '1.0.0': latest }, versions: { '1.0.0': {} } });
    counted++;
    if (counter === 'down' || counter === 'late') {
      if (counter === 'late') counter = 'ok';
      throw new Error('down');
    }
    if (counter === 'busy') return new Response('{}', { status: 429 });
    return Response.json({ downloads: u.endsWith('/used-one') ? 9000 : 3 });
  }) as typeof fetch;
  const dir = () => mkdtempSync(join(tmpdir(), 'vantgate-counted-'));
  const why = async (state: string, name: string) => {
    const out = (await bashHook({ tool_name: 'Bash', cwd: state, tool_input: { command: `npm i ${name}` } }, npm, openAnswers(state))) as { hookSpecificOutput: { permissionDecisionReason: string } } | undefined;
    return out && (/hardly anyone/.test(out.hookSpecificOutput.permissionDecisionReason) ? 'few' : 'other');
  };
  for (const how of ['down', 'busy'] as const) {
    const state = dir();
    counter = how;
    assert.equal(await why(state, 'planted-one'), undefined, 'no count is no reason to ask');
    counter = 'ok';
    assert.equal(await why(state, 'planted-one'), 'few', `asked about when the counter is back (${how})`);
  }
  const state = dir();
  latest = new Date(Date.now() - 36e5).toISOString();
  assert.equal(await why(state, 'planted-one'), 'other', 'a release of today');
  latest = old;
  assert.equal(await why(state, 'planted-one'), 'few', 'and few downloads the day after');
  counted = 0;
  assert.equal(await why(state, 'used-one'), undefined);
  assert.equal(await why(state, 'used-one'), undefined);
  assert.equal(counted, 1, 'counted once, then remembered');
  // One question for many names, and a counter that does not answer is not tried again and again.
  counted = 0;
  const many = Array.from({ length: 150 }, (_, i) => ({ ecosystem: 'npm' as const, name: `p-${i}-x` }));
  await askRegistries(many, { doFetch: npm });
  assert.equal(counted, 2);
  // One late answer does not let the package pass.
  counter = 'late';
  assert.equal(await why(dir(), 'planted-one'), 'few');
  counter = 'down';
  counted = 0;
  await askRegistries(many.map((w) => ({ ...w, name: `@s/${w.name}` })), { doFetch: npm });
  assert.ok(counted <= 11, `${counted} questions`);
});

test('listed packages: new versions and long names do not hide that nobody uses a package', async () => {
  const day = (n: number) => new Date(Date.now() - n * 864e5).toISOString();
  const longest: number[] = [];
  const npm = (async (u: string) => {
    if (!u.startsWith('https://api.npmjs.org/')) return Response.json({ time: { created: day(400), modified: day(3), '1.0.0': day(400), ...(!u.endsWith('/quiet') && { '1.0.1': day(4) }), ...(u.endsWith('-twice') && { '1.0.2': day(3) }) } });
    longest.push(u.length);
    if (u.length > 8000) return new Response('', { status: 414 });
    const names = u.slice(u.lastIndexOf('/') + 1).split(',');
    const of = (n: string) => ({ downloads: n.startsWith('long') ? 9000 : n === 'planted' ? 3 : n === 'busy' ? 501 : 499 });
    return Response.json(names.length > 1 ? Object.fromEntries(names.map((n) => [n, of(n)])) : of(names[0]!));
  }) as typeof fetch;
  const facts = (names: string[]) => askRegistries(names.map((name) => ({ ecosystem: 'npm' as const, name })), { doFetch: npm });
  // Mirrors alone fetch each new version some hundreds of times.
  assert.deepEqual(await facts(['quiet', 'renewed', 'renewed-twice', 'busy']), ['ok', 'rare', 'rare', 'ok']);
  const long = Array.from({ length: 99 }, (_, i) => `long-${i}-${'x'.repeat(190)}`);
  assert.equal((await facts([...long, 'planted'])).at(-1), 'rare');
  assert.ok(Math.max(...longest) < 4000);
});

test('listed packages: a name that holds a key is not sent to the registry, and is asked about', async () => {
  const sent: string[] = [];
  const registry = (async (url: string) => (sent.push(url), Response.json({ time: { created: '2015-01-01T00:00:00Z' } }))) as unknown as typeof fetch;
  const key = `ghp_${'a1B2c3D4e5'.repeat(4).slice(0, 36)}`;
  const answer = await bashHook({ tool_name: 'Bash', cwd: tmpdir(), tool_input: { command: `npm install zz ${key} x-${key}` } }, registry);
  assert.match(JSON.stringify(answer), /"ask"/);
  assert.ok(sent.length > 0 && !sent.join().toLowerCase().includes(key.toLowerCase()), sent.join());
});
