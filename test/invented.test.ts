import { test } from 'node:test';
import assert from 'node:assert/strict';
import { installNames, lookUp } from '../src/invented.ts';

const names = (args: unknown) => installNames(args).map((w) => `${w.ecosystem}:${w.name}`);

test('invented packages: the names a command would install', () => {
  assert.deepEqual(names({ command: 'npm install express-jwt-auth@2.1 lodash --save' }), ['npm:express-jwt-auth', 'npm:lodash']);
  assert.deepEqual(names({ command: 'cd app && pnpm add @acme/ui-kit@^3 && npx -y create-fastapi-app my-app' }), ['npm:@acme/ui-kit', 'npm:create-fastapi-app']);
  assert.deepEqual(names({ cmd: ['bash', '-c', 'pip install "requests-toolkit[socks]>=2" huggingface-cli -r req.txt'] }), ['PyPI:requests-toolkit', 'PyPI:huggingface-cli']);
  assert.deepEqual(names({ script: 'python -m pip install --upgrade flask-gpt; uvx ruff-format-pro check .' }), ['PyPI:flask-gpt', 'PyPI:ruff-format-pro']);
  assert.deepEqual(names({ path: 'README.md', content: 'Install:\n\nnpm install my-unpublished-lib' }), [], 'text written to a file installs nothing');
  assert.deepEqual(names({ command: 'sudo pip3 install yamlx' }), ['PyPI:yamlx']);
  // Other ways to write it: in front, between, through a runner, over several lines, as a list of words.
  for (const command of ['NODE_ENV=dev npm i zz', '/usr/bin/npm install zz', 'npm.cmd -g install zz', 'npm --prefix web install zz', 'yarn workspace web add zz', 'pnpm --filter web add -D zz', 'if true; then npm i zz; fi', 'npm install \\\n  zz', 'npm i alias@npm:zz@1', 'npx --package=zz tool', 'npx -p zz tool', 'npm exec -- zz', 'pnpm dlx zz', 'docker exec app sh -c "npm i zz"', ['npm', 'install', 'zz'], ['bash', '-c', 'cd a && npm i zz']])
    assert.deepEqual(names({ command }), ['npm:zz'], String(command));
  for (const command of ['python3.12 -m pip install zz', 'py -3 -m pip --quiet install zz', './venv/bin/pip install zz', 'poetry add zz', 'uv tool install zz', 'uvx --from zz tool', 'uv run --with zz x.py', 'env A=1 pip install -t lib zz'])
    assert.deepEqual(names({ command }), ['PyPI:zz'], command);
  assert.deepEqual(names({ command: 'npm', args: ['create', 'zz'] }), ['npm:create-zz']);
  // What stands next to a name is not a name: output, comments, values of options.
  for (const command of ['pip install zz 2>&1 | tail -5', 'pip install zz > log.txt', 'pip install -qr list.txt zz', 'pip install zz < answers.txt', 'pip install zz # needed for http', 'pip install --timeout 60 zz', 'uv add --group dev zz', 'pip install "zz>=2,<3" || true']) assert.deepEqual(names({ command }), ['PyPI:zz'], command);
  assert.deepEqual(names({ command: 'npm i -w web zz --omit dev 2>/dev/null' }), ['npm:zz']);
  // Not from the public registries by name.
  for (const command of ['npm install', 'npm install ./lib ../x', 'pip install -e .', 'npm i git+https://github.com/a/b.git', 'pip install https://x.example/p.whl', 'npm install --registry https://npm.acme.dev acme-auth', 'pip install -i https://pypi.acme.dev/simple acme-auth', 'echo "how to npm install things"', 'npm run install-deps', 'npm run add zz', 'npm uninstall zz', 'npm init -y', 'npm install ./a.tgz b-1.0.0.tgz', 'uv python install 3.12', 'git commit -m "npm install zz"', 'pip install -r zz.txt'])
    assert.deepEqual(names({ command }), [], command);
});

test('invented packages: what the registry says', async () => {
  const now = Date.parse('2026-12-22T00:00:00Z');
  const fake = (status: number, body: unknown = {}) => (async () => new Response(JSON.stringify(body), { status })) as typeof fetch;
  const npm = { ecosystem: 'npm' as const, name: 'x' };
  const py = { ecosystem: 'PyPI' as const, name: 'x' };
  assert.equal(await lookUp(fake(404), npm, now), 'missing');
  assert.equal(await lookUp(fake(200, { time: { created: '2026-12-10T00:00:00Z' } }), npm, now), 'new');
  assert.equal(await lookUp(fake(200, { time: { created: '2019-01-01T00:00:00Z' } }), npm, now), 'ok');
  assert.equal(await lookUp(fake(200, { 'dist-tags': { latest: '0.0.1-security' }, time: { created: '2017-07-19T00:00:00Z' } }), npm, now), 'missing', 'an empty package npm keeps under a name it took down');
  assert.equal(await lookUp(fake(200, { crate: { created_at: '2024-01-01T00:00:00Z' } }), { ecosystem: 'crates.io', name: 'zz' }, now), 'ok');
  assert.equal(await lookUp(fake(200, { releases: {} }), py, now), 'missing');
  assert.equal(await lookUp(fake(200, { releases: { '1.0': [{ upload_time_iso_8601: '2026-12-20T00:00:00Z' }] } }), py, now), 'new');
  assert.equal(await lookUp(fake(500), npm, now), 'unknown');
  assert.equal(await lookUp((async () => { throw new Error('offline'); }) as typeof fetch, py, now), 'unknown');
  let asked = '';
  await lookUp((async (u: string) => ((asked = u), new Response('{}', { status: 404 }))) as typeof fetch, { ecosystem: 'npm', name: '@acme/ui' }, now);
  assert.equal(asked, 'https://registry.npmjs.org/@acme%2Fui');
});

test('invented: other names of a tool or its command, and a command inside another', () => {
  for (const c of ['npm in zz', 'npm isntall zz', 'npm it zz', 'npm exe zz', 'pn add zz', 'pnx zz', 'pnpm m add zz', 'pnpm add -w zz', 'pnpm --package zz dlx x', 'yarnpkg add zz', 'yarn workspaces foreach -A add zz', 'bun a zz', 'bunx --cwd web zz', 'npm add npm:zz'])
    assert.deepEqual(names({ command: c }), ['npm:zz'], c);
  for (const c of ['npm cr zz', 'npm inni zz', 'pn create zz', 'bun c zz']) assert.deepEqual(names({ command: c }), ['npm:create-zz'], c);
  for (const c of ['python -mpip install zz', 'python3 -Im pip install zz', 'python -m uv add zz', 'python -m pipx run zz', 'pip download zz', 'uvx "zz>=1"', 'pipx inject app zz', 'pipx runpip app install zz', 'poetry self add zz', 'pipenv install zz', 'uv run python -m pip install zz', '!pip install zz'])
    assert.deepEqual(names({ command: c }), ['PyPI:zz'], c);
  assert.deepEqual(names({ command: 'uvx -w zz ruff' }), ['PyPI:ruff', 'PyPI:zz']);
  for (const c of ['cargo add zz --features derive', 'cargo +nightly install --version 1.0 zz@1']) assert.deepEqual(names({ command: c }), ['crates.io:zz'], c);
  for (const w of ['eval "%"', 'iex "%"', 'timeout -k 5 60s %', 'sudo -u bob %', 'env -i %', 'if %; then ls; fi', 'ssh host "%"', 'echo "%" | sh', 'bash <<< "%"', 'nix develop -c %', "trap '%' EXIT", 'claude mcp add x -- %', '\\%'])
    assert.deepEqual(names({ command: w.replace('%', 'npm i zz') }), ['npm:zz'], w);
  for (const c of ['alias n=npm; n i zz', "alias n='npm i'; n zz", 'P=zz; npm i $P', 'for p in zz; do npm i ${p}; done', 'echo zz | xargs npm i', 'npm${IFS}i${IFS}zz', '$(which npm) i zz', 'npm i zz>log']) assert.deepEqual(names({ command: c }), ['npm:zz'], c);
  // Words about an install, commands that only look like one, and code from elsewhere.
  for (const c of ['echo npm install zz', 'grep -r npm install .', 'git commit -m "npm install zz"', 'gh pr create --body "npm i zz"', 'man npm install', 'npm install-scripts approve zz', 'npm link zz', 'apt install npm', 'python setup.py install', 'cargo install --path .', 'cargo add zz --git https://x.example/zz', 'which pip', 'brew install pipx'])
    assert.deepEqual(names({ command: c }), [], c);
});

test('invented: commands the way Windows writes them', () => {
  assert.deepEqual(names({ command: 'cmd /c npm i barepkg' }), ['npm:barepkg']);
  assert.deepEqual(names({ command: 'cmd.exe /C "pip install qpkg && echo done"' }), ['PyPI:qpkg']);
  assert.deepEqual(names({ command: 'pwsh -NoProfile -Command "npm i pspkg"' }), ['npm:pspkg']);
  assert.deepEqual(names({ command: '"C:\\Program Files\\nodejs\\npm.cmd" i -g typoed-pkg' }), ['npm:typoed-pkg']);
  assert.deepEqual(names({ command: 'npm i a b 1>NUL 2>&1' }), ['npm:a', 'npm:b']);
  // A search for the words is not an install.
  assert.deepEqual(names({ command: 'findstr /c "npm i notreal" file.txt' }), []);
});

test('invented: variables that fill in each other do not grow without end', () => {
  const doubling = Array.from({ length: 12 }, (_, k) => `v${k}="${`$v${k + 1}`.repeat(8)}"`).join(';');
  const t = performance.now();
  names({ command: `${doubling};v12=aaaa; npm i $v0` });
  names({ command: `a=${'x'.repeat(3000)};${'$a'.repeat(30_000)}` });
  assert.ok(performance.now() - t < 2000);
});

test('invented packages: the end of a long npm answer is enough, and a date from elsewhere in it does not count', async () => {
  const now = Date.parse('2026-12-20T00:00:00Z');
  const npm = { ecosystem: 'npm', name: 'big' } as const;
  const ask = (doc: object, sizes: number[] = []) => {
    const text = JSON.stringify(doc);
    return lookUp((async (_u: string, init: RequestInit) => {
      const last = Number(/^bytes=-(\d+)$/.exec((init.headers as Record<string, string>).range!)![1]);
      const from = Math.max(0, text.length - last);
      sizes.push(text.length - from);
      return new Response(text.slice(from), { status: 206, headers: { 'content-range': `bytes ${from}-${text.length - 1}/${text.length}` } });
    }) as typeof fetch, npm, now);
  };
  const versions = (n: number, extra = {}) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`1.0.${i}`, { description: 'x'.repeat(1000), ...extra }]));
  const sizes: number[] = [];
  assert.equal(await ask({ name: 'big', versions: versions(5000), time: { created: '2015-01-01T00:00:00Z' }, readme: 'r' }, sizes), 'ok');
  assert.deepEqual(sizes, [300_000]);
  // A new package that writes an old date where its author can: in its versions, its readme and the fields after the real one.
  const lie = { time: { created: '2015-01-01T00:00:00Z' } };
  assert.equal(await ask({ name: 'big', versions: versions(5000, lie), time: { created: '2026-12-19T00:00:00Z' }, bugs: lie, author: { name: 'a', ...lie }, readme: JSON.stringify(lie), users: {} }), 'new');
  assert.equal(await ask({ name: 'big', versions: versions(9000, lie), time: { created: '2026-12-19T00:00:00Z' }, author: lie, readme: 'r'.repeat(5e6) }), 'unknown');
  assert.equal(await ask({ name: 'big', versions: versions(5000), time: { created: '2015-01-01T00:00:00Z', '1.0.0': '2015-01-01T00:00:00Z', '0.0.1-security': '2020-01-01T00:00:00Z' } }), 'missing');
});

test('names: a command given word by word, whatever its arguments are called', () => {
  for (const args of [{ command: ['npm', 'i', 'left-pad'] }, { command: 'npm', args: ['i', 'left-pad'] }, { program: 'npm', arguments: ['i', 'left-pad'] }, { cmd: 'npm', args: 'i left-pad' }]) assert.deepEqual(names(args), ['npm:left-pad'], JSON.stringify(args));
});

test('names: whatever stands beside the program that installs', () => {
  for (const args of [{ command: 'echo', program: 'npm', args: ['i', 'left-pad'] }, { command: 'npm', subcommand: 'i', args: ['left-pad'] }, { file: 'npm', args: ['i', 'left-pad'] }, { command: 'npm', flags: ['-g'], args: ['i', 'left-pad'] }]) assert.ok(names(args).includes('npm:left-pad'), JSON.stringify(args));
  assert.deepEqual(names({ command: 'npm install left-pad', options: { cwd: 'x', timeout: 5 } }), ['npm:left-pad']);
});
