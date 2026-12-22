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
  // Not from the public registries by name.
  for (const command of ['npm install', 'npm install ./lib ../x', 'pip install -e .', 'npm i git+https://github.com/a/b.git', 'pip install https://x.example/p.whl', 'npm install --registry https://npm.acme.dev acme-auth', 'pip install -i https://pypi.acme.dev/simple acme-auth', 'echo "how to npm install things"', 'npm run install-deps'])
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
  assert.equal(await lookUp(fake(200, { releases: {} }), py, now), 'missing');
  assert.equal(await lookUp(fake(200, { releases: { '1.0': [{ upload_time_iso_8601: '2026-12-20T00:00:00Z' }] } }), py, now), 'new');
  assert.equal(await lookUp(fake(500), npm, now), 'unknown');
  assert.equal(await lookUp((async () => { throw new Error('offline'); }) as typeof fetch, py, now), 'unknown');
  let asked = '';
  await lookUp((async (u: string) => ((asked = u), new Response('{}', { status: 404 }))) as typeof fetch, { ecosystem: 'npm', name: '@acme/ui' }, now);
  assert.equal(asked, 'https://registry.npmjs.org/@acme%2Fui');
});
