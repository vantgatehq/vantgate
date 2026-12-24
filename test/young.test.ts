import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { bashHook, logged } from '../src/hook.ts';
import { installNames, lookUp, npmTail, type Wanted } from '../src/invented.ts';
import { allNames, openAsked, packageFacts } from '../src/listed.ts';
import { allows, askYoung, howToWait, waits, youngRelease } from '../src/young.ts';

const H = 36e5;
const NOW = Date.parse('2026-12-23T12:00:00Z');
const ago = (hours: number, now = NOW) => new Date(now - hours * H).toISOString();

test('young: which versions a range takes', () => {
  for (const [range, yes, no] of [
    ['^1.2', '1.9.0', '2.0.0'], ['^0.3.1', '0.3.9', '0.4.0'], ['~1.2.3', '1.2.9', '1.3.0'], ['1.x', '1.9.0', '2.0.0'], ['1', '1.4.0', '2.0.0'], ['>=1 <2', '1.9.0', '2.0.0'], ['>= 1.0, < 2', '1.5', '2.0'],
    ['~=1.4', '1.9', '2.0'], ['~=1.4.2', '1.4.9', '1.5.0'], ['==1.4.*', '1.4.7', '1.5.0'], ['!=1.4', '1.5', '1.4'], ['!=1.4.*', '1.5', '1.4.2'], ['1 || 3', '3.1.0', '2.0.0'], ['<=1.5', '1.5', '1.6'], ['>1.5', '1.6', '1.5'], ['=1.5.0', '1.5.0', '1.5.1'],
  ] as const) {
    assert.equal(allows(range, yes), true, `${range} ${yes}`);
    assert.equal(allows(range, no), false, `${range} ${no}`);
  }
  assert.equal(allows('', '1.0'), true);
});

test('young: the release a spec picks', async () => {
  const out = { '1.0.0': 0, '1.1.0': NOW - 90 * H, '1.2.0': NOW - 5 * H, '2.0.0': NOW - 80 * H, '3.0.0-beta.1': NOW - 0.5 * H };
  const pick = async (spec: string, latest = '1.2.0', there = async () => true) => {
    const r = await youngRelease(spec, { out, tags: async () => ({ latest, beta: '3.0.0-beta.1' }), there }, NOW);
    return r && [r.version, r.hours, r.older];
  };
  for (const spec of ['', 'latest', '^1', '>=1,<2', '*']) assert.deepEqual(await pick(spec), ['1.2.0', 5, '1.1.0'], spec);
  assert.deepEqual(await pick('1.2.0'), ['1.2.0', 5, undefined], 'named by its number: no other one is offered');
  assert.deepEqual(await pick('==1.2.0'), ['1.2.0', 5, undefined]);
  assert.deepEqual(await pick('>=1.2,<2'), ['1.2.0', 5, undefined], 'the range takes no older one');
  assert.deepEqual(await pick('beta'), ['3.0.0-beta.1', 0, undefined]);
  assert.deepEqual(await pick('', '1.2.0', async () => false), ['1.2.0', 5, undefined], 'the one before it was taken down');
  for (const spec of ['1.1.0', '^2', '~1.1', '<1.2']) assert.equal(await pick(spec), undefined, spec);
  assert.equal(await pick('', '2.0.0'), undefined);
  // Nothing young: the registry is not asked again.
  assert.equal(await youngRelease('', { out: { '1.0.0': 0 }, tags: () => assert.fail(), there: () => assert.fail() }, NOW), undefined);
  assert.equal(await youngRelease('', { out: { '1.0.0': NOW - 24 * H }, tags: () => assert.fail(), there: () => assert.fail() }, NOW), undefined, 'a day old');
});

/** Registries where `pkg` got a release `hours` ago. */
const registry = (hours = 5, now = NOW) => {
  const time = { created: '2015-01-01T00:00:00Z', '1.0.0': '2015-01-01T00:00:00Z', '1.1.0': ago(900, now), '1.2.0': ago(hours, now), modified: ago(hours, now) };
  const file = (at: string, yanked = false) => [{ upload_time_iso_8601: at, yanked }];
  return (async (u: string) => {
    if (u.startsWith('https://pypi.org/')) return Response.json({ info: { version: '1.2.0' }, releases: { '1.0.0': file(time.created), '1.1.0': file(time['1.1.0']), '1.2.0': file(time['1.2.0']), '0.9': [] } });
    if (u.endsWith('?include=')) return Response.json({ crate: { created_at: time.created, updated_at: time['1.2.0'], max_stable_version: '1.2.0' } });
    if (u.includes('/versions?')) return Response.json({ versions: [{ num: '1.2.0', created_at: time['1.2.0'], yanked: false }, { num: '1.1.0', created_at: time['1.1.0'], yanked: true }, { num: '1.0.0', created_at: time.created, yanked: false }] });
    if (u.endsWith('/dist-tags')) return Response.json({ latest: '1.2.0' });
    if (/\/1\.\d\.0$/.test(u)) return Response.json({ version: u.slice(-5) });
    return Response.json(u.includes('tail') ? { time } : { 'dist-tags': { latest: '1.2.0' }, time });
  }) as typeof fetch;
};

test('young: what the registries say', async () => {
  const look = async (w: Partial<Wanted>, hours = 5) => {
    const wanted = { name: 'pkg', ecosystem: 'npm', spec: '', ...w } as Wanted;
    return [await lookUp(registry(hours), wanted, NOW), wanted.release?.version, wanted.release?.older];
  };
  assert.deepEqual(await look({}), ['young', '1.2.0', '1.1.0']);
  assert.deepEqual(await look({ name: 'tail' }), ['young', '1.2.0', '1.1.0'], 'only the end of the document was read, without the tags');
  assert.deepEqual(await look({ ecosystem: 'PyPI' }), ['young', '1.2.0', '1.1.0']);
  assert.deepEqual(await look({ ecosystem: 'crates.io' }), ['young', '1.2.0', '1.0.0'], 'a yanked one is not offered');
  for (const ecosystem of ['npm', 'PyPI', 'crates.io'] as const) assert.deepEqual(await look({ ecosystem }, 30), ['ok', undefined, undefined], ecosystem);
  assert.deepEqual(await look({ waits: true }), ['ok', undefined, undefined], 'the tool leaves it out itself');
  assert.deepEqual(await look({ spec: undefined }), ['ok', undefined, undefined], 'a name from a file');
});

test('young: what stands after a name in a command', () => {
  const specs = (command: string) => installNames({ command }).map((w) => `${w.tool} ${w.name} ${w.spec}`);
  assert.deepEqual(specs('npm i a b@1.2.3 @s/c@^2 d@latest x@npm:e@3'), ['npm a ', 'npm b 1.2.3', 'npm @s/c ^2', 'npm d latest', 'npm e 3']);
  assert.deepEqual(specs('pip install a "b[x]>=1,<2" c==3.0 "d<2; python_version<\'3.9\'"'), ['pip a ', 'pip b >=1,<2', 'pip c ==3.0', 'pip d <2']);
  assert.deepEqual(specs('npx -y a@2'), ['npm a 2']);
  // The value of a setting is not a package.
  assert.deepEqual(specs('npm i --before 2026-12-20 a'), ['npm a ']);
  assert.deepEqual(specs('npm i --min-release-age 1 a'), ['npm a ']);
  assert.deepEqual(specs('pip install --uploaded-prior-to P1D a'), ['pip a ']);
  assert.deepEqual(specs('uv add --exclude-newer "1 day" a'), ['uv a ']);
});

test('young: a tool that waits by itself', () => {
  const files: Record<string, string> = {};
  const is = (tool: string, line = '', env: NodeJS.ProcessEnv = {}, npm = '11.10.0') => waits(tool, ['/p'], '/h', (f) => files[f] ?? '', env, () => npm)(line);
  assert.equal(is('npm', 'npm i a'), false);
  assert.equal(is('npm', 'npm i before a'), false, 'a package of that name');
  for (const line of ['npm i a --before=2026-12-20', 'npm i a --before 2026-12-20']) assert.equal(is('npm', line, {}, '8.0.0'), true, line);
  assert.equal(is('npm', 'npm i a --min-release-age=1'), true);
  assert.equal(is('npm', 'npm i a --min-release-age=0'), false);
  assert.equal(is('npm', 'npm i a --min-release-age=1', {}, '10.9.9'), false, 'an npm that does not know the setting');
  assert.equal(is('npm', '', { npm_config_min_release_age: '1' }), true);
  assert.equal(is('uv', 'UV_EXCLUDE_NEWER=2026-12-20 uv add a'), true);
  assert.equal(is('pip', '', { PIP_UPLOADED_PRIOR_TO: 'P1D' }), true);
  assert.equal(is('pip', '', { UV_EXCLUDE_NEWER: '1 day' }), false, "another tool's setting");
  files['/h/.npmrc'] = '# min-release-age=1\n';
  assert.equal(is('npm'), false, 'a comment');
  files['/p/.npmrc'] = 'min-release-age=2\n';
  assert.equal(is('npm'), true);
  for (const line of ['npm i a --min-release-age=0', 'npm i a --before=2099-01-01']) assert.equal(is('npm', line), false, `${line} turns the setting off`);
  files['/h/.config/uv/uv.toml'] = 'exclude-newer = "1 day"';
  assert.equal(is('uv'), true);
  assert.equal(is('uv', 'uv add a --exclude-newer 2099-01-01'), false);
  assert.equal(is('pnpm'), false);
  // Which of two counts is up to npm; a section is not read at all.
  for (const rc of ['before=2020-01-01\nbefore=2099-01-01', 'min-release-age=9\nmin-release-age=0', 'min-release-age=9\nbefore=2099-01-01', '[x]\nmin-release-age=9']) {
    files['/p/.npmrc'] = rc;
    assert.equal(is('npm'), false, rc);
  }
  files['/p/.npmrc'] = '"min-release-age"=2';
  assert.equal(is('npm'), true);
  assert.equal(is('npm', 'npm i a --no-min-release-age'), false);
  files['/h/.config/uv/uv.toml'] = '';
  files['/p/uv.toml'] = 'exclude-newer = "9 days"';
  assert.deepEqual([is('uv', 'uv add a'), is('uv', 'uvx a')], [true, false], 'uvx does not read the project');
  files['/p/.npmrc'] = '';
  for (const [tool, by, yes] of [['pnpm', 'pnpm@11.0.0', true], ['pnpm', 'pnpm@10.9.0', false], ['yarn', 'yarn@4.15.0', true], ['yarn', 'yarn@4.9.1', false], ['npm', 'pnpm@11.0.0', false]] as const) {
    files['/p/package.json'] = JSON.stringify({ packageManager: by });
    assert.equal(is(tool), yes, `${tool} ${by}`);
  }
  files['/p/package.json'] = JSON.stringify({ packageManager: 'pnpm@11.0.0' });
  files['/p/pnpm-workspace.yaml'] = 'minimumReleaseAge: 0';
  assert.equal(is('pnpm'), false, 'turned off');
  assert.match(howToWait([{ tool: 'npm' }, { tool: 'pip' }], NOW), /--before=2026-12-22.*P1D/);
  assert.equal(howToWait([{ tool: 'cargo' }]), '');
  assert.equal(is('pnpm', 'pnpm add a --config.minimum-release-age=0'), false);
  // One command with thousands of names, and thousands of commands.
  for (const command of [`npm i ${Array.from({ length: 4000 }, (_, i) => `p${i}`).join(' ')}`, Array.from({ length: 4000 }, (_, i) => `npm i p${i}`).join('\n')]) {
    const start = performance.now();
    assert.equal(allNames({ command }, tmpdir()).length, 4000);
    assert.ok(performance.now() - start < 1500, String(performance.now() - start));
  }
  // Long texts made to be slow.
  for (const text of ['before '.repeat(60_000), `before${' '.repeat(400_000)}`, `before =${'\t'.repeat(400_000)}`, '-before'.repeat(60_000), `--a ${' '.repeat(400_000)}`, '\n #'.repeat(150_000)]) {
    const start = performance.now();
    files['/p/uv.toml'] = text;
    is('uv', text);
    assert.ok(performance.now() - start < 1500, `${JSON.stringify(text.slice(0, 12))} ${performance.now() - start}`);
  }
});

test('young: a release found both in the command and in its files is named once', () => {
  const found = { name: 'pkg', release: { version: '1.2.0', hours: 5 } };
  assert.match(askYoung([found, { ...found }]), /^It installs pkg 1\.2\.0 \(out for 5 hours\)\.\n/);
});

test('young: the hook refuses what nobody asked for, asks about a release named by its number, once', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vg-young-'));
  try {
    mkdirSync(join(dir, 'p'));
    const run = async (command: string, id = 'a', hours = 5) => {
      const asked = openAsked(dir, { session_id: 's', tool_use_id: id })!;
      const out = (await bashHook({ tool_name: 'Bash', cwd: join(dir, 'p'), tool_input: { command } }, registry(hours, Date.now()), undefined, asked)) as { hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } } | undefined;
      return { asked, out, is: out?.hookSpecificOutput.permissionDecision, why: out?.hookSpecificOutput.permissionDecisionReason ?? '' };
    };
    const free = await run('npm i pkg');
    assert.equal(free.is, 'deny');
    assert.match(free.why, /pkg 1\.2\.0 \(out for 5 hours\).*install the release before it: pkg@1\.1\.0\./);
    assert.match((await run('pip install pkg')).why, /pkg==1\.1\.0/);
    assert.equal((await run('npm i pkg; npm i pkg@latest')).why.split('pkg 1.2.0').length, 2, 'named once');
    assert.equal(logged(free.out!).reason, 'installs a release that came out less than a day ago');
    assert.equal((await run('npm i pkg@1.1.0')).is, undefined);
    assert.equal((await run('npm i pkg', 'a', 25)).is, undefined);
    assert.equal((await run('npm i pkg --before=2026-12-20')).is, undefined);
    const named = await run('npm i pkg@1.2.0', 'b');
    assert.equal(named.is, 'ask');
    named.asked.ran();
    assert.equal((await run('npm i pkg@1.2.0', 'c')).is, undefined, 'the user said yes to this release');
    writeFileSync(join(dir, 'p', '.npmrc'), 'before=2026-12-20\n');
    assert.equal((await run('npm i pkg')).is, undefined);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('young: the proxy asks the registry again after an hour, and keeps the yes for that release only', async () => {
  let now = NOW;
  let hours = 30;
  let asked = 0;
  const facts = packageFacts(undefined, (async (u: string) => ((asked += 1), registry(hours, Date.now())(u))) as typeof fetch, undefined, undefined, undefined, () => now);
  const args = { command: 'npm i pkg' };
  const [w] = installNames(args) as [Wanted];
  await facts.prepare(args);
  assert.equal(facts.get(w), 'ok');
  hours = 1; // a new release comes out in the session
  const before = asked;
  await facts.prepare(args);
  assert.equal(asked, before, 'known for an hour');
  now += 61 * 60_000;
  await facts.prepare(args);
  assert.equal(facts.get(w), 'young');
  assert.equal(facts.release(w)?.older, '1.1.0');
  facts.allow([w]);
  assert.equal(facts.get(w), 'ok');
  now += 61 * 60_000;
  await facts.prepare(args);
  assert.equal(facts.get(w), 'ok', 'still the release the user said yes to');
});

test('young: betas, numbers written another way, and what each registry means by 1.2', async () => {
  const out = { '1.1.0': 0, '1.2.0': 0, '1.2.1': NOW - 5 * H, '1.3.0': NOW - 3 * H, '2.0.0-beta.1': NOW - 1 * H };
  const python = { '1.1.0': 0, '1.2.0': 0, '1.2.1': NOW - 5 * H, '1.3.0': NOW - 3 * H, '2.0.0b1': NOW - 1 * H, '1.2.1.post1': NOW - 2 * H };
  const pick = async (registry: 'npm' | 'PyPI' | 'crates.io', spec: string) => {
    const r = await youngRelease(spec, { out: registry === 'PyPI' ? python : out, tags: async () => (registry === 'PyPI' ? {} : { latest: '1.3.0', next: '2.0.0-beta.1', stable: '1.2.0' }), there: async () => true }, NOW, registry);
    return r && `${r.version} ${r.older ?? '-'}`;
  };
  for (const [registry, spec, want] of [
    ['npm', '1.3', '1.3.0 -'], ['npm', '1.2', '1.2.1 1.2.0'], ['npm', '1.2.x', '1.2.1 1.2.0'], ['npm', '1.1', undefined], ['npm', '>1.2.0 <1.3.0', '1.2.1 -'], ['npm', '1.1.0 - 1.2', '1.2.1 1.2.0'], ['npm', '1.1.0 - 1.2.0', undefined], ['npm', '=1.2', '1.2.1 1.2.0'], ['npm', '>1.2', '1.3.0 -'], ['npm', '<=1.2', '1.2.1 1.2.0'],
    ['npm', '^2.0.0-beta', '2.0.0-beta.1 -'], ['npm', '>=2.0.0-0', '2.0.0-beta.1 -'], ['npm', '>=2', undefined], ['npm', 'next', '2.0.0-beta.1 -'], ['npm', 'stable', undefined], ['npm', 'nothing', undefined], ['npm', 'v1.3.0', '1.3.0 -'], ['npm', 'x', '1.3.0 1.2.0'],
    ['PyPI', '==1.3', '1.3.0 -'], ['PyPI', '==1.3.0.0', '1.3.0 -'], ['PyPI', '==2.0.0-beta.1', '2.0.0b1 -'], ['PyPI', '===1.3.0', '1.3.0 -'], ['PyPI', '==1.2', undefined], ['PyPI', '==1.2.*', '1.2.1.post1 1.2.0'], ['PyPI', '>=1.2,<1.3', '1.2.1.post1 1.2.0'], ['PyPI', '>=2.0.0a0', '2.0.0b1 -'], ['PyPI', '~=1.2', '1.3.0 1.2.0'], ['PyPI', '>=0a0', '2.0.0b1 1.2.0'],
    ['crates.io', '^1.2.0', '1.3.0 1.2.0'], ['crates.io', '=1.2.0', undefined],
  ] as const) assert.equal(await pick(registry, spec), want, `${registry} ${spec}`);
  // A range from a project's own file that is made to be slow.
  const start = performance.now();
  await youngRelease('1 || '.repeat(200_000), { out: Object.fromEntries(Array.from({ length: 5000 }, (_, i) => [`1.0.${i}`, NOW])), tags: async () => ({}), there: async () => true }, NOW);
  assert.ok(performance.now() - start < 1500);
});

test('young: more ways to name a release', () => {
  const specs = (command: string) => installNames({ command }).map((w) => `${w.name} ${w.spec}`);
  for (const [command, ...want] of [
    ['npm i "a@>1.2.0 <1.3.0" > log.txt', 'a >1.2.0 <1.3.0'], ['npm i --tag next a b@1', 'a next', 'b 1'], ['npm i a@latest\\', 'a latest'], ['npm i a; npm i a@1.0.0', 'a ', 'a 1.0.0'], ['npm i a --before=2020-01-01; npm i a', 'a ', 'a '],
    ['npm i https://registry.npmjs.org/@s/a/-/a-1.3.0.tgz x@https://registry.npmjs.org/b-1/-/b-1-2.0.0.tgz', '@s/a 1.3.0', 'b-1 2.0.0'], ['npm i a --registry=https://registry.npmjs.org/', 'a '], ['pip install -i https://pypi.org/simple a', 'a '],
    ['npm i a --registry=https://registry.npmjs.org.example.com'], ['pip install --pre a "b<2" c==1', 'a >=0a0', 'b <2,>=0a0', 'c ==1'], ['uvx --from "a[x]<1.2.1" a', 'a <1.2.1'], ['uvx a@1.3', 'a 1.3'], ['uv run --with a python -c 1', 'a '],
    ['cargo add a@1.2.0 b@=1.2.0', 'a ^1.2.0', 'b =1.2.0'], ['cargo install a@1.2.0', 'a 1.2.0'], ['cargo install a --version 1.2.0', 'a 1.2.0'],
    ['pnpm up --latest a', 'a latest'], ['yarn up a', 'a latest'], ['yarn upgrade a@^1', 'a ^1'], ['npm update -g a', 'a latest'],
  ] as [string, ...string[]][]) assert.deepEqual(specs(command), want, command);
  // What package.json says decides what an update without a version fetches; what is not in it, or not from the registry, is left alone.
  const dir = mkdtempSync(join(tmpdir(), 'vg-young-'));
  try {
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ dependencies: { a: '^1.2.0', c: 'github:me/c' } }));
    writeFileSync(join(dir, 'package-lock.json'), '{"packages":{"node_modules/a":{},"node_modules/c":{}}}');
    assert.deepEqual(allNames({ command: 'npm update a b c' }, dir).map((w) => [w.name, w.spec, w.update]), [['a', '^1.2.0', true]]);
    assert.deepEqual(allNames({ command: 'npm i a --before=2020-01-01; npm i a' }, dir).filter((w) => w.spec !== undefined).map((w) => w.waits), [undefined], 'the one that nothing holds back counts');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('young: a setting that waits less than a day, or not for this package', () => {
  const day = (hours: number) => new Date(Date.now() - hours * H).toISOString();
  const is = (tool: string, line: string, file = '', name = 'a') => waits(tool, ['/p'], '/h', (f) => (/^\/p\/(\.npmrc|pnpm-workspace\.yaml|\.yarnrc\.yml|bunfig\.toml|uv\.toml|\.cargo\/config\.toml)$/.test(f) ? file : ''), {}, () => '11.10.0')(line, name);
  for (const [tool, line, file = ''] of [
    ['npm', '--min-release-age=0.01'], ['npm', `--before=${day(13)}`], ['npm', 'before=2020-01-01 npm i a'], ['npm', 'X_before=2020-01-01 npm i a'], ['npm', '--not-before=2020-01-01'],
    ['pnpm', '', 'minimumReleaseAge: 1'], ['pnpm', '', 'minimumReleaseAge: 1440\nminimumReleaseAgeExclude:\n  - a@1.3.0'], ['pnpm', '', "minimumReleaseAge: 1440\nminimumReleaseAgeExclude: ['*']"], ['yarn', '', 'npmMinimalAgeGate: 1m'], ['yarn', '', 'npmMinimalAgeGate: 3d\nnpmPreapprovedPackages: [a]'], ['bun', '', 'minimumReleaseAge = 60'],
    ['uv', '--exclude-newer "1 second"'], ['uv', '--exclude-newer PT1M'], ['uv', '--exclude-newer P7D --exclude-newer-package a=2099-01-01'], ['pip', '--uploaded-prior-to P0D'], ['cargo', '', 'global-min-publish-age = "1 minute"'],
  ] as const) assert.equal(is(tool, line, file), false, `${tool} ${line} ${file}`);
  for (const [tool, line, file = ''] of [
    ['npm', `--before=${day(25)}`], ['pnpm', '', "minimumReleaseAge: 1440\nminimumReleaseAgeExclude: ['@me/*', b]"], ['yarn', '', 'npmMinimalAgeGate: 3d'], ['yarn', '', 'npmMinimalAgeGate: "1440"'], ['bun', '', '[install]\nminimumReleaseAge = 86400'],
    ['uv', '--exclude-newer "1 day"'], ['uv', '--exclude-newer=P1M'], ['uv', 'UV_EXCLUDE_NEWER="1 week" uv add a'], ['pip', '--uploaded-prior-to PT24H'], ['cargo', '', 'global-min-publish-age = "3 days"'],
  ] as const) assert.equal(is(tool, line, file), true, `${tool} ${line} ${file}`);
  for (const text of ['minimumReleaseAgeExclude '.repeat(30_000), 'a*'.repeat(200_000), `minimumReleaseAge: ${'1'.repeat(400_000)}`, '- "x*y"\n'.repeat(60_000)]) {
    const start = performance.now();
    is('pnpm', text, `minimumReleaseAge: 1440\nminimumReleaseAgeExclude:\n${text}`);
    assert.ok(performance.now() - start < 1500, `${text.slice(0, 12)} ${performance.now() - start}`);
  }
});

test('young: a registry that answers in part, a wrong clock, and a release that closes a security hole', async () => {
  type Bend = (url: string, r: Response) => Response | Promise<Response>;
  const look = async (bend: Bend, w: Partial<Wanted> = {}, now = NOW) => {
    const wanted = { name: 'pkg', ecosystem: 'npm', spec: '', ...w } as Wanted;
    const fact = await lookUp((async (u: string) => bend(u, await registry()(u))) as typeof fetch, wanted, now);
    return [fact, wanted.release?.version, wanted.release?.older];
  };
  const down = (re: RegExp): Bend => (u, r) => {
    if (re.test(u)) throw new Error('down');
    return r;
  };
  assert.deepEqual(await look(down(/dist-tags/), { name: 'tail' }), ['young', '1.2.0', '1.1.0'], 'no answer about the tags: the newest counts');
  assert.deepEqual(await look(down(/dist-tags/), { name: 'tail', spec: 'next' }), ['young', '1.2.0', undefined]);
  assert.deepEqual(await look(down(/\/1\.\d\.0$/)), ['young', '1.2.0', undefined], 'no older one is named that may be gone');
  assert.deepEqual(await look((u, r) => (u.endsWith('/1.1.0') ? new Response('{}', { status: 404 }) : r)), ['young', '1.2.0', '1.0.0'], 'taken down: the one before it');
  assert.deepEqual(await look((u, r) => (u.includes('/versions?') ? new Response('{}', { status: 429 }) : u.endsWith('include=') ? Response.json({ crate: { created_at: ago(9000), updated_at: ago(5), newest_version: '1.2.0' } }) : r), { ecosystem: 'crates.io' }), ['young', '1.2.0', undefined], 'no list of the versions');
  assert.deepEqual(await look((u, r) => (u.endsWith('/pkg') ? Response.json({ 'dist-tags': { latest: '1.3.0' }, time: { created: ago(9000), '1.1.0': ago(900), '1.2.0': ago(5) } }) : r)), ['young', '1.3.0', '1.1.0'], 'a tag for a release without a date yet');
  const dated: Bend = async (_, r) => Response.json(await r.json(), { headers: { date: new Date(NOW).toUTCString() } });
  assert.deepEqual(await look(dated, {}, NOW + 90 * H), ['young', '1.2.0', '1.1.0'], 'this clock is ahead');
  assert.deepEqual(await look(dated, { spec: '1.1.0' }, NOW - 899 * H), ['ok', undefined, undefined], 'this clock is behind');
  assert.deepEqual(await look((u, r) => (u.includes('pypi') ? Response.json({ info: {}, releases: Object.fromEntries([['1.0.0', 9000], ['1.1.0', 900], ['1.2.0', 5]].map(([v, h]) => [v, [{ upload_time_iso_8601: ago(h as number), yanked: v === '1.1.0' }]])) }) : r), { ecosystem: 'PyPI' }), ['young', '1.2.0', '1.0.0'], 'a yanked one is not named');
  assert.deepEqual(await look((_, r) => (r.status === 200 ? new Response('{}', { status: 404 }) : r), { update: true }), ['ok', undefined, undefined], 'an update of something the registry does not know');
  // `time` of the document itself, among others that a package can put into it.
  const time = (v: string) => ({ created: '2015-01-01', [v]: '2015-01-01' });
  assert.deepEqual(npmTail(JSON.stringify({ versions: { a: { time: time('1.0.0') } }, time: time('2.0.0'), x: Array.from({ length: 300 }, () => ({ time: time('3.0.0') })), readme: '"time":{ }}}' }).slice(5))?.time, time('2.0.0'));
  // The one before it has a hole that this one closes: the user is asked, and not told to install the one with the hole.
  const hole = (range: string): Bend => (u, r) => (u.endsWith('/advisories/bulk') ? Response.json({ pkg: [{ url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', vulnerable_versions: range }] }) : r);
  const fixed = (more: object): Bend => (u, r) => (u.endsWith('/1.1.0/json') ? Response.json({ vulnerabilities: [{ id: 'PYSEC-1', aliases: ['GHSA-aaaa-bbbb-cccc'], ...more }] }) : r);
  const run = async (bend: Bend, command = 'npm i pkg@latest') => {
    const out = (await bashHook({ tool_name: 'Bash', cwd: tmpdir(), tool_input: { command } }, (async (u: string) => bend(u, await registry(5, Date.now())(u))) as typeof fetch)) as { hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } };
    return [out.hookSpecificOutput.permissionDecision, /closes the security hole GHSA-aaaa-bbbb-cccc, which 1\.1\.0 has/.test(out.hookSpecificOutput.permissionDecisionReason)];
  };
  assert.deepEqual(await run(hole('>=1.0.0 <1.2.0')), ['ask', true]);
  assert.deepEqual(await run(hole('<2')), ['deny', false], 'this one has it too');
  assert.deepEqual(await run(down(/advisories/)), ['deny', false]);
  assert.deepEqual(await run(fixed({ fixed_in: ['1.2'] }), 'pip install -U pkg'), ['ask', true]);
  assert.deepEqual(await run(fixed({ fixed_in: ['1.3'] }), 'pip install pkg'), ['deny', false]);
  assert.deepEqual(await run(fixed({ fixed_in: ['1.2'], withdrawn: '2026-01-01' }), 'pip install pkg'), ['deny', false]);
});
