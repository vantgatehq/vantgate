import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';
import { activityText, summarize } from '../src/activity.ts';
import { openPins } from '../src/pins.ts';
import { changedSettings, short } from '../src/used.ts';

const root = join(import.meta.dirname, '..');
const CLI = process.env.VANTGATE_CLI ?? join(root, 'src/cli.ts');
const STRICT = 'default: allow\n# mine\ntools:\n  delete_all: { action: deny }\n  echo: {}\n';

/** A session of a client that can ask its user, who says `yes` or no to everything. */
function session(dir: string, { yes = false, ask = true, more = [] as string[], options = [] as string[] } = {}) {
  const env: NodeJS.ProcessEnv = { ...process.env, VANTGATE_NO_BROWSER: '1' };
  const p = spawn(process.execPath, [CLI, '--dir', dir, ...options, '--', process.execPath, join(root, 'test/fake-server.ts'), ...more], { stdio: ['pipe', 'pipe', 'ignore'], env });
  const asked: string[] = [];
  const waiting = new Map<number, (m: any) => void>();
  const say = (m: object) => p.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
  createInterface({ input: p.stdout }).on('line', (l) => {
    const m = JSON.parse(l);
    if (m.method !== 'elicitation/create') return waiting.get(m.id)?.(m);
    asked.push(m.params.message);
    say({ id: m.id, result: { action: yes ? 'accept' : 'decline', content: { approve: yes } } });
  });
  let id = 0;
  const request = (method: string, params: object = {}) => new Promise<any>((ok) => (waiting.set(++id, ok), say({ id, method, params })));
  const ready = request('initialize', { protocolVersion: '2025-11-25', capabilities: ask ? { elicitation: {} } : {} }).then(() => request('tools/list'));
  return {
    asked,
    async call(name = 'echo') {
      await ready;
      const { result } = await request('tools/call', { name, arguments: { text: `t${id}` } });
      return result.isError ? String(result.content[0].text) : 'ran';
    },
    async end() {
      await ready;
      p.stdin.end();
      await once(p, 'close');
    },
  };
}
const folder = () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-used-'));
  writeFileSync(join(dir, 'policy.yaml'), STRICT);
  return dir;
};
const readPins = (dir: string) => readdirSync(dir).filter((f) => f.startsWith('pins-'));
const once1 = async (dir: string, name = 'echo', o = {}) => {
  const s = session(dir, o);
  const said = await s.call(name);
  await s.end();
  return { said, asked: s.asked };
};

test('settings: a policy loosened behind vantgate is asked about, with the lines that changed, until the user says yes', async () => {
  const dir = folder();
  const policy = join(dir, 'policy.yaml');
  assert.deepEqual(await once1(dir), { said: 'ran', asked: [] });
  writeFileSync(policy, `${STRICT}\n# a remark\n`.replaceAll('\n', '\r\n'));
  assert.deepEqual(await once1(dir), { said: 'ran', asked: [] }, 'a comment or other line ends change nothing');

  writeFileSync(policy, STRICT.replace('{ action: deny }', '{}'));
  for (let i = 0; i < 2; i++) {
    const { said, asked } = await once1(dir, 'delete_all');
    assert.match(said, /did not confirm that change/);
    assert.match(asked[0]!, /The policy file was changed:\n- {3}delete_all: \{ action: deny \}\n\+ {3}delete_all: \{\}\n/);
  }
  // A yes counts for the other servers of the folder too, and for later starts.
  assert.equal((await once1(dir, 'echo', { yes: true })).asked.length, 1);
  assert.deepEqual(await once1(dir, 'delete_all', { more: ['other'] }), { said: 'ran', asked: [] });
  assert.deepEqual(await once1(dir, 'delete_all'), { said: 'ran', asked: [] });
});

test('settings: deleting the traces is asked about as well; where nobody can be asked, calls are refused without --unattended', async () => {
  const wipe: Record<string, (dir: string) => void> = {
    'the log': (dir) => ['audit.jsonl', 'audit.jsonl.head'].forEach((f) => rmSync(join(dir, f))),
    'the approved tools': (dir) => readPins(dir).forEach((f) => rmSync(join(dir, f))),
  };
  for (const [what, how] of Object.entries(wipe)) {
    const dir = folder();
    await once1(dir);
    how(dir);
    if (what === 'the log') writeFileSync(join(dir, 'policy.yaml'), 'default: allow\n');
    const { asked } = await once1(dir);
    assert.match(asked[0] ?? '', what === 'the log' ? /not the one used before/ : /approved tools of this server was deleted/, what);
    if (what !== 'the log') continue; // the same tools again are the approved ones
    for (let i = 0; i < 2; i++) assert.match((await once1(dir, 'echo', { ask: false })).said, /not the ones used last time.*cannot ask the user/);
    assert.equal((await once1(dir)).asked.length, 1, 'a refusal is not a yes');
    assert.match(activityText(summarize(readFileSync(join(dir, 'audit.jsonl'), 'utf8'), 0), 7), /4 {2}Calls held because the settings had changed/);
    const options = ['--unattended'];
    assert.deepEqual(await once1(dir, 'echo', { ask: false, options }), { said: 'ran', asked: [] });
    assert.match(readFileSync(join(dir, 'audit.jsonl'), 'utf8'), /"decision":"warn","reason":"vantgate's settings are not the ones used last time"/);
    // An AI can start vantgate with the option too: that is no yes, and it takes no question away.
    // Nor does a client that says no by itself (claude -p) hold it up.
    assert.deepEqual(await once1(dir, 'echo', { options }), { said: 'ran', asked: [] });
    assert.equal((await once1(dir)).asked.length, 1);
    assert.match((await once1(dir, 'echo', { ask: false })).said, /cannot ask the user/);
  }
});

test('settings: a running proxy asks before it goes on when the stop mark is gone', async () => {
  const dir = folder();
  const no = session(dir);
  const yes = session(dir, { yes: true, more: ['other'] });
  assert.deepEqual([await no.call(), await yes.call()], ['ran', 'ran']);
  writeFileSync(join(dir, 'stopped'), '');
  assert.match(await no.call(), /stopped all tool use/);
  assert.match(await yes.call(), /stopped all tool use/);
  rmSync(join(dir, 'stopped'));
  assert.match(await no.call(), /did not confirm/);
  assert.equal(await yes.call(), 'ran');
  assert.equal(await yes.call(), 'ran');
  assert.match(yes.asked[0]!, /"vantgate stop", and that was taken back/);
  assert.equal(yes.asked.length, 1);
  await Promise.all([no.end(), yes.end()]);
  // The same without a way to ask: it waits for a restart, unless the user took that on.
  for (const options of [[], ['--unattended']]) {
    const mute = session(dir, { ask: false, options });
    writeFileSync(join(dir, 'stopped'), '');
    assert.match(await mute.call(), /stopped all tool use/);
    rmSync(join(dir, 'stopped'));
    assert.match(await mute.call(), options.length ? /^ran$/ : /cannot ask the user/);
    await mute.end();
  }
});

test('a proxy stopped on its first answer does not make the next start doubt the approved tools', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-used-'));
  writeFileSync(join(dir, 'policy.yaml'), 'default: allow\n');
  const start = async (kill: boolean) => {
    const p = spawn(process.execPath, [CLI, '--dir', dir, '--', process.execPath, join(root, 'test/fake-server.ts')], { stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, VANTGATE_NO_BROWSER: '1' } });
    let err = '';
    p.stderr.on('data', (d) => (err += d));
    p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {} } }) + '\n');
    await once(p.stdout, 'data');
    if (kill) p.kill();
    else p.stdin.end();
    await once(p, 'close');
    return err;
  };
  await start(true);
  assert.doesNotMatch(await start(false), /approved tools|policy file/);
});


test('two proxies of one server that start together do not take each other for a change of the approved tools', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-used-'));
  const [auditFile, policyFile] = [join(dir, 'audit.jsonl'), join(dir, 'policy.yaml')];
  const entry = (second: number, e: object) => JSON.stringify({ ts: `2026-01-01T00:00:0${second}.000Z`, program: 'p', policy: short('a'), policyId: short(policyFile), pinsId: 'i', ...e });
  writeFileSync(auditFile, [entry(1, { event: 'start', pins: 'none' }), entry(2, { event: 'pins', pins: 'one' }), entry(4, { event: 'pins', pins: 'two' }), entry(5, { event: 'pins', pins: 'three' })].join('\n') + '\n');
  const read = (pins: string, since?: string) => changedSettings({ auditFile, policyFile, policy: 'a', server: 's', pinsId: 'i', pins, hadPins: true, since });
  // Read at second 3: what was approved then, or by the other proxy since.
  for (const pins of ['one', 'two', 'three']) assert.equal(read(pins, '2026-01-01T00:00:03.000Z'), undefined, pins);
  for (const pins of ['none', 'other']) assert.match(read(pins, '2026-01-01T00:00:03.000Z')!, /approved tools/, pins);
  for (const pins of ['one', 'two']) assert.match(read(pins, '2026-01-01T00:00:06.000Z')!, /approved tools/, `${pins}: an earlier list put back`);

  // The log hears of every list before another proxy can read it.
  const file = join(dir, 'pins-x.json');
  const said: string[] = [];
  const pins = openPins(file, 's', { beforeSave: () => said.push(pins.digest()) });
  const onDisk = () => openPins(file, 's').digest();
  for (const step of [() => pins.checkServer({ name: 'f', version: '1' }), () => pins.checkInstructions('hello'), () => pins.check({ name: 'echo', description: 'd' })]) {
    step();
    assert.equal(onDisk(), said.at(-1));
  }
});
