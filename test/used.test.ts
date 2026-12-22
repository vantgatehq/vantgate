import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';

const root = join(import.meta.dirname, '..');
const CLI = process.env.VANTGATE_CLI ?? join(root, 'src/cli.ts');
const STRICT = 'default: allow\n# mine\ntools:\n  delete_all: { action: deny }\n  echo: {}\n';

/** A session of a client that can ask its user, who says `yes` or no to everything. */
function session(dir: string, { yes = false, ask = true, more = [] as string[] } = {}) {
  const env: NodeJS.ProcessEnv = { ...process.env, VANTGATE_NO_BROWSER: '1' };
  const p = spawn(process.execPath, [CLI, '--dir', dir, '--', process.execPath, join(root, 'test/fake-server.ts'), ...more], { stdio: ['pipe', 'pipe', 'ignore'], env });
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

test('settings: deleting the traces is asked about as well; where nobody can be asked the log says it', async () => {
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
    assert.deepEqual(await once1(dir, 'echo', { ask: false }), { said: 'ran', asked: [] });
    assert.match(readFileSync(join(dir, 'audit.jsonl'), 'utf8'), /"decision":"warn","reason":"vantgate's settings are not the ones used last time"/);
    assert.equal((await once1(dir)).asked.length, 1, 'going on without a question is not a yes');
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
});
