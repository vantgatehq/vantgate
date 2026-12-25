// git that throws away uncommitted work of a whole folder is asked about; one named file, a dry run and a text about such a command are not.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { bashHook } from '../src/hook.ts';
import { mayRisk } from '../src/mayrisk.ts';
import { discards, gravest, risksOf } from '../src/outgoing.ts';

const EXAMPLES = (JSON.parse(readFileSync(new URL('corpus/rule-examples.json', import.meta.url), 'utf8')) as { command: Record<string, string[]> }).command;

test('git that throws away uncommitted work is seen by the proxy, the hook and its quick look', () => {
  for (const c of EXAMPLES['discards-work']!) for (const f of [c, `sudo ${c}`, `cd /x && ${c}`]) assert.deepEqual([discards(f), risksOf({ command: f }).includes('discards-work'), !!gravest(f), mayRisk(f)], [true, true, true, true], f);
  for (const c of EXAMPLES['discards-ordinary']!) assert.deepEqual([discards(c), risksOf({ command: c })], [false, []], c);
  // With the program and its words in two arguments, as a server that runs commands may take them.
  assert.ok(risksOf({ command: 'git', args: ['reset', '--hard'] }).includes('discards-work'));
  assert.deepEqual(risksOf({ content: 'git reset --hard' }), []);
});

test('what the shell runs in the middle of a text is read like any other command', () => {
  const all = '~';
  for (const [c, r] of [[`echo "$(rm -rf ${all})"`, 'deletes-all'], [`echo \`rm -rf ${all}\``, 'deletes-all'], [`out="$(cd app && git push -f origin main 2>&1)"`, 'rewrites-branch'], [`coproc rm -rf ${all}`, 'deletes-all'], [`function f { rm -rf ${all}; }; f`, 'deletes-all']] as const) assert.deepEqual([gravest(c), mayRisk(c)], [r, true], c);
  for (const c of [`echo '$(rm -rf ${all})'`, `git commit -m "no \\\`rm -rf ${all}\\\`"`, `git commit -m "$(cat <<'EOF'\nIt's \`git push -f origin main\`\nEOF\n)"`]) assert.equal(gravest(c), undefined, c);
});

test('the hook asks each time, also after a yes, and not about a script that does it', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-'));
  const yes = new Set<string>();
  const asked = { allowed: () => yes, asked: (keys: string[]) => keys.forEach((k) => yes.add(k)), ran: () => {} };
  const ask = async (command: string, more = {}) => ((await bashHook({ tool_name: 'Bash', tool_input: { command }, cwd: dir, ...more }, undefined, undefined, asked as never)) as { hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } } | undefined)?.hookSpecificOutput;
  for (let i = 0; i < 2; i++) assert.match((await ask('git reset --hard'))!.permissionDecisionReason, /throws away changes that were not committed/);
  assert.equal((await ask('git clean -fd', { turn_id: 't' }))!.permissionDecision, 'deny'); // Codex cannot ask
  writeFileSync(join(dir, 'Makefile'), 'clean:\n\tgit clean -fdx\n');
  writeFileSync(join(dir, 'sync.sh'), 'git fetch\ngit reset --hard origin/main\n');
  for (const c of ['make clean', 'bash sync.sh']) assert.equal(await ask(c), undefined, c);
});

test('a long line of such commands is looked at in time', () => {
  for (const c of ['git reset '.repeat(30_000), `git checkout ${'../'.repeat(100_000)}x`, `git clean ${'-e a '.repeat(60_000)}`, `git restore ${'. '.repeat(100_000)}`, 'git submodule foreach git reset --h '.repeat(8000), 'git checkout $(git '.repeat(16_000), `git reset "${'$('.repeat(100_000)}"`]) {
    const start = performance.now();
    discards(c), mayRisk(c);
    assert.ok(performance.now() - start < 5000, `${c.slice(0, 20)} ${performance.now() - start}`);
  }
});
