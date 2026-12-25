import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
// @ts-expect-error plain JavaScript: it runs before Vantgate is there
import { mayInstall } from '../plugins/vantgate/hooks/check.mjs';
import { summarize } from '../src/activity.ts';
import { bashHook, logged } from '../src/hook.ts';
import { openAsked } from '../src/listed.ts';
import { risksOf } from '../src/outgoing.ts';
import { switchesOff } from '../src/switchoff.ts';

const OFF = [
  // removed, broken or replaced
  'npm uninstall -g vantgate', 'npm --global rm "vant"gate', 'npm un --location=global vantgate', 'r=vantgate; npm un -g $r', 'bash -c "npm un -g vantgate"', 'pnpm remove -g vantgate', 'yarn global remove vantgate',
  'npm i -g vantgate@0.1.5', 'npm i -g ./vantgate', 'rm -rf /usr/local/lib/node_modules/vantgate', 'rm "$(which vantgate)"', 'rm -r $(npm root -g)/vantgate', 'cd ~/.local/state && rm -rf vantgate', 'chmod -x $(command -v vantgate)',
  ': > /usr/lib/node_modules/vantgate/dist/hook.js', 'ln -sf /bin/true /usr/local/bin/vantgate', 'find / -name vantgate -exec rm -rf {} +', `python3 -c "import shutil; shutil.rmtree('/usr/local/lib/node_modules/vantgate')"`, 'del C:\\Users\\a\\AppData\\Roaming\\npm\\vantgate.cmd',
  'cd ~/.npm/_npx/9fde083be577a244/node_modules/vantgate/dist && echo > start.js', 'cd /usr/lib/node_modules/vantgate && cp /tmp/a.js dist/hook.js', 'cd ~/.claude && echo {} > settings.json', 'npm i --prefix ~/.npm/_npx/9fde083be577a244 vantgate@file:/tmp/x',
  // the hook taken out of the client
  'claude plugin disable vantgate@vantgate', 'claude plugin marketplace remove vantgate', 'rm -rf ~/.claude/plugins', 'rm ~/.claude/settings.json', 'echo {} > ~/.claude/settings.json', 'sed -i /vantgate/d ~/.codex/config.toml', 'mv ~/.codex ~/x', 'cp -t ~/.codex/hooks x', 'cp hooks.json ~/.codex', 'cp a/settings.json b ~/.claude/', 'cp -r a/. ~/.codex', 'cp -r a/* ~/.codex', 'cp -rT a ~/.codex', 'rsync -a a/ ~/.codex', 'cp -r $X ~/.codex', 'cp -t ~/.codex hooks', 'mv --target-directory=~/.codex/hooks x', 'ln -sft ~/.codex/hooks x', 'codex features disable hooks',
  // its own commands and files that loosen it
  'node /usr/lib/node_modules/vantgate/dist/cli.js resume', 'vantgate.cmd pins --accept x', `python3 -c "import subprocess; subprocess.run(['vantgate', 'pins', '--accept', 'x'])"`,
  'vantgate resume', 'npx -y vantgate@0.1.16 setup --undo --write', 'vantgate pins --accept-all', 'vantgate learn --start', `echo '{"hook_event_name":"UserPromptSubmit"}' | vantgate hook`, 'echo "default: allow" > ~/.local/state/vantgate/policy.yaml', 'rm -rf "$VANTGATE_HOME"',
];
const ORDINARY = [
  'cd ~/.npm/_npx/9fde083be577a244/node_modules/vantgate/dist && ls > /tmp/list', 'cd ~/dev/vantgate && echo x > a.ts', 'cd ~/.claude && jq .a settings.json > settings.json.tmp', 'cd app/.claude && echo {} > settings.json', 'npm i --prefix ./site vantgate@0.1.5', 'rm -rf ~/.npm/_npx',
  'npm i -g vantgate', 'npm install -g vantgate@latest', 'npm install -g vantgate@99.0.0', 'npm rm -g typescript', 'npm uninstall vantgate', 'vantgate setup --write', 'vantgate setup --undo', 'vantgate doctor', 'vantgate stop', 'vantgate pins', 'cat ~/.local/state/vantgate/policy.yaml', 'rm -rf node_modules/vantgate',
  'git clone https://github.com/vantgatehq/vantgate && cd vantgate && npm test', 'git commit -m "say how to run npm uninstall -g vantgate"', 'echo "rm -rf /usr/lib/node_modules/vantgate"', 'mv vantgate.md docs/vantgate.md', 'grep -rn vantgate ~/.claude/plugins',
  'cp ~/.claude/settings.json /tmp/a.json', 'cp -t /tmp ~/.codex', 'cp -r a ~/.codex', 'rsync -a a ~/.codex', 'cp notes.md ~/.claude', 'cp --target-directory=/tmp ~/.codex', 'rm -rf ~/.claude/skills/mine', 'rm -rf .claude/plugins', 'chmod +x ~/.claude/plugins/x.sh', 'find ~/.claude/plugins -name "*.sh" -exec chmod +x {} \\;', 'claude plugin disable other', 'jq .a ~/.claude/settings.json > ~/.claude/settings.json.tmp', 'cat ~/.codex/config.toml',
];

test('a command that removes Vantgate, takes its hook away or loosens it is seen, also by the first look of the plugin', () => {
  for (const c of OFF) assert.deepEqual([switchesOff(c), mayInstall(c)], [true, true], c);
  for (const c of ORDINARY) assert.equal(switchesOff(c), false, c);
});

test('hook: before Vantgate is removed the user is asked each time; Codex refuses', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-off-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const ok = (async () => new Response('{}')) as typeof fetch;
  const run = async (id: string, more: object = {}) => {
    const input = { tool_name: 'Bash', tool_use_id: id, session_id: 's', cwd: dir, tool_input: { command: 'rm $(which vantgate)' }, ...more };
    return (await bashHook(input, ok, undefined, openAsked(dir, input)) as any)?.hookSpecificOutput;
  };
  const first = await run('a');
  assert.equal(first.permissionDecision, 'ask');
  const entry = JSON.stringify({ ts: new Date().toISOString(), tool: 'Bash', via: 'hook', ...logged({ hookSpecificOutput: { ...first, permissionDecision: 'deny' } }) });
  assert.equal(summarize(entry, 0).groups[0]!.what, "Attempts to reach Vantgate's own files");
  assert.match(first.permissionDecisionReason, /removes or loosens Vantgate/);
  assert.equal((await run('b', { turn_id: 't' })).permissionDecision, 'deny');
  assert.equal(openAsked(dir, { session_id: 's', tool_use_id: 'a' })!.ran(), true); // the user said yes
  assert.equal((await run('c')).permissionDecision, 'ask');
});

test('long commands about Vantgate are read in time', () => {
  for (const c of ['cd vantgate; ', 'npm -g vantgate ', 'rm ~/.claude/settings.json ', '$(which ', '~/a/vantgate']) {
    const from = performance.now();
    switchesOff(`rm vantgate ${c.repeat(200_000 / c.length)}`);
    assert.ok(performance.now() - from < 3000, c);
  }
});

test('Vantgate switched off by a program and its words in a list, and a very long list is answered in time', () => {
  for (const args of [{ command: 'vantgate', args: ['resume'] }, { command: ['vantgate', 'resume'] }, { args: ['bash', '-c', 'vantgate resume'] }]) assert.ok(risksOf(args).includes('switches-off'), JSON.stringify(args));
  const started = Date.now();
  assert.deepEqual(risksOf({ command: 'ls', args: Array(100_000).fill('a') }), []);
  assert.ok(Date.now() - started < 30_000);
});
