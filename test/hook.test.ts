import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { bashHook } from '../src/hook.ts';

const root = join(import.meta.dirname, '..');

test('hook: Claude Code Bash calls that install made-up or new packages', async () => {
  const registry = (async (url: string) =>
    url.includes('huggingface-cli') || url.includes('%2F') ? new Response('{}', { status: 404 }) : url.includes('brand-new') ? Response.json({ time: { created: new Date().toISOString() } }) : Response.json({ time: { created: '2015-01-01T00:00:00Z' }, releases: { '1.0': [{ upload_time_iso_8601: '2015-01-01T00:00:00Z' }] } })) as typeof fetch;
  const run = (command: string, tool_name = 'Bash') => bashHook({ tool_name, tool_input: { command } }, registry);
  const deny = (await run('pip install huggingface-cli requests')) as { hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } };
  assert.equal(deny.hookSpecificOutput.permissionDecision, 'deny');
  assert.match(deny.hookSpecificOutput.permissionDecisionReason, /huggingface-cli \(PyPI\) does not exist/);
  assert.doesNotMatch(deny.hookSpecificOutput.permissionDecisionReason, /requests/);
  assert.equal(((await run('npm i brand-new-thing')) as { hookSpecificOutput: { permissionDecision: string } }).hookSpecificOutput.permissionDecision, 'ask');
  assert.equal(((await run('npm i @acme/private')) as { hookSpecificOutput: { permissionDecision: string } }).hookSpecificOutput.permissionDecision, 'ask');
  const codex = (await bashHook({ turn_id: 't', tool_name: 'Bash', tool_input: { command: 'npm i @acme/private' } }, registry)) as { hookSpecificOutput: { permissionDecision: string } };
  assert.equal(codex.hookSpecificOutput.permissionDecision, 'deny', 'Codex takes "ask" for a yes');
  assert.equal(await run('npm install express && npm test'), undefined);
  assert.equal(await run('ls -la'), undefined);
  // The plugin's own skills run vantgate; a registry that calls it brand new does not make the hook ask about itself.
  const young = (async () => Response.json({ time: { created: new Date().toISOString() } })) as typeof fetch;
  assert.equal(await bashHook({ tool_name: 'Bash', tool_input: { command: 'npx -y vantgate@0.1.12 doctor && npm install -g vantgate@0.1.12' } }, young), undefined);
  assert.equal(((await bashHook({ tool_name: 'Bash', tool_input: { command: 'npm i vantgate vantgate-pro' } }, young)) as { hookSpecificOutput: { permissionDecisionReason: string } }).hookSpecificOutput.permissionDecisionReason.includes('vantgate-pro (npm)'), true);
  assert.ok(await run('cd app; pip install huggingface-cli', 'PowerShell'), 'the shell of Claude Code on Windows');
  assert.equal(await run('pip install huggingface-cli', 'Write'), undefined);
  assert.equal(await bashHook(null), undefined);
});

test('hook: the plugin runs the same version as the package, for both shells', () => {
  assert.match(readFileSync(join(root, 'plugins/vantgate/hooks/hooks.json'), 'utf8'), /"matcher": "Bash\|PowerShell"/);
  const version = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).version;
  const plugin = JSON.parse(readFileSync(join(root, 'plugins/vantgate/.claude-plugin/plugin.json'), 'utf8'));
  const hooks = JSON.parse(readFileSync(join(root, 'plugins/vantgate/hooks/hooks.json'), 'utf8'));
  const market = JSON.parse(readFileSync(join(root, '.claude-plugin/marketplace.json'), 'utf8'));
  assert.equal(plugin.version, version);
  assert.equal(hooks.hooks.PreToolUse[0].hooks[0].command, `npx -y vantgate@${version} hook`);
  assert.equal(market.plugins[0].name, plugin.name);
});
