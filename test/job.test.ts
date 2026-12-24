import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createGate } from '../src/gate.ts';
import { jobOf } from '../src/job.ts';
import { openPins } from '../src/pins.ts';
import { parsePolicy } from '../src/policy.ts';

test('the job named in the arguments of a tool with many jobs', () => {
  const deletes: [string, unknown][] = [
    ['execute_action', { server_name: 'github', action_name: 'delete_file' }],
    ['azure', { tool: 'sql', command: 'sql_db_delete' }],
    ['manage_event', { Action: ' DELETE ' }],
    ['manageFunctions', { action: 'deleteFunction' }],
    ['api_request', { method: 'DELETE', path: '/x' }],
    ['call_tool', { name: 'remove_node' }],
    ['call_tool', { tool_name: 'comfy_cli', arguments: { action: 'models_remove' } }],
    ['call_tool', { tool_name: 'comfy_cli', arguments: '{"action":"models_remove"}' }],
    ['multi-execute', { steps: [{ operation: 'list_x' }, { operation: 'VPS_deleteFirewallV1' }] }],
    ['list_local_models', { action: 'remove' }],
    ['update_doc', { operations: [{ operation_type: 'delete_blocks' }] }],
    ['execute_action', { action_name: 'get_file', action: 'delete' }],
    ['db', { operation: 'findOneAndDelete' }],
    ['db', { operation: 'find-and-remove' }],
  ];
  for (const [tool, args] of deletes) assert.equal(jobOf(tool, args).deletes, true, JSON.stringify([tool, args]));
  const not: [string, unknown][] = [
    ['execute_action', { action_name: 'get_deleted_items' }],
    ['execute_action', { action_name: 'skills_list' }],
    ['gesture', { action: 'swipe' }],
    ['generate_image', { action: 'remove_background' }],
    ['get_action_details', { action_name: 'delete_file' }],
    ['create_page', { name: 'delete_me', title: 'delete_file', body: { action: 'delete' } }],
    ['create_issue', { method: 'create', labels: ['remove'], body: 'action: delete' }],
    ['run', { command: 'echo delete' }],
    ['x', { action: null }], ['x', undefined], ['x', { args: '{bad' }],
  ];
  for (const [tool, args] of not) assert.equal(jobOf(tool, args).deletes, false, JSON.stringify([tool, args]));
  assert.equal(jobOf('execute_action', { action_name: 'send_message' }).sends, true);
  assert.equal(jobOf('execute_action', { action_name: 'get_message' }).sends, false);
  let deep: unknown = { action: 'delete' };
  for (let i = 0; i < 50_000; i++) deep = { args: [deep] };
  assert.equal(jobOf('x', deep).deletes, false);
});

const TOOLS = [
  { name: 'manage_event', inputSchema: { type: 'object' }, annotations: { destructiveHint: true } },
  { name: 'api', inputSchema: { type: 'object' } },
  { name: 'look', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } },
];
function gateOf(policy: string) {
  const log: Record<string, unknown>[] = [];
  const gate = createGate({ policy: parsePolicy(policy), pins: openPins(join(mkdtempSync(join(tmpdir(), 'vantgate-')), 'pins.json'), 'test'), audit: (e) => log.push(e) });
  const j = JSON.stringify;
  gate.fromClient(j({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: { elicitation: {} }, clientInfo: { name: 'c', version: '1' } } }));
  gate.fromServer(j({ jsonrpc: '2.0', id: 1, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 's', version: '1' } } }));
  gate.fromClient(j({ jsonrpc: '2.0', id: 2, method: 'tools/list' }));
  gate.fromServer(j({ jsonrpc: '2.0', id: 2, result: { tools: TOOLS } }));
  let id = 2;
  const call = (name: string, args: unknown) => {
    const out = gate.fromClient(j({ jsonrpc: '2.0', id: ++id, method: 'tools/call', params: { name, arguments: args } }));
    return out.toServer ? 'passes' : /elicitation\/create/.test(out.toClient ?? '') ? 'asks' : 'blocked';
  };
  return { call, log };
}

test('a tool with many jobs is asked about when it is told to delete, also with a rule that learn wrote', () => {
  const learned = gateOf('default: deny\ntools:\n  manage_event: {}\n  api: {}\n  look: {}\n');
  assert.equal(learned.call('manage_event', { action: 'rsvp' }), 'passes');
  assert.equal(learned.call('manage_event', { action: 'delete' }), 'asks');
  assert.ok(learned.log.some((e) => e.reason === 'tells a tool with many jobs to delete something'));
  assert.equal(learned.call('look', { action: 'delete' }), 'passes');
  const learning = gateOf('default: deny\nlearnUntil: "2099-01-01T00:00:00Z"\n');
  assert.equal(learning.call('api', { method: 'GET' }), 'passes');
  assert.equal(learning.call('api', { method: 'DELETE' }), 'asks');
  for (const off of ['askFor: off\ntools: { api: {} }', 'tools: { api: { risky: true } }', 'onRiskyCall: warn\ntools: { api: {} }']) assert.equal(gateOf(`default: deny\n${off}\n`).call('api', { method: 'DELETE' }), 'passes', off);
});
