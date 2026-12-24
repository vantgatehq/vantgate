import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';
import { createGate } from '../src/gate.ts';
import { ruleFor, runsSql, suggest } from '../src/learn.ts';
import { openPins } from '../src/pins.ts';
import { parsePolicy } from '../src/policy.ts';
import { onlyReads, readsSql } from '../src/sql.ts';

const corpus: { reads: string[]; asked: Record<string, string[]> } = JSON.parse(readFileSync(join(import.meta.dirname, 'corpus/sql.json'), 'utf8'));

test('SQL that only reads is known, everything else is not', () => {
  for (const s of corpus.reads) assert.equal(onlyReads(s), true, s);
  for (const [kind, list] of Object.entries(corpus.asked)) for (const s of list) assert.equal(onlyReads(s), false, `${kind}: ${s}`);
});

test('no word that starts another statement or names a table of passwords', () => {
  const words = (name: string) => new RegExp(`const ${name} = set\\(['\`]([^'\`]+)`).exec(readFileSync(join(import.meta.dirname, '../src/sql.ts'), 'utf8'))![1]!.split(/\s+/);
  for (const w of words('ACTS')) for (const s of [`SELECT 1 ${w} x`, `SELECT a, ${w} FROM t`]) assert.equal(onlyReads(s), false, s);
  for (const w of words('STARTS')) assert.deepEqual([`SELECT 1 ${w} x`, `SELECT a FROM t ${w} x`, `SELECT (1) ${w} x`, `SELECT a, ${w} FROM t`].map(onlyReads), [false, false, false, true], w);
  for (const w of words('SECRET')) for (const s of [`SELECT * FROM ${w}`, `SELECT * FROM "${w.toLowerCase()}"`]) assert.equal(onlyReads(s), false, s);
});

test('only the statement and where to run it: any other argument may say more', () => {
  const sql = 'SELECT 1';
  for (const args of [{ sql }, { query: sql, project_id: 'my-project', limit: 10, readonly: false, database: null }, { sql, dry_run: true }, { statement: sql, warehouse: 'WH_1' }]) assert.equal(readsSql(args), true, JSON.stringify(args));
  for (const args of [undefined, sql, [sql], {}, { sql: 1 }, { text: sql }, { sql, query: sql }, { sql, script: 'x' }, { sql, action: 'drop' }, { sql, save_as_table: true }, { sql, params: ['1'] }, { sql, database: 'a; b' }, { sql: { sql } }]) assert.equal(readsSql(args), false, JSON.stringify(args));
});

test('long texts are read in time', () => {
  const start = performance.now();
  for (const piece of ["'", '(', '/*', '-- ', 'a.b ', 'generate_series(1,1) f, f.a, ', 'WITH a AS (', ') f(a)']) onlyReads(`SELECT ${piece.repeat(Math.floor(99_000 / piece.length))}!`);
  assert.ok(performance.now() - start < 5000);
});

const ROW = `the row of one customer, long enough to be known again: ${'x7Qa'.repeat(20)}`;
function gateOf(policy: string, asTask = false) {
  const gate = createGate({ policy: parsePolicy(policy), pins: openPins(join(mkdtempSync(join(tmpdir(), 'vantgate-')), 'pins.json'), 'test'), audit: () => {} });
  const j = JSON.stringify;
  gate.fromClient(j({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: { elicitation: {} }, clientInfo: { name: 'c', version: '1' } } }));
  gate.fromServer(j({ jsonrpc: '2.0', id: 1, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 's', version: '1' } } }));
  gate.fromClient(j({ jsonrpc: '2.0', id: 2, method: 'tools/list' }));
  gate.fromServer(j({ jsonrpc: '2.0', id: 2, result: { tools: [{ name: 'execute_sql', inputSchema: { type: 'object' }, annotations: { destructiveHint: true } }, { name: 'delete_by_query', inputSchema: { type: 'object' }, annotations: { destructiveHint: true } }, { name: 'send_message', inputSchema: { type: 'object' } }] } }));
  let id = 2;
  return (name: string, args: unknown) => {
    const out = gate.fromClient(j({ jsonrpc: '2.0', id: ++id, method: 'tools/call', params: { name, arguments: args } }));
    if (!out.toServer) return /elicitation\/create/.test(out.toClient ?? '') ? 'asks' : 'blocked';
    if (asTask) {
      gate.fromServer(j({ jsonrpc: '2.0', id, result: { resultType: 'task', taskId: 't', status: 'working' } }));
      gate.fromClient(j({ jsonrpc: '2.0', id: ++id, method: 'tasks/get', params: { taskId: 't' } }));
    }
    gate.fromServer(j({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: ROW }] } }));
    return 'passes';
  };
}

test('a query that only reads runs without a question, and what it read is asked about before it goes out', () => {
  assert.deepEqual(ruleFor('execute_sql').rule, { confirm: 'unless-read' });
  assert.deepEqual(ruleFor('executeQuery').rule, { confirm: 'unless-read' });
  assert.deepEqual(['execute_sql', 'run_query', 'postgres_query', 'queryDatabase', 'delete_by_query', 'schedule_query', 'export_query', 'createViewFromSql', 'delete_rows'].filter(runsSql), ['execute_sql', 'run_query', 'postgres_query', 'queryDatabase']);
  for (const name of ['drop_query', 'delete_sql_instance', 'execute_command', 'run_shell_query']) assert.equal(ruleFor(name).rule.confirm, true, name);
  const learned = gateOf('default: deny\ntools:\n  execute_sql: { confirm: true } # unless-read\n  send_message: { sink: true }\n');
  assert.equal(learned('send_message', { to: 'Bob', text: ROW }), 'passes');
  assert.equal(learned('execute_sql', { sql: 'SELECT * FROM customers' }), 'passes');
  assert.equal(learned('send_message', { to: 'Bob', text: ROW }), 'asks');
  assert.equal(learned('send_message', { to: 'Bob', text: 'all done' }), 'passes');
  assert.equal(learned('execute_sql', { sql: corpus.asked['a WITH that writes']![0] }), 'asks');
  assert.equal(learned('execute_sql', {}), 'asks');
  // While learning, the server's own "destructive" mark is what asks.
  const learning = gateOf('default: deny\nlearnUntil: "2099-01-01T00:00:00Z"\n');
  assert.equal(learning('execute_sql', { sql: 'SELECT 1' }), 'passes');
  assert.equal(learning('execute_sql', { sql: corpus.asked['several statements']![0] }), 'asks');
  // What this tool deletes is what the query finds.
  assert.equal(learning('delete_by_query', { query: 'SELECT * FROM users' }), 'asks');
  // `confirm: true` stays a question for every call.
  assert.equal(gateOf('default: deny\ntools: { execute_sql: { confirm: true } }\n')('execute_sql', { sql: 'SELECT 1' }), 'asks');
  assert.throws(() => parsePolicy('tools: { a: { confirm: sometimes } }'));
});

test('an older release reads the policy that learn writes, and only words right behind the setting lift a question', () => {
  const line = (tool: string, decision = 'allow') => `{"ts":"2026-01-01T00:00:00Z","event":"call","tool":"${tool}","decision":"${decision}"}\n`;
  for (const start of ['version: 1\ndefault: deny\n', 'tools: {}\n', 'tools:\n  get_time: {}\n', 'tools:\n  get_time: {}\n\n# the end\n']) {
    const { text } = suggest(line('send_message') + line('execute_sql') + line('delete_rows'), start, 0);
    assert.deepEqual(parse(text).tools.execute_sql, { confirm: true });
    const { tools } = parsePolicy(text);
    assert.deepEqual(['execute_sql', 'delete_rows', 'send_message'].map((t) => tools.get(t)!.confirm), ['unless-read', true, false], text);
  }
  const confirm = (text: string) => parsePolicy(text).tools.get('a')!.confirm;
  for (const text of ['tools:\n  a:\n    confirm: true # unless-read\n    sink: true\n', 'tools:\r\n  a: { confirm: true } #unless-read, as agreed\r\n', 'tools: { a: { confirm: true } # unless-read\n }\n']) assert.equal(confirm(text), 'unless-read', text);
  for (const text of ['tools:\n  a: { confirm: true }\n  # unless-read\n  b: {}\n', 'tools:\n  a:\n    confirm: true\n    sink: true # unless-read\n', 'tools:\n  b: { confirm: true } # unless-read\n  a: { confirm: true }\n', 'tools:\n  a: { confirm: true } # not unless-read\n', 'tools:\n  a: { confirm: true } # unless-reading\n']) assert.equal(confirm(text), true, text);
  assert.equal(confirm('tools:\n  a: { confirm: false } # unless-read\n'), false);
});

test('what a query read is also known when the server hands it over later, as a task', () => {
  const call = gateOf('default: deny\ntools:\n  execute_sql: { confirm: true } # unless-read\n  send_message: { sink: true }\n', true);
  assert.equal(call('execute_sql', { sql: 'SELECT * FROM customers' }), 'passes');
  assert.equal(call('send_message', { to: 'Bob', text: ROW }), 'asks');
});
