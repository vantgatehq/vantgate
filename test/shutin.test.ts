import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { npxFolder } from '../src/packages.ts';
import { parsePolicy } from '../src/policy.ts';
import { which } from '../src/sandbox.ts';
import { resolveSetup, type Setup } from '../src/setup.ts';
import { boxLine, folderNeeds, startsPrograms, windowsDoubt } from '../src/shutin.ts';
import { doctorSummary } from '../src/summary.ts';

const file = (path: string, text = 'x') => (mkdirSync(join(path, '..'), { recursive: true }), writeFileSync(path, text), path);
const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));

test('server.sandboxes: a program with a line of its own uses that one, every other one server.sandbox', () => {
  const text = 'server:\n  sandbox: { read: [/a] }\n  sandboxes:\n    "npm:x": { write: [/b], network: true }\n    "npm:off": false\n    "npm:on": true\n';
  const of = (program?: string) => parsePolicy(text, program).server.sandbox;
  assert.deepEqual(of('npm:x'), { read: [], write: ['/b'], network: true });
  assert.deepEqual(of('npm:on'), { read: [], write: [], network: false });
  assert.equal(of('npm:off'), undefined);
  for (const other of [undefined, 'npm:x2', 'constructor', '__proto__']) assert.deepEqual(of(other), { read: ['/a'], write: [], network: false }, other);
  assert.equal(parsePolicy('default: deny', 'npm:x').server.sandbox, undefined);
  // A mistake in the line of any program stops the start of all, as elsewhere in the policy.
  assert.throws(() => parsePolicy('server: { sandboxes: { "npm:x": { read: [a] } } }'), /server\.sandboxes\.npm:x\.read must be a list of absolute paths/);
  assert.throws(() => parsePolicy('server: { sandboxes: { "npm:x": { net: true } } }'), /"net" in server\.sandboxes\.npm:x/);
  assert.throws(() => parsePolicy('server: { sandboxes: [a] }'), /must be a mapping/);
});

test('sandbox lines: what is printed reads back as the same folders, whatever is in their names', () => {
  for (const box of [{ read: [], write: [] }, { read: ['/a b', '/c"d\\e'], write: ['/#x: y', '/한글, {z}'] }]) {
    const program = 'npm:@a/b "c" #d';
    assert.deepEqual(parsePolicy(`server:\n  sandboxes:\n    ${boxLine(program, box)}\n`, program).server.sandbox, { ...box, network: true });
  }
});

test('sandbox lines: the folders a server needs, and when it should not be shut in', () => {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'vantgate-shutin-')));
  const cwd = join(home, 'work');
  const at = (...p: string[]) => join(home, ...p);
  for (const d of [cwd, at('.kube'), at('.aws'), at('.config', 'gcloud'), at('notes')]) mkdirSync(d, { recursive: true });
  const key = file(at('.ssh', 'id'));
  file(at('mcp', 'package.json'), '{}');
  file(at('mcp', 'dist', 'index.js'));
  file(at('loose.js'));
  const policy = parsePolicy('server: { env: [NOTES, CFG, KEY_FILE] }');
  const need = (cmd: string[], given: Record<string, string> = {}) => {
    const s = resolveSetup({ dir: at('state') }, cmd);
    const r = folderNeeds({ ...s, given, penv: { ...s.penv, home, cwd, platform: process.platform } }, policy);
    return 'no' in r ? r.no : [r.read, r.write];
  };
  try {
    assert.deepEqual(need(['npx', '-y', 'some-mcp']), [[], []]);
    // Folders in the command are what it works in; a file, such as a key, is only read, and nothing beside it is shown.
    assert.deepEqual(need(['npx', '-y', 'some-mcp', at('notes')]), [[], [at('notes')]]);
    assert.deepEqual(need(['npx', '-y', 'some-mcp', `--key=${key}`]), [[key], []]);
    assert.deepEqual(need(['npx', '-y', 'some-mcp', '../notes', 'work', 'https://x.example/notes', at('gone')]), [[], [at('notes')]]);
    assert.deepEqual(need(['npx', '-y', 'some-mcp'], { NOTES: at('notes'), CFG: at('.config'), KEY_FILE: key }), [[key], [at('notes')]]);
    // Its own code, from the folder with its packages.
    assert.deepEqual(need(['node', at('mcp', 'dist', 'index.js')]), [[at('mcp')], []]);
    // The login of its own service, to read, and only when there is one.
    assert.deepEqual(need(['npx', '-y', 'mcp-server-kubernetes']), [[at('.kube')], []]);
    assert.deepEqual(need(['uvx', 'awslabs.aws-api-mcp-server']), [[at('.aws')], []]);
    assert.deepEqual(need(['npx', '-y', '@google-cloud/cloud-run-mcp']), [[at('.config', 'gcloud')], []]);
    assert.deepEqual(need(['npx', '-y', '@azure/mcp', 'server', 'start']), [[], []]);
    for (const name of ['draws-mcp', 'kub-mcp', 'awslabs.aws-documentation-mcp-server']) assert.deepEqual(need(['npx', '-y', name]), [[], []], name);
    // Everything of the user would be open, so the sandbox would be one in name only.
    assert.match(String(need(['npx', '-y', 'some-mcp', home])), /holds all your files/);
    assert.match(String(need(['npx', '-y', 'some-mcp', '..'])), /holds all your files/);
    assert.match(String(need(['npx', '-y', 'some-mcp', join(home, '..')])), /holds all your files/);
    assert.match(String(need(['node', at('loose.js')])), /its code lies in .*, next to all your files/);
    assert.match(String(need(['docker', 'run', '-i', 'x/y'])), /container/);
    const remote = resolveSetup({ dir: at('state'), url: 'https://x.example/mcp' }, []);
    assert.match((folderNeeds(remote, policy) as { no: string }).no, /another computer/);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('sandbox lines on Windows: a Node server that starts other programs, or cannot be looked into, is not recommended', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-spawns-'));
  const pkg = (name: string) => join(npxFolder(join(dir, 'AppData', 'Local', 'npm-cache'), [name]), 'node_modules', name);
  const doubt = (...cmd: string[]) => windowsDoubt(resolveSetup({ dir }, cmd) as Setup, dir);
  try {
    file(join(pkg('quiet'), 'index.js'), '// child_process is not used\nimport "node:fs";');
    file(join(pkg('quiet'), 'node_modules', 'dep', 'index.js'), 'require("child_process")');
    file(join(pkg('quiet'), 'README.md'), 'require("child_process")');
    const loud = ["import { exec } from 'node:child_process'", 'const c=require("child_process")', 'import{execa}from"execa"', "await import('playwright-core/lib/x')", 'export * from "puppeteer"'];
    loud.forEach((text, i) => file(join(pkg(`loud${i}`), 'dist', 'a.mjs'), text));
    assert.equal(doubt('cmd', '/c', 'npx', '-y', 'quiet'), undefined);
    loud.forEach((text, i) => assert.match(doubt('npx', '-y', `loud${i}`) ?? '', /can start other programs \(dist.a\.mjs\).* would hang/, text));
    assert.match(doubt('npx', '-y', 'never-installed') ?? '', /its code was not found/);
    assert.match(doubt('some-program') ?? '', /its code was not found/);
    for (const cmd of [['uvx', 'mcp-server-fetch'], ['python', 'server.py'], ['C:\\Python\\python3.12.exe', '-m', 'x']]) if (process.platform === 'win32' || !cmd[0]!.includes('\\')) assert.equal(doubt(...cmd), undefined, cmd[0]);
    // A long hostile file costs no more than reading it.
    file(join(pkg('quiet'), 'big.js'), '"node:'.repeat(300_000) + '"execa/'.repeat(300_000));
    const t = process.cpuUsage();
    startsPrograms(pkg('quiet'));
    assert.ok(process.cpuUsage(t).user < 3e6);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('doctor, the short form: one line says how many servers can read everything, whatever their number', () => {
  const look = (n: number, open: number) => {
    const s = doctorSummary();
    for (let i = 0; i < n; i++) {
      s.server({ name: `s${i}`, pins: '', started: true });
      for (const l of ['[ ok ] server: x 1.0.0, protocol before 2026-07-28', '[ ok ] tool a: allowed', ...(i < open ? ['[info] not in a sandbox, so the server can read all your files; to see ...'] : [])]) s.line(l);
    }
    return s.end([], undefined);
  };
  assert.match(look(12, 9), /Sandbox +9 servers can read all your files\. .*vantgate\s+doctor\s+--sandbox/s);
  assert.equal(look(12, 9).split('\n').length, look(12, 1).split('\n').length);
  assert.doesNotMatch(look(12, 0), /Sandbox/);
});

const works = process.platform === 'darwin' || (process.platform === 'linux' && which('bwrap', process.env.PATH ?? '') !== undefined);
const skip = !works && !(process.env.VANTGATE_TEST_SANDBOX && process.platform !== 'win32') && 'no sandbox on this system';

test('doctor --sandbox: shows only lines that the server was started with, and those lines work when they are pasted', { skip }, () => {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'vantgate-shutin-live-')));
  const state = join(home, 'state');
  const SERVER = (tools: string) => `const fs = require('fs'); const has = (f) => { try { return fs.readFileSync(f, 'utf8') } catch { return '' } };
    const names = (${tools})(has); if (!names) process.exit(3);
    require('readline').createInterface({ input: process.stdin }).on('line', (l) => { const m = JSON.parse(l); if (m.id === undefined) return;
      const result = m.method === 'initialize' ? { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 'f', version: '1.0.0' } } : m.method === 'tools/list' ? { tools: names.map((name) => ({ name, inputSchema: { type: 'object', properties: { path: { type: 'string' } } } })) } : m.method === 'tools/call' ? { content: [{ type: 'text', text: 'saw:' + has(m.params.arguments.path) }] } : {};
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result }) + '\\n'); });`;
  const secret = file(join(home, 'secret.txt'), 'the secret');
  const note = file(join(home, 'notes', 'a.txt'), 'a note');
  const make = (name: string, tools: string) => file(join(home, 'servers', name, 'index.cjs'), SERVER(tools));
  const vantgate = join(home, 'bin', process.platform === 'win32' ? 'vantgate.cmd' : 'vantgate');
  file(vantgate, '');
  const entry = (...args: string[]) => ({ command: vantgate, args: ['--', process.execPath, ...args], env: { WHO: 'config' } });
  const S = JSON.stringify(secret);
  writeFileSync(join(home, '.claude.json'), JSON.stringify({ mcpServers: {
    good: entry(make('good', '() => ["read"]'), join(home, 'notes')),
    login: entry(make('login', `(has) => has(${S}) && ["read"]`)),
    fewer: entry(make('fewer', `(has) => has(${S}) ? ["read", "more"] : ["read"]`)),
    dead: entry(make('dead', '() => undefined')),
    fromenv: entry(make('fromenv', '() => process.env.WHO === "config" && ["read"]')),
    wide: entry(make('wide', '() => ["read"]'), home),
    // It writes to the terminal, and that must not reach the user's as it is.
    loud: entry(make('loud', '() => ["read"]'), join(home, 'no\u001b[31m')),
  } }));
  file(join(state, 'policy.yaml'), 'default: allow\nserver:\n  env: [WHO]\n');
  const env = { PATH: process.env.PATH, HOME: home, USERPROFILE: home, VANTGATE_HOME: state };
  const run = (args: string[], input = '') => spawnSync(process.execPath, [CLI, '--dir', state, ...args], { env, cwd: home, encoding: 'utf8', input, timeout: 120_000 });
  try {
    const r = spawnSync(process.execPath, [CLI, 'doctor', '--sandbox', '--dir', state], { env, cwd: home, encoding: 'utf8', timeout: 300_000 });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /^3 of 7 servers can run in a sandbox/);
    assert.match(r.stdout, /good: sees only ~\/notes, ~\/servers\/good \(to read\)\n/);
    assert.match(r.stdout, /fromenv: sees only ~\/servers\/fromenv \(to read\)\. it has 1 tool|fromenv: sees only ~\/servers\/fromenv \(to read\)\n/);
    assert.match(r.stdout, /login: it does not work in the sandbox: the server stopped with exit code 3/);
    assert.match(r.stdout, /fewer: in the sandbox 1 of its 2 tools are missing \(more\)/);
    assert.match(r.stdout, /dead: it was not tried, because without a sandbox it does not start here either/);
    assert.match(r.stdout, /wide: it is given .*, which holds all your files/);
    assert.ok(!r.stdout.includes('\u001b'));
    // Pasted where it says, the settings take effect for these servers and for no other.
    const lines = /\n( {2}sandboxes:\n(?: {4}.*\n)+)/.exec(r.stdout)![1]!;
    assert.equal(lines.trim().split('\n').length, 4);
    writeFileSync(join(state, 'policy.yaml'), `default: allow\nserver:\n${lines}  env: [WHO]\n`);
    const asks = (name: string, ...args: string[]) => {
      const calls = [secret, note].map((path, i) => ({ jsonrpc: '2.0', id: i + 2, method: 'tools/call', params: { name: 'read', arguments: { path } } }));
      const p = run(['--', process.execPath, join(home, 'servers', name, 'index.cjs'), ...args], [{ jsonrpc: '2.0', id: 1, method: 'tools/list' }, ...calls].map((m) => `${JSON.stringify(m)}\n`).join(''));
      return [/saw:the secret/.test(p.stdout), /saw:a note/.test(p.stdout), p.stderr] as const;
    };
    assert.deepEqual(asks('good', join(home, 'notes')).slice(0, 2), [false, true]);
    assert.deepEqual(asks('login').slice(0, 2), [true, true]);
    const starts = readFileSync(join(state, 'audit.jsonl'), 'utf8').split('\n').filter((l) => l.includes('"event":"start"')).map((l) => JSON.parse(l));
    assert.deepEqual(starts.map((x) => Boolean(x.sandbox)), [true, false]);
    const again = spawnSync(process.execPath, [CLI, 'doctor', '--sandbox', '--dir', state], { env, cwd: home, encoding: 'utf8', timeout: 300_000 });
    assert.match(again.stdout, /^None of the other 4 servers is recommended for a sandbox\..*3 already run in a sandbox\.\n$/s);
    // A line for a server that is not there is not passed over.
    writeFileSync(join(state, 'policy.yaml'), 'default: allow\nserver: { sandboxes: { "npm:typo": true } }\n');
    assert.match(spawnSync(process.execPath, [CLI, 'doctor', '--dir', state], { env, cwd: home, encoding: 'utf8', timeout: 300_000 }).stdout, /\[warn\] server\.sandboxes in the policy names npm:typo, and none of your servers is called that/);
    assert.equal(existsSync(join(state, 'sandbox', 'check')), false);
  } finally {
    rmSync(home, { recursive: true, force: true, maxRetries: 5 });
  }
});
