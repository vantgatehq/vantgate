#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { parseArgs } from 'node:util';
import { createGate } from './gate.ts';
import { openPins } from './pins.ts';
import { loadPolicy } from './policy.ts';

const USAGE = 'usage: mcpwarden [--policy mcpwarden.yaml] [--dir .mcpwarden] -- <server command> [args...]';

function fail(message: string): never {
  // stdout carries protocol messages only; everything for humans goes to stderr.
  console.error(`mcpwarden: ${message}\n${USAGE}`);
  process.exit(2);
}

let args;
try {
  args = parseArgs({
    options: {
      policy: { type: 'string', default: 'mcpwarden.yaml' },
      dir: { type: 'string', default: '.mcpwarden' },
    },
    allowPositionals: true,
  });
} catch (e) {
  fail((e as Error).message);
}
const { policy: policyFile, dir } = args.values;
const [command, ...commandArgs] = args.positionals;
if (!command) fail('missing server command');

let gate: ReturnType<typeof createGate>;
const auditFile = join(dir, 'audit.jsonl');
const audit = (entry: Record<string, unknown>) =>
  appendFileSync(auditFile, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + '\n');
try {
  // No policy file means no start: a missing policy must not turn into "allow everything".
  const policy = loadPolicy(policyFile);
  mkdirSync(dir, { recursive: true });
  const server = args.positionals.join(' ');
  const pinsFile = join(dir, `pins-${createHash('sha256').update(server).digest('hex').slice(0, 12)}.json`);
  gate = createGate({ policy, pins: openPins(pinsFile, server), audit });
} catch (e) {
  fail((e as Error).message);
}

// No shell: the command and its arguments are passed as given.
const child = spawn(command, commandArgs, { stdio: ['pipe', 'pipe', 'inherit'] });
child.on('error', (e) => {
  console.error(`mcpwarden: cannot start the server: ${e.message}`);
  process.exit(1);
});

// A message that makes the gate throw is dropped, never forwarded unchecked.
const guarded = (from: string, handle: (line: string) => void) => (line: string) => {
  try {
    handle(line);
  } catch (e) {
    audit({ event: 'drop', from, reason: `internal error: ${(e as Error).message}` });
  }
};

// shortcut: write() back-pressure is ignored; add drain handling if large tool results make memory grow.
const client = createInterface({ input: process.stdin });
client.on(
  'line',
  guarded('client', (line) => {
    const out = gate.fromClient(line);
    if (out.toServer !== undefined) child.stdin.write(out.toServer + '\n');
    if (out.toClient !== undefined) process.stdout.write(out.toClient + '\n');
  }),
);
client.on('close', () => child.stdin.end());
// The client closing stdin while the server is already gone is a normal shutdown, not a crash.
child.stdin.on('error', () => {});

createInterface({ input: child.stdout }).on(
  'line',
  guarded('server', (line) => {
    const out = gate.fromServer(line);
    if (out !== undefined) process.stdout.write(out + '\n');
  }),
);

child.on('close', (code) => {
  // exitCode, not exit(): lets pending stdout writes flush before the process ends.
  process.exitCode = code ?? 1;
  client.close();
  process.stdin.destroy();
});
for (const signal of ['SIGINT', 'SIGTERM'] as const) process.on(signal, () => child.kill(signal));
