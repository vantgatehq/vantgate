#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, mkdirSync, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { parseArgs } from 'node:util';
import { createGate } from './gate.ts';
import { defaultStateDir, isInside, type PathEnv, protectPaths } from './paths.ts';
import { openPins } from './pins.ts';
import { loadPolicy } from './policy.ts';

const USAGE = 'usage: mcpwarden [--policy <dir>/policy.yaml] [--dir <state dir>] -- <server command> [args...]';

function fail(message: string): never {
  // stdout carries protocol messages only; everything for humans goes to stderr.
  console.error(`mcpwarden: ${message}\n${USAGE}`);
  process.exit(2);
}

let args;
try {
  args = parseArgs({
    options: {
      policy: { type: 'string' },
      dir: { type: 'string' },
    },
    allowPositionals: true,
  });
} catch (e) {
  fail((e as Error).message);
}
const penv: PathEnv = { cwd: process.cwd(), home: homedir(), platform: process.platform, env: process.env };
const dir = resolve(args.values.dir ?? defaultStateDir(penv));
const policyFile = resolve(args.values.policy ?? join(dir, 'policy.yaml'));
const [command, ...commandArgs] = args.positionals;
if (!command) fail('missing server command');

// The policy and the state must live where the server cannot reach: not in the project the
// client started us in, and not in any folder named on the server's command line.
const real = (p: string) => {
  try {
    return realpathSync.native(p);
  } catch {
    return p;
  }
};
const reachable = [penv.cwd, ...commandArgs.filter((a) => {
  try {
    return statSync(a).isDirectory();
  } catch {
    return false;
  }
})].map((d) => real(resolve(d)));
for (const [what, path] of [['policy file', policyFile], ['state folder', dir]] as const) {
  const where = reachable.find((d) => isInside(path, d, penv.platform) || isInside(real(path), d, penv.platform));
  if (where !== undefined)
    fail(`the ${what} ${path} is inside ${where}, which the server can reach; move it outside (default: ${defaultStateDir(penv)})`);
}

let gate: ReturnType<typeof createGate>;
const auditFile = join(dir, 'audit.jsonl');
const audit = (entry: Record<string, unknown>) =>
  appendFileSync(auditFile, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + '\n');
try {
  // No policy file means no start: a missing policy must not turn into "allow everything".
  const policy = loadPolicy(policyFile);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const server = args.positionals.join(' ');
  const pinsFile = join(dir, `pins-${createHash('sha256').update(server).digest('hex').slice(0, 12)}.json`);
  const own = [dir, policyFile];
  gate = createGate({ policy, pins: openPins(pinsFile, server), audit, isProtected: protectPaths([...own, ...own.map(real)], penv) });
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
