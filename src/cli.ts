#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { parseArgs } from 'node:util';
import { openAudit, verifyAudit } from './audit.ts';
import { doctor } from './doctor.ts';
import { createGate, type Out } from './gate.ts';
import { protectPaths } from './paths.ts';
import { openPins } from './pins.ts';
import { loadPolicy } from './policy.ts';
import { childEnv, loadSecrets, locationProblems, realPath, resolveSetup } from './setup.ts';

const USAGE = `usage:
  mcpwarden [--policy <file>] [--dir <state dir>] -- <server command> [args...]
  mcpwarden doctor [--policy <file>] [--dir <state dir>] [-- <server command> [args...]]
  mcpwarden verify-log [--dir <state dir>]`;

function fail(message: string): never {
  // stdout carries protocol messages only; everything for humans goes to stderr.
  console.error(`mcpwarden: ${message}\n${USAGE}`);
  process.exit(2);
}

const argv = process.argv.slice(2);
const sub = argv[0] === 'doctor' || argv[0] === 'verify-log' ? argv.shift() : undefined;
let args;
try {
  args = parseArgs({ args: argv, options: { policy: { type: 'string' }, dir: { type: 'string' } }, allowPositionals: true });
} catch (e) {
  fail((e as Error).message);
}
const setup = resolveSetup(args.values, args.positionals);

if (sub === 'doctor') {
  process.exitCode = await doctor(setup);
} else if (sub === 'verify-log') {
  const check = verifyAudit(setup.auditFile);
  process.stdout.write(
    check.ok
      ? `ok: ${setup.auditFile} has ${check.lines} lines and the hash chain is intact\n`
      : `BROKEN: ${setup.auditFile} line ${check.brokenAt}: ${check.reason}\n`,
  );
  process.exitCode = check.ok ? 0 : 1;
} else {
  runProxy();
}

function runProxy() {
  const { command, commandArgs } = setup;
  if (!command) fail('missing server command');
  const [problem] = locationProblems(setup);
  if (problem) fail(problem);

  let gate: ReturnType<typeof createGate>;
  let audit: ReturnType<typeof openAudit>;
  let env: Record<string, string>;
  try {
    // No policy file means no start: a missing policy must not turn into "allow everything".
    const policy = loadPolicy(setup.policyFile);
    const secrets = loadSecrets(setup.secretsFile, policy.server.secrets);
    mkdirSync(setup.dir, { recursive: true, mode: 0o700 });
    audit = openAudit(setup.auditFile);
    const own = [setup.dir, setup.policyFile];
    gate = createGate({
      policy,
      pins: openPins(setup.pinsFile, setup.server),
      audit,
      isProtected: protectPaths([...own, ...own.map(realPath)], setup.penv),
      secrets: [...secrets.values()],
    });
    env = childEnv(policy, secrets, process.env, process.platform);
    audit({ event: 'start', server: setup.server, env: Object.keys(env).sort() });
  } catch (e) {
    fail((e as Error).message);
  }

  // No shell: the command and its arguments are passed as given. Only the allowed environment goes along.
  const child = spawn(command, commandArgs, { stdio: ['pipe', 'pipe', 'inherit'], env });
  child.on('error', (e) => {
    console.error(`mcpwarden: cannot start the server: ${e.message}`);
    process.exit(1);
  });

  const write = (out: Out) => {
    if (out.toServer !== undefined) child.stdin.write(out.toServer + '\n');
    if (out.toClient !== undefined) process.stdout.write(out.toClient + '\n');
  };
  // A message that makes the gate throw is dropped, never forwarded unchecked.
  const guarded = (from: string, handle: (line: string) => Out) => (line: string) => {
    try {
      write(handle(line));
    } catch (e) {
      audit({ event: 'drop', from, reason: `internal error: ${(e as Error).message}` });
    }
  };

  // shortcut: write() back-pressure is ignored; add drain handling if large tool results make memory grow.
  const client = createInterface({ input: process.stdin });
  client.on('line', guarded('client', gate.fromClient));
  client.on('close', () => child.stdin.end());
  // The client closing stdin while the server is already gone is a normal shutdown, not a crash.
  child.stdin.on('error', () => {});
  createInterface({ input: child.stdout }).on('line', guarded('server', gate.fromServer));

  const timer = setInterval(() => gate.tick().forEach(write), 1000);
  timer.unref();

  child.on('close', (code) => {
    // exitCode, not exit(): lets pending stdout writes flush before the process ends.
    process.exitCode = code ?? 1;
    clearInterval(timer);
    client.close();
    process.stdin.destroy();
  });
  for (const signal of ['SIGINT', 'SIGTERM'] as const) process.on(signal, () => child.kill(signal));
}
