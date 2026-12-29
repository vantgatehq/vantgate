#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { copyFileSync, existsSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { parseArgs } from 'node:util';
// Loaded at the start: what the proxy needs. A module that one command needs is loaded by that command, so a server starts sooner.
import { openAudit, readAudit, startedServers, verifyAudit } from './audit.ts';
import { openBugStore, scrubMessage } from './bugs.ts';
import { readShareConfig, shareBugs, writeShareConfig } from './bugshare.ts';
import { loaderSigns, localCode } from './localcode.ts';
import { audit, byHand, clientServers, fetchedCode, guide, isToml, unpinnedPackage, wrapConfig, wrapToml } from './configs.ts';
import { startClassifier } from './classifier.ts';
import { parseStrict } from './json.ts';
import { LineReader } from './lines.ts';
import type { Receipt } from './receipt.ts';
import { learningNotice } from './learn.ts';
import { replaceFile } from './lock.ts';
import { markWarned } from './warned.ts';
import { currentPack, installedPackFile, isNewer, verifyPack } from './pack.ts';
import { listSessions, openChanges, openToOthers, planRollback, rollback } from './changes.ts';
import type { Approvals } from './approve.ts';
import { warmUp } from './detect.ts';
import { crashReport, feedbackUrl, isMistake, linkNote, openCrashNotes } from './feedback.ts';
import { createGate, NoRecordError, type Out, warmUpCalls } from './gate.ts';
import { addressProblem, checkServerUrl, createHttpUpstream, pinnedFetch } from './http.ts';
import { givenFolders } from './inside.ts';
import { netFetch } from './netproxy.ts';
import { checkedStart, checkPackages, cutOff, leftOut } from './packages.ts';
import { elsewhere, homeDir, protectPaths } from './paths.ts';
import { openAddressMemory, openKeyMemory, openPrivateMemory, OwnFileError } from './private.ts';
import { plantDecoys } from './decoy.ts';
import { fromProject, openAnswers, openAsked, packageFacts, waitFor } from './listed.ts';
import { hasCommand, namedBy, ownCode, startedWith } from './inrun.ts';
import { changedSettings, keepUsed, short } from './used.ts';
import { openPins, otherServersTools, printable, TOOL_TEXT } from './pins.ts';
import { loadPolicy, noPolicy, parsePolicy } from './policy.ts';
import { oldWithoutSecrets } from './hidden.ts';
import { hiddenArguments, type Launch } from './sandbox.ts';
import { batchHint, childEnv, closeStateDir, CMD, followLinks, launch, loadSecrets, locationProblems, makeStateDir, privateHomeOf, proxyHint, realPath, resolveSetup, setStopped, stopTree } from './setup.ts';

const USAGE = `usage:
  vantgate setup [--write] [--undo] [--days <n>]   (puts the servers of your Claude, Cursor, Gemini, Windsurf, VS Code, GitHub Copilot, Cline and Codex configs behind vantgate; without --write it only shows what it would do)
  vantgate [--policy <file>] [--dir <state dir>] [--unattended] -- <server command> [args...]
  vantgate [--policy <file>] [--dir <state dir>] [--unattended] --url <https url of a remote MCP server>
  vantgate doctor [--all | --sandbox] [--policy <file>] [--dir <state dir>] [-- <server command> [args...]]   (without a server: checks every server that setup put behind vantgate and says in short what it comes to; --all shows each check, --sandbox tries which servers can be shut off from your files and prints the lines for it)
  vantgate activity [--days <n>] [--all] [--lang <code>] [--dir <state dir>]   (what was stopped lately, why, and what to do when that was wrong; in a terminal also in ko, ja, zh-Hans, es or pt-BR)
  vantgate stop | resume [--dir <state dir>]    (stops every tool call of every server at once, until you resume)
  vantgate pins [[--accept <tool> | --accept-all] [--dir <state dir>] -- <server command>]   (tools held back because they changed, were added, or copy another server's tool; without a server it lists those of every server)
  vantgate audit [--user] [--sarif | --badge] [<project folder>]   (checks the MCP servers in client config files, what a project runs by itself, and skills and rule files for hidden instructions)
  vantgate learn --start [--days <n>] | --stop   (learning mode: unlisted tools are allowed and logged for n days, 7 by default)
  vantgate learn [--days <n>] [--write]          (suggests policy entries from the tools used in the last n days)
  vantgate ui [--dir <state dir>] [--port <n>] [--no-open]   (a local page to switch protections on and off)
experimental (these may change before 1.0):
  vantgate login --url <https url> [--scope "<names>"] [--client-id <id>] [--port <n>] [--localhost] [--no-open] [--plain-file]   (logs in to a remote server in your browser; the token stays with vantgate; a client secret is read from VANTGATE_CLIENT_SECRET)
  vantgate logout --url <https url>
  vantgate init [--preset <name>] [--policy <file>] [--dir <state dir>]   (presets: filesystem, memory, sequential-thinking; --preset goes away in 0.9.0)
  vantgate feedback [--bug | --false-positive | --feature] [--no-open]   (opens a GitHub form with the version filled in; nothing is sent until you submit it)
  vantgate bug-report [--dir <state dir>] [-- <server command> [args...]]
  vantgate bugs [--dir <state dir>]
  vantgate bugs share on --endpoint <https url> | off   (opt-in: send recorded bugs to the collector; share and send go away in 0.9.0)
  vantgate bugs send [--dir <state dir>]
  vantgate hook   (a PreToolUse hook for the shell of Claude Code and Codex: refuses installs of package names that do not exist)
  vantgate probe --url <url>   (checks a remote MCP server from outside and prints a one-page report in Markdown; goes away in 0.9.0)
  vantgate report [--days <n>] [--lang ko] [--dir <state dir>]   (the audit log as evidence in Markdown, by OWASP Agentic Top 10 risk; 30 days unless given; --lang ko writes it in Korean)
  vantgate mcp [--dir <state dir>]   (an MCP server with three read-only tools: check your configs, recent activity, what setup would change)
  vantgate explain <tool> ['<arguments as JSON>'] [--policy <file>]   (what your policy would do with this call, and why; nothing is run)
  vantgate verify-log [--sign | --against <receipt>] [--dir <state dir>]   (--sign prints a signed receipt to keep elsewhere; --against checks the log with it)
  vantgate export-log [--dir <state dir>]       (the audit log as OpenTelemetry (OTLP/JSON) logs, on stdout)
  vantgate wrap <config file> [--write]        (puts every server in the file behind vantgate)
  vantgate pack [status] | install <file or https url> | update   (signed presets and detection rules; goes away in 0.9.0)
  vantgate changes [<session>]                   (files that tools with "backup: true" changed, per session)
  vantgate rollback [<session>] [--write]        (puts those files back; the latest session by default)`;

function fail(error: unknown, wrongArguments = false): never {
  if (isMistake(error)) crashed(error, 'caught');
  const message = error instanceof Error ? error.message : error;
  // stdout carries protocol messages only; everything for humans goes to stderr.
  // Only the reason: the list of commands after it would hide it in a client's log.
  console.error(`vantgate: ${message}${wrongArguments ? '\nRun "vantgate --help" for the commands.' : ''}`);
  process.exit(2);
}

const pkgRoot = join(import.meta.dirname, '..');
// The latest signed pack, attached to every GitHub release.
const PACK_URL = 'https://github.com/vantgatehq/vantgate/releases/latest/download/vantgate-pack.json';
/** Bytes that may wait for a server that does not read, beside one whole message. */
const MAX_UNREAD = 16 * 1024 * 1024;
const argv = process.argv.slice(2);
if (argv[0] === '--version' || argv[0] === '-v') {
  process.stdout.write(JSON.parse(readFileSync(join(pkgRoot, 'package.json'), 'utf8')).version + '\n');
  process.exit(0);
}
// After "--" it belongs to the server.
if (argv[0] === '-h' || argv.length === 0 || (argv.includes('--') ? argv.slice(0, argv.indexOf('--')) : argv).includes('--help')) {
  process.stdout.write(USAGE + '\n');
  process.exit(argv.length === 0 ? 2 : 0);
}
const version: string = JSON.parse(readFileSync(join(pkgRoot, 'package.json'), 'utf8')).version;
if (argv[0] === 'feedback') {
  const kind = (['bug', 'false-positive', 'feature'] as const).find((k) => argv.includes(`--${k}`)) ?? 'feedback';
  const url = feedbackUrl(version, kind);
  process.stdout.write(`Tell us what works, what does not and what is missing (a GitHub account is needed; nothing is sent until you submit the form):\n${url}\n`);
  if (!argv.includes('--no-open')) {
    const [cmd, args] = process.platform === 'win32' ? [CMD(), ['/c', 'start', '""', `"${url}"`]] : [process.platform === 'darwin' ? 'open' : 'xdg-open', [url]];
    try {
      spawn(cmd, args as string[], { stdio: 'ignore', detached: true, windowsVerbatimArguments: true }).on('error', () => {}).unref();
    } catch {
      // No browser to open: the address is printed anyway.
    }
  }
  process.exit(0);
}
const sub = ['hook', 'probe', 'doctor', 'verify-log', 'init', 'bug-report', 'bugs', 'audit', 'wrap', 'ui', 'learn', 'changes', 'rollback', 'pack', 'export-log', 'pins', 'login', 'logout', 'setup', 'activity', 'report', 'stop', 'resume', 'explain', 'mcp'].includes(argv[0]!) ? argv.shift() : undefined;
/** Values that must never be in a note; the proxy adds the user's secrets. */
const masked: string[] = [];
const crashNote = openCrashNotes(version, masked);
// What no code expected, in any command. The proxy puts its own in place once it runs.
let crashed = (error: unknown, where: string): void => {
  console.error(error); // as Node prints it; this terminal is the user's own
  const note = crashNote(error, `${sub ?? 'start'}.${where}`);
  if (note) console.error(`\nvantgate: this is an error in vantgate itself. ${note}`);
  process.exit(1);
};
process.on('uncaughtException', (e) => crashed(e, 'uncaughtException'));
process.on('unhandledRejection', (e) => crashed(e, 'unhandledRejection'));
// The reader left early (`vantgate audit | head`): the rest goes unsaid, but the work and the exit code stay what they are. Not for the hook and the
// servers, whose reader waits for an answer: those must not end as if they had given it.
if (sub !== undefined && sub !== 'hook' && sub !== 'mcp')
  for (const s of [process.stdout, process.stderr])
    s.on('error', (e: NodeJS.ErrnoException) => {
      if (e.code !== 'EPIPE') crashed(e, 'output');
    });
let args;
try {
  args = parseArgs({ args: argv, options: { policy: { type: 'string' }, sandbox: { type: 'boolean' }, dir: { type: 'string' }, endpoint: { type: 'string' }, preset: { type: 'string' }, url: { type: 'string' }, scope: { type: 'string' }, user: { type: 'boolean' }, sarif: { type: 'boolean' }, badge: { type: 'boolean' }, sign: { type: 'boolean' }, against: { type: 'string' }, write: { type: 'boolean' }, undo: { type: 'boolean' }, port: { type: 'string' }, 'no-open': { type: 'boolean' }, 'plain-file': { type: 'boolean' }, localhost: { type: 'boolean' }, lang: { type: 'string' }, start: { type: 'boolean' }, stop: { type: 'boolean' }, days: { type: 'string' }, all: { type: 'boolean' }, accept: { type: 'string' }, 'accept-all': { type: 'boolean' }, unattended: { type: 'boolean' }, 'client-id': { type: 'string' } }, allowPositionals: true });
} catch (e) {
  fail((e as Error).message, true);
}
/** --days, or `usual` without it. */
const daysAsked = (usual: number, most: number): number => {
  const days = args.values.days === undefined ? usual : Number(args.values.days);
  if (!Number.isInteger(days) || days < 1 || days > most) fail(`--days must be a whole number from 1 to ${most}`);
  return days;
};
if (sub === 'hook') {
  // It has its own, which do not let the command go on.
  for (const e of ['uncaughtException', 'unhandledRejection']) process.removeAllListeners(e);
  await (await import('./hookcmd.ts')).hookCommand();
}
if (sub === 'probe') {
  // A remote server checked from outside; needs no policy or state folder.
  const url = args.values.url ?? args.positionals[0];
  if (!url) fail('usage: vantgate probe --url <https url of an MCP server>');
  const { probe } = await import('./probe.ts');
  const report = await probe(url);
  process.stdout.write(report.markdown);
  process.exit(report.failed ? 1 : 0);
}
if (sub === 'mcp') {
  const { serveSelf } = await import('./selfserver.ts');
  await serveSelf(process.argv[1]!, (['dir', 'policy'] as const).flatMap((k) => (args.values[k] === undefined ? [] : [`--${k}=${args.values[k]}`])), version);
  process.exit(0);
}
const setup = resolveSetup(args.values, args.positionals);
/** Where the client starts it: `node server.js` is a file of that folder. */
const at = (w: { cwd?: string; url?: string; inner: string[]; env?: Record<string, string> }, here: string) => {
  process.chdir(here);
  try {
    if (w.cwd && !elsewhere(w.cwd)) process.chdir(w.cwd);
  } catch {
    // the project is gone: started from here, as before
  }
  return { ...resolveSetup({ policy: setup.policyFile, dir: setup.dir, url: w.url }, w.inner), given: w.env };
};
/** The server as one types it after `vantgate pins`, copied as it is only when it needs no quotes and holds no secret. */
const typed = (w: { name: string; url?: string; inner: string[] }, one: { server: string }) => {
  const words = [w.url ? '--url' : '--', ...one.server.split(' ')];
  return words.every((a) => /^[\w@./:=,+-]+$/.test(a)) && one.server === (w.url ?? w.inner.join(' ')) ? words.join(' ') : `-- <the command of ${w.name}>`;
};
/** Commands that write nothing in the state folder. Every other one is taken to write: a new command is safe until it is named here. */
function readsOnly(name: string, { write, sign, start, stop, accept, 'accept-all': all }: { write?: boolean; sign?: boolean; start?: boolean; stop?: boolean; accept?: string; 'accept-all'?: boolean }, action = 'status'): boolean {
  if (['audit', 'explain', 'activity', 'report', 'export-log', 'changes', 'wrap'].includes(name)) return true;
  if (name === 'setup' || name === 'rollback') return !write;
  if (name === 'learn') return !write && !start && !stop;
  if (name === 'verify-log') return !sign;
  if (name === 'pins') return accept === undefined && !all;
  return name === 'pack' && action === 'status';
}
// Only an option in the client's config: an environment variable or a policy setting a shell can set along with the change.
const unattended = args.values.unattended === true;
if (sub !== 'doctor') {
  try {
    closeStateDir(setup.dir, sub === undefined ? 'serve' : readsOnly(sub, args.values, args.positionals[0]) ? 'read' : [setup.dir, dirname(setup.policyFile)]);
  } catch (e) {
    fail(e);
  }
}

if (sub === 'init') {
  // A starting policy in the state folder; an existing one is never overwritten.
  makeStateDir(setup.dir);
  if (existsSync(setup.policyFile)) {
    process.stdout.write(`${setup.policyFile} already exists; left as it is\n`);
  } else {
    // A preset is a policy the maintainers tested against a real server, taken only from a pack whose signature checks out.
    const preset = args.values.preset;
    let pack: ReturnType<typeof currentPack> | undefined;
    if (preset !== undefined) {
      try {
        pack = currentPack(pkgRoot, setup.dir);
      } catch (e) {
        fail(e);
      }
      if (!Object.hasOwn(pack.presets, preset)) fail(`unknown preset "${preset}"; available: ${Object.keys(pack.presets).join(', ')}`);
      writeFileSync(setup.policyFile, pack.presets[preset]!, { mode: 0o600 });
    } else copyFileSync(join(pkgRoot, 'vantgate.example.yaml'), setup.policyFile);
    process.stdout.write(`created ${setup.policyFile}${preset ? ` from the ${preset} preset (signed pack ${pack!.version})` : ''}\nedit it, then check with: vantgate doctor -- <server command>\ntell us what works and what is missing: vantgate feedback\n`);
  }
} else if (sub === 'bugs' && args.positionals[0] === 'share') {
  const on = args.positionals[1];
  if (on !== 'on' && on !== 'off') fail('bugs share takes "on" or "off"');
  makeStateDir(setup.dir);
  try {
    const c = writeShareConfig(setup.dir, on === 'on', args.values.endpoint);
    process.stdout.write(
      c.enabled
        ? `bug sharing is on: recorded bugs (scrubbed type, message, stack, versions, counts) go to ${c.endpoint}\nsee them first with: vantgate bugs\n`
        : 'bug sharing is off\n',
    );
  } catch (e) {
    fail(e);
  }
} else if (sub === 'bugs' && args.positionals[0] === 'send') {
  const config = readShareConfig(setup.dir);
  if (!config?.enabled) fail('bug sharing is off; turn it on with: vantgate bugs share on --endpoint <url>');
  if (!existsSync(join(setup.dir, 'bugs.sqlite'))) process.stdout.write('no bugs recorded\n');
  else {
    const store = openBugStore(setup.dir, version);
    const n = await shareBugs(store, config);
    store.close();
    process.stdout.write(`sent ${n} bug record(s)\n`);
  }
} else if (sub === 'bugs') {
  // Read-only listing of what the proxy recorded about its own failures.
  if (!existsSync(join(setup.dir, 'bugs.sqlite'))) process.stdout.write('no bugs recorded\n');
  else {
    const store = openBugStore(setup.dir, version);
    const rows = store.list(50);
    store.close();
    if (!rows.length) process.stdout.write('no bugs recorded\n');
    for (const b of rows)
      process.stdout.write(`${b.fingerprint}  x${b.count}  v${b.version}  ${b.last_seen}  ${b.where_}  ${b.kind}: ${b.message}\n`);
    if (rows[0]) process.stdout.write(`\nThe first line is the latest. ${linkNote(crashReport(rows[0]))}\n`);
  }
} else if (sub === 'bug-report') {
  const { bugReport } = await import('./report.ts');
  process.stdout.write(await bugReport(setup, version));
  process.stderr.write('\nCopy the text above into a new issue: https://github.com/vantgatehq/vantgate/issues/new/choose\n');
} else if (sub === 'setup') {
  const days = daysAsked(7, 90);
  try {
    const { onboard } = await import('./onboard.ts');
    const r = onboard(setup, { write: Boolean(args.values.write), undo: Boolean(args.values.undo), days });
    if (r.changed) openAudit(setup.auditFile)(r.event!);
    const { isTerminal } = await import('./term.ts');
    // A script, or the AI through `vantgate mcp`, reads the lines as they always were.
    process.stdout.write(isTerminal() && !args.values.all ? (await import('./summary.ts')).setupView(r.facts, homeDir()) : r.lines.join('\n') + '\n');
    if (r.failed) process.exitCode = 1;
  } catch (e) {
    if (isMistake(e)) crashed(e, 'caught');
    console.error(`vantgate: ${(e as Error).message}`);
    process.exitCode = 1;
  }
} else if (sub === 'login' || sub === 'logout') {
  const url = setup.url;
  if (!url) fail(`${sub} needs --url <https url of a remote MCP server>`);
  const { login, logout, openLoginPage } = await import('./oauth.ts');
  try {
    const server = existsSync(setup.policyFile) ? loadPolicy(setup.policyFile).server : undefined;
    const allowPrivate = server?.allowPrivateNetwork ?? false;
    const bad = checkServerUrl(url) ?? (await addressProblem(url, allowPrivate));
    if (bad) throw new Error(`--url: ${bad}`);
    makeStateDir(setup.dir);
    if (sub === 'logout') {
      const cancelled = await logout(setup.loginFile, url, pinnedFetch(allowPrivate));
      process.stdout.write(cancelled ? 'logged out here and at the login server\n' : 'logged out here; the login server did not confirm cancelling it, so also remove Vantgate in your account there\n');
    } else {
      if (server?.bearer) throw new Error('the policy sets server.bearer, which is used instead of a login; remove it first');
      const port = args.values.port === undefined ? 0 : Number(args.values.port);
      if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('--port must be a port number');
      const scopes = args.values.scope?.split(/\s+/).filter(Boolean);
      if (scopes && !scopes.length) throw new Error('--scope needs the names of the permissions to ask for, with spaces between them');
      const done = await login({
        url, file: setup.loginFile, fetch: pinnedFetch(allowPrivate), checkAddress: (u) => addressProblem(u, allowPrivate), scopes, clientId: args.values['client-id'], clientSecret: process.env.VANTGATE_CLIENT_SECRET || undefined, port, localhost: args.values.localhost, plainFile: args.values['plain-file'],
        say: (t) => console.error(`vantgate: ${t}`),
        open: (page) => {
          console.error(`vantgate: open this page to continue: ${page}`);
          if (!args.values['no-open']) openLoginPage(page);
        },
      });
      process.stdout.write(`logged in to ${new URL(url).host} through ${done.issuer}\nstart it with: vantgate --url ${url}\n`);
    }
  } catch (e) {
    if (isMistake(e)) crashed(e, 'caught');
    console.error(`vantgate: ${(e as Error).message}`);
    process.exitCode = 1;
  }
} else if (sub === 'doctor') {
  const { doctor, otherOnPath } = await import('./doctor.ts');
  const { doctorView, isTerminal } = await import('./term.ts');
  if (args.values.sandbox) {
    const { sandboxHelp } = await import('./shutin.ts');
    const here = process.cwd();
    const servers = setup.command || setup.url ? [{ name: 'this server', setup }] : clientServers(homeDir(), process.platform, process.env).behind.map((w) => ({ name: w.name, setup: at(w, here) }));
    process.chdir(here);
    if (!servers.length) fail('no server behind vantgate was found in your client configs; run "vantgate setup", or add "-- <server command>" to look at one server');
    const bar = process.stderr.isTTY ? (text: string) => void process.stderr.write(`\r\x1b[K${text.slice(0, (process.stderr.columns || 80) - 1)}`) : () => {};
    try {
      process.exit(await sandboxHelp(setup, servers, (line) => void process.stdout.write(`${line}\n`), bar));
    } catch (e) {
      fail(e);
    }
  }
  // In a terminal the same lines are aligned and coloured; piped output is unchanged.
  // Without a server command it says in short what it comes to; --all shows each check.
  const brief = isTerminal() && !args.values.all && !setup.command && !setup.url ? (await import('./summary.ts')).doctorSummary() : undefined;
  const view = isTerminal() && !brief ? doctorView() : undefined;
  const out = (line: string) => (brief ? brief.line(line) : view ? view.line(line) : void process.stdout.write(`${line}\n`));
  const other = otherOnPath(version);
  if (other) out(`[warn] your client configs start vantgate from PATH, which is release ${other}; this is ${version}. Update it with: npm install -g vantgate@latest`);
  let code = await doctor(setup, out);
  if (!setup.command && !setup.url) {
    // Without a server it goes on to every server that setup put behind vantgate.
    const { behind, outside, gone } = clientServers(homeDir(), process.platform, process.env);
    const started = brief && startedServers(readAudit(setup.auditFile));
    if (!behind.length) out('[info] no server behind vantgate was found in your client configs; run "vantgate setup", or add "-- <server command>" to check one server');
    const here = process.cwd();
    for (const file of gone) out(`[FAIL] your client configs start ${file}, which is not there, so those servers do not start; run: vantgate setup --write`);
    if (gone.length) code = 1;
    try {
      const mine = behind.map((w) => resolveSetup({}, w.inner).program);
      for (const name of Object.keys(loadPolicy(setup.policyFile).server.sandboxes)) if (!mine.includes(name)) out(`[warn] server.sandboxes in the policy names ${name}, and none of your servers is called that, so this line does nothing`);
    } catch {
      // doctor said what is wrong with the policy
    }
    for (const [i, w] of behind.entries()) {
      out('');
      out(`${w.name} (${w.file})`);
      const one = at(w, here);
      brief?.server({ name: w.name, pins: `vantgate pins ${typed(w, one)}`, started: started!.has(one.server) });
      if (brief && process.stderr.isTTY) process.stderr.write(`\r\x1b[KStarting ${i + 1} of ${behind.length} servers to check it...`);
      code = Math.max(code, await doctor(one, out, true));
    }
    if (brief && process.stderr.isTTY) process.stderr.write('\r\x1b[K');
    if (brief) {
      let learnUntil: number | undefined;
      try {
        const p = loadPolicy(setup.policyFile);
        if (p.default === 'deny' && (p.learnUntil ?? 0) > Date.now()) learnUntil = p.learnUntil;
      } catch {
        // doctor said it
      }
      process.stdout.write(brief.end(outside.map((o) => o.name), learnUntil));
      process.exit(code);
    }
    // What was not looked at is said, not passed over as fine.
    out('');
    out('What this covers');
    for (const o of outside) out(`[warn] ${o.name} (${o.file}) is not behind vantgate: its calls are not checked or logged; "vantgate setup" shows why`);
    out(`[info] ${behind.length} ${behind.length === 1 ? 'server is' : 'servers are'} behind vantgate and ${behind.length === 1 ? 'was' : 'were each'} started once above; ${outside.length} ${outside.length === 1 ? 'is' : 'are'} not`);
    out("[info] not looked at: project config files (run \"vantgate audit\" in the project), servers added to a client after this check, and what a client does without MCP, such as its own shell, file and web tools");
  }
  view?.end();
  process.exitCode = code;
} else if (sub === 'export-log') {
  const log = readAudit(setup.auditFile);
  if (!log) fail(`no audit log at ${setup.auditFile}`);
  const { toOtlp } = await import('./otlp.ts');
  process.stdout.write(JSON.stringify(toOtlp(log, version)) + '\n');
} else if (sub === 'pins') {
  const { SKILL_TEXT } = await import('./skills.ts');
  const list = (pins: ReturnType<typeof openPins>, server: string) => {
    const held = pins.pending();
    if (!held.size) process.stdout.write('nothing is held back\n');
    for (const [n, kind] of held) {
      process.stdout.write(`${printable(n)}  ${kind === 'changed' ? 'definition changed after it was approved' : kind === 'copied' ? 'copies one another server already offers' : n.startsWith(SKILL_TEXT) || n.startsWith(TOOL_TEXT) ? 'flagged' : 'added after the list was approved'}\n`);
      for (const l of pins.changes(n)) process.stdout.write(`    ${l}\n`);
    }
    if (held.size) process.stdout.write(`read the change, or the tool or skill in the server, first, then approve it with: vantgate pins --accept "<name>" ${server}  (--accept-all approves every one listed but flagged tools)\n`);
  };
  if (!setup.command && !setup.url) {
    if (args.values.accept !== undefined || args.values['accept-all']) fail('say which server: vantgate pins --accept "<name>" -- <server command>. "vantgate pins" alone lists what is held back, with the command to copy');
    // Without a server: every one that setup put behind vantgate.
    const { behind } = clientServers(homeDir(), process.platform, process.env);
    if (!behind.length) fail('no server behind vantgate was found in your client configs; add "-- <server command>" to look at one server');
    const here = process.cwd();
    for (const w of behind) {
      const one = at(w, here);
      process.stdout.write(`${printable(w.name)} (${w.file})\n`);
      if (existsSync(one.pinsFile)) list(openPins(one.pinsFile, one.server, { readOnly: true, program: one.program }), typed(w, one));
      else process.stdout.write('not used through vantgate yet\n');
    }
    process.exit(0);
  }
  if (!existsSync(setup.pinsFile)) fail('no pins for this server yet; run it through vantgate first (give the same command after --)');
  const pins = openPins(setup.pinsFile, setup.server, { program: setup.program });
  const names = args.values['accept-all'] ? [...pins.pending().keys()].filter((n) => !n.startsWith(TOOL_TEXT)) : args.values.accept !== undefined ? [args.values.accept] : [];
  if (names.length) {
    for (const name of names) {
      const lines = pins.changes(name); // the definition may be another one than the user read a minute ago
      if (!pins.accept(name)) fail(name.startsWith(TOOL_TEXT) ? `"${name}" is not held back with that text. Run vantgate pins again, read it, and copy the whole name with the # and the number after it` : `"${name}" is not held back`);
      openAudit(setup.auditFile)({ event: 'policy-change', via: 'pins', tool: name, change: 'accepted' });
      process.stdout.write(`accepted the current definition of ${name}; restart the client to see it\n${name.startsWith(TOOL_TEXT) ? '' : lines.map((l) => `    ${l}\n`).join('')}`);
    }
  } else {
    list(pins, '-- <server command>');
  }
} else if (sub === 'verify-log') {
  const { fingerprint, readReceipt, receiptText, signReceipt } = await import('./receipt.ts');
  let receipt: Receipt | undefined;
  if (args.values.against !== undefined) {
    try {
      receipt = readReceipt(receiptText(readFileSync(args.values.against)));
    } catch (e) {
      fail(`${args.values.against}: ${(e as Error).message}`);
    }
  }
  const check = verifyAudit(setup.auditFile, receipt?.last);
  if (args.values.sign && check.ok) {
    if (!check.last) fail('the log is empty, so there is nothing to sign');
    const made = signReceipt(join(setup.dir, 'log-key.json'), check.lines, check.last);
    process.stdout.write(JSON.stringify(made, null, 2) + '\n');
    process.stderr.write(`Keep this outside this computer. Later: vantgate verify-log --against <file>\nsigned with key ${fingerprint(made.key)}\n`);
    process.exit(0);
  }
  if (check.ok && receipt) {
    process.stdout.write(
      check.found
        ? `ok: nothing recorded up to ${receipt.at} was changed since the receipt (${check.lines} lines now, ${receipt.lines} then; key ${fingerprint(receipt.key)})\n`
        : `BROKEN: the log does not hold the line this receipt ends with. It was rewritten or replaced after ${receipt.at}, that part was moved away, or the receipt is from another log\n`,
    );
    process.exit(check.found ? 0 : 1);
  }
  process.stdout.write(
    check.ok
      ? `ok: ${setup.auditFile} has ${check.lines} lines and the hash chain is intact${check.missing ? ` (the ${check.missing} oldest file(s) were moved or deleted)` : ''}\n`
      : `BROKEN: ${check.file ?? setup.auditFile}${check.brokenAt ? ` line ${check.brokenAt}` : ''}: ${check.reason}\n`,
  );
  if (check.twin) process.stdout.write(`note: this line and the one before it were written as if at the same moment. Vantgate 0.1.13 to 0.1.16 could do that by itself with several servers at work, but a line put in by hand looks the same: read both lines. What to do: ${guide('files-in-the-state-folder')}\n`);
  if (check.unfinished) process.stdout.write(`note: the last ${check.unfinished} bytes of the file are not part of the log: a line that was not written to its end\n`);
  if (check.clockBack) process.stdout.write(`note: the clock of this computer was set back ${check.clockBack.times} time(s), first from ${check.clockBack.before} to ${check.clockBack.ts}; the order of the lines is right, their times may not be\n`);
  process.exitCode = check.ok ? 0 : 1;
} else if (sub === 'audit') {
  const { toBadge, toSarif } = await import('./sarif.ts');
  const { auditAutoRuns, projectFolders } = await import('./autorun.ts');
  const { auditSkills } = await import('./skills.ts');
  const { plain, plainPath } = await import('./names.ts');
  const root = resolve(args.positionals[0] ?? process.cwd());
  const { files, findings } = audit(root, args.values.user ? { home: homeDir(), platform: process.platform, env: process.env } : undefined);
  // Folders below the project with files of their own, such as the packages of a monorepo. A home folder is not a project.
  const below = root === resolve(homeDir()) || !existsSync(root) ? { folders: [root], partial: false } : projectFolders(root);
  for (const dir of below.folders.slice(1)) {
    const own = audit(dir);
    files.push(...own.files);
    findings.push(...own.findings);
  }
  if (below.partial) findings.push({ file: below.folders.at(-1)!, level: 'warn', text: 'the project has too many folders; files of their own in the rest were not looked for' });
  const configs = files.length;
  // The files an AI client takes instructions from: skills, agents, commands, rules.
  const roots = [...below.folders.map((f) => [f, root] as const), ...(args.values.user && resolve(homeDir()) !== root ? [[homeDir(), homeDir()] as const] : [])];
  const skills = roots.map((r) => auditSkills(...r));
  for (const s of skills) {
    findings.push(...s.findings);
    files.push(...new Set(s.findings.map((f) => f.file)));
  }
  // What the project starts by itself: hooks, tasks and dev containers.
  for (const own of roots.map((r) => auditAutoRuns(...r))) {
    findings.push(...own.findings);
    files.push(...own.files);
  }
  // A skill below the project can also belong to a folder that was looked at.
  const said = new Set<string>();
  findings.splice(0, findings.length, ...findings.filter((f) => !said.has(JSON.stringify(f)) && said.add(JSON.stringify(f))));
  const checked = new Set(skills.flatMap((s) => s.files)).size;
  if (args.values.badge) {
    process.stdout.write(JSON.stringify(toBadge(findings)) + '\n');
    process.exit(0);
  }
  if (args.values.sarif) {
    process.stdout.write(JSON.stringify(toSarif(findings, root, version), null, 2) + '\n');
    process.exit(findings.some((f) => f.level === 'fail') ? 1 : 0);
  }
  const MARK = { fail: '[FAIL]', warn: '[warn]', info: '[info]' } as const;
  if (!configs) process.stdout.write(`no MCP client config files found in ${root}${args.values.user ? ' or in your user folder' : ' (add --user to also check your own client configs)'}\n`);
  for (const file of new Set(files)) {
    process.stdout.write(`${plainPath(file.startsWith(root) ? relative(root, file) : file)}\n`);
    if (!findings.some((x) => x.file === file)) process.stdout.write('  [info] no MCP servers defined\n');
    for (const f of findings.filter((x) => x.file === file)) process.stdout.write(`  ${MARK[f.level]} ${f.server === undefined ? '' : `server "${plain(f.server)}": `}${f.line ? `line ${f.line}: ` : ''}${f.text}\n`);
  }
  if (checked) process.stdout.write(`${checked} skill, agent and rule file(s) checked, ${new Set(skills.flatMap((s) => s.findings.map((f) => f.file))).size} with findings\n`);
  process.exitCode = findings.some((f) => f.level !== 'info') ? 1 : 0;
} else if (sub === 'wrap') {
  const file = args.positionals[0];
  if (!file) fail('wrap needs the config file to change, such as .mcp.json');
  if (byHand(file)) fail(`vantgate does not change this file; see ${guide('codex-and-grok')} to put a server behind it by hand`);
  const { readText, replaceConfig } = await import('./onboard.ts');
  let before: string;
  let result: ReturnType<typeof wrapConfig>;
  try {
    before = readText(file);
    result = (isToml(file) ? wrapToml : wrapConfig)(before, process.platform);
  } catch (e) {
    fail(`${file}: ${(e as Error).message}`);
  }
  for (const s of result.skipped) process.stderr.write(`left as it is: server "${s.name}" ${s.reason}\n`);
  if (!result.wrapped.length) process.stderr.write('nothing to wrap: every server is already behind vantgate or was left as it is\n');
  else if (!args.values.write) {
    process.stdout.write(result.text);
    process.stderr.write(`would wrap: ${result.wrapped.join(', ')}. Nothing was changed; add --write to save it (the old file is kept as a backup).\n`);
  } else {
    let backup: string;
    try {
      backup = replaceConfig(file, before, result.text, '');
    } catch (e) {
      fail(`${file} was not changed: ${(e as Error).message}`);
    }
    process.stderr.write(`wrapped: ${result.wrapped.join(', ')}. The old file is in ${backup}.\nNext: create a policy with "vantgate init" if you have none, and check each server with "vantgate doctor -- <its command>".\n`);
  }
} else if (sub === 'pack') {
  const [action, source] = args.positionals;
  try {
    if (action === 'status' || action === undefined) {
      const p = currentPack(pkgRoot, setup.dir);
      process.stdout.write(`pack ${p.version} (signed by key ${p.key}): presets ${Object.keys(p.presets).join(', ')}; ${p.rules.length} extra detection rules\n`);
    } else if (action === 'install' || action === 'update') {
      const from = action === 'update' ? PACK_URL : source;
      if (!from) fail('pack install needs a file or an https URL');
      let text: string;
      if (/^https:\/\//.test(from)) {
        const res = await netFetch(from, { signal: AbortSignal.timeout(30_000) });
        if (!res.ok) fail(`could not download the pack (HTTP ${res.status})`);
        text = await res.text();
      } else if (/^[a-z]+:/i.test(from) && !/^[a-z]:[\\/]/i.test(from)) fail('only https URLs and local files are accepted');
      else text = readFileSync(from, 'utf8');
      const pack = verifyPack(text);
      const now = currentPack(pkgRoot, setup.dir);
      if (!isNewer(pack.version, now.version)) process.stdout.write(`pack ${pack.version} is not newer than the one in use (${now.version}); nothing changed\n`);
      else {
        makeStateDir(setup.dir);
        writeFileSync(installedPackFile(setup.dir), text, { mode: 0o600 });
        openAudit(setup.auditFile)({ event: 'pack', version: pack.version, key: pack.key });
        process.stdout.write(`installed pack ${pack.version}: presets ${Object.keys(pack.presets).join(', ')}; ${pack.rules.length} extra detection rules. Restart your MCP client to use the new rules.\n`);
      }
    } else fail(`unknown pack command "${action}"`);
  } catch (e) {
    fail(e);
  }
} else if (sub === 'changes' || sub === 'rollback') {
  const broken: string[] = [];
  const sessions = listSessions(setup.dir, (s) => broken.push(s));
  for (const s of broken) process.stderr.write(`note: the list of session ${s} cannot be read; its copies are in ${join(setup.dir, 'changes', s)}\n`);
  const wanted = args.positionals[0];
  const m = wanted ? sessions.find((s) => s.session === wanted || s.session.startsWith(wanted)) : sessions[0];
  if (sub === 'changes' && !wanted) {
    if (!sessions.length) process.stdout.write('No file changes recorded. Give a tool `backup: true` in the policy to record them.\n');
    for (const s of sessions) process.stdout.write(`${s.session}  ${s.entries.length} file(s)  ${oldWithoutSecrets(s.server)}${s.rolledBack ? `  (rolled back ${s.rolledBack})` : ''}\n`);
  } else if (sub === 'rollback' && !wanted && broken.length) fail('name the session to roll back; run "vantgate changes" to list them');
  else if (!m) fail(wanted ? `no recorded session "${wanted}"; run "vantgate changes" to list them` : 'no file changes recorded');
  else if (sub === 'changes') {
    for (const e of m.entries) process.stdout.write(`${e.at}  ${e.tool}  ${e.path}  (before: ${e.before})\n`);
  } else {
    if (m.rolledBack) process.stderr.write(`note: this session was already rolled back at ${m.rolledBack}\n`);
    // A list that another account can write would tell root what to write where.
    const open = args.values.write && process.getuid?.() === 0 ? openToOthers(setup.dir, m.session) : undefined;
    if (open) fail(`${open} belongs to another account or can be changed by another account, so root does not follow what is written there; run this as the account that the AI client runs as, without sudo`);
    const steps = args.values.write ? rollback(setup.dir, m) : planRollback(setup.dir, m);
    for (const s of steps) process.stdout.write(`${s.action.padEnd(13)} ${s.path}  (${s.why})\n`);
    const failed = steps.filter((s) => s.action === 'failed').length;
    if (failed) process.exitCode = 1;
    process.stderr.write(failed ? `${failed} file(s) of session ${m.session} could not be put back; the rest was. Run this again once they can be written.\n` : args.values.write ? `Rolled back session ${m.session}.\n` : `Nothing was changed. Add --write to roll back session ${m.session}.\n`);
    if (args.values.write) openAudit(setup.auditFile)({ event: 'rollback', session: m.session, files: steps.filter((s) => s.action !== 'skip' && s.action !== 'failed').length, failed: failed || undefined });
  }
} else if (sub === 'stop' || sub === 'resume') {
  setStopped(setup, sub === 'stop', 'command');
  process.stdout.write(
    sub === 'stop'
      ? `Stopped: every tool call through the vantgate settings in ${setup.dir} is blocked from now on, running servers included.\nThis cannot call back what a tool has already done, and does not cover servers that run without vantgate.\nTurn it back on with: vantgate resume\n`
      : `Tool calls through the vantgate settings in ${setup.dir} work again, under your policy.\nServers that are running ask you about this first; where nobody can be asked, restart them.\n`,
  );
} else if (sub === 'explain') {
  const { explain } = await import('./explain.ts');
  const { explainView, isTerminal } = await import('./term.ts');
  const [tool, json, ...rest] = args.positionals;
  if (!tool || rest.length) fail('explain takes a tool name and, if you like, its arguments as JSON in quotes');
  let given: unknown = {};
  try {
    if (json !== undefined) given = parseStrict(json);
  } catch {
    fail('the arguments are not valid JSON');
  }
  if (typeof given !== 'object' || given === null || Array.isArray(given)) fail('the arguments must be a JSON object, like \'{"path":"notes.txt"}\'');
  try {
    const policy = loadPolicy(setup.policyFile);
    const own = [setup.dir, setup.policyFile];
    const r = explain(policy, tool, given, { isProtected: protectPaths([...own, ...own.map(realPath)], setup.penv), realpath: followLinks, packRules: currentPack(pkgRoot, setup.dir).rules, isStopped: () => existsSync(setup.stopFile) });
    if (isTerminal()) process.stdout.write(explainView(r, tool, setup.policyFile));
    else process.stdout.write(`${r.verdict}: ${r.why}\n(policy: ${setup.policyFile}. Not covered: tools held back because they changed, and what happened earlier in a session.)\n`);
    process.exitCode = r.verdict === 'BLOCKED' ? 1 : 0;
  } catch (e) {
    fail(e);
  }
} else if (sub === 'activity') {
  const { activityText, summarize } = await import('./activity.ts');
  const { activityView, isTerminal, pickLang } = await import('./term.ts');
  const days = daysAsked(7, 365);
  const since = Date.now() - days * 864e5;
  const log = readAudit(setup.auditFile, since);
  if (!log && !existsSync(setup.auditFile)) {
    process.stdout.write(`Nothing recorded yet in ${setup.dir}. The log starts once a client runs a server through vantgate; "vantgate setup" puts your servers behind it.\n`);
    process.exit(0);
  }
  const check = verifyAudit(setup.auditFile);
  const problem = check.ok ? undefined : `The audit log was changed by something else (${check.reason}), so this may not be complete. See: vantgate verify-log`;
  if (isTerminal()) process.stdout.write(activityView(summarize(log, since), days, pickLang(setup.dir, sub === 'activity' ? args.values.lang : undefined), args.values.all, check.ok ? undefined : check.reason));
  else process.stdout.write(`${activityText(summarize(log, since), days)}${problem ? `\n${problem}\n` : ''}`);
} else if (sub === 'report') {
  const days = daysAsked(30, 3650);
  const { complianceReport } = await import('./evidence.ts');
  const lang = args.values.lang ?? 'en';
  if (lang !== 'en' && lang !== 'ko') fail('--lang must be en or ko');
  process.stdout.write(complianceReport(readAudit(setup.auditFile), verifyAudit(setup.auditFile), days, Date.now(), lang));
} else if (sub === 'learn') {
  const { setLearning, suggest, tooEarly } = await import('./learn.ts');
  const days = daysAsked(7, 90);
  if (!existsSync(setup.policyFile)) fail(noPolicy(setup.policyFile));
  const text = readFileSync(setup.policyFile, 'utf8');
  const save = (next: string, event: Record<string, unknown>) => {
    // shortcut: a change in the moment between this check and the write is lost; take a lock here and in ui.ts if that ever happens.
    if (readFileSync(setup.policyFile, 'utf8') !== text) throw new Error(`${setup.policyFile} was changed meanwhile, so nothing was saved; run this again`);
    replaceFile(realpathSync(setup.policyFile), next);
    openAudit(setup.auditFile)({ event: 'policy-change', via: 'learn', ...event });
  };
  try {
    if (args.values.start) {
      const until = new Date(Date.now() + days * 864e5);
      save(setLearning(text, until), { learning: 'start', until: until.toISOString() });
      const { isTerminal } = await import('./term.ts');
      if (isTerminal()) process.stdout.write(`${(await import('./summary.ts')).learnText(until)}\nEvery other protection stays on. Restart your AI apps and use them as usual.\nBefore it ends: vantgate learn shows what it would allow, and vantgate learn --write saves it.\n`);
      else process.stdout.write(`Learning mode is on until ${until.toISOString()}.\nTools your policy does not list are now allowed and logged; every other protection stays on.\nRestart your MCP client, use it as usual, then run "vantgate learn" to see the suggested policy.\n`);
    } else if (args.values.stop) {
      save(setLearning(text, undefined), { learning: 'stop' });
      process.stdout.write('Learning mode is off. Tools your policy does not list are blocked again.\n');
    } else {
      const since = Date.now() - days * 864e5;
      const log = readAudit(setup.auditFile, since - 864e5); // a day more, to see whether the first use is a day old
      const s = suggest(log, text, since);
      const out = (line = '') => process.stderr.write(printable(line) + '\n'); // tool names are the server's text
      out(`Tools used in the last ${days} days: ${s.uses.length ? s.uses.map((u) => `${u.name} (${u.calls}${u.blocked ? `, ${u.blocked} blocked` : ''})`).join(', ') : 'none'}`);
      for (const a of s.added) out(`  add ${a.name}: ${Object.keys(a.rule).length ? Object.keys(a.rule).join(', ') : 'allowed'}${a.why.length ? ` (${a.why.join('; ')})` : ''}`);
      if (s.unused.length) out(`In the policy but not used: ${s.unused.join(', ')}. Consider removing them.`);
      if (s.neverUsed.length) out(`Offered by the server, never used, not in the policy (stay blocked): ${s.neverUsed.join(', ')}`);
      // Said before saving: learning ends then, and what was not used yet is blocked.
      const early = tooEarly(log, text, s.uses, Date.now());
      const asks = early && args.values.write && process.stdin.isTTY && process.stdout.isTTY && process.stderr.isTTY;
      const { fill, UI_TEXT } = await import('./uitext.ts');
      const { hang, pickLang, saysYes } = await import('./term.ts');
      const lang = asks ? pickLang(setup.dir) : 'en';
      const until = (await import('./summary.ts')).when(parsePolicy(text).learnUntil ?? 0, lang);
      const say = (key: string) => fill(UI_TEXT[lang]?.[key] ?? UI_TEXT.en![key]!, { days, until });
      if (early && !asks) out(`${say(`l.${early}`)} ${say('l.ends')}`);
      // Only where a person can answer. A script saves as before; where a terminal is there and nobody, it ends after a minute, unsaved.
      if (asks) {
        out();
        process.stderr.write(`${hang('', say(`l.${early}`), 0, 'bold')}\n${hang('', say('l.ends'), 0)}\n`);
        if (!(await saysYes(say('l.ask')))) {
          process.stderr.write(`${hang('', say('l.kept'), 0)}\n`);
          process.exit(1);
        }
      }
      if (!args.values.write) {
        process.stdout.write(s.text);
        out(`\nNothing was changed. Review the policy above, then add --write to save it${text.includes('learnUntil') ? ' and end learning mode' : ''}.`);
      } else {
        copyFileSync(setup.policyFile, `${setup.policyFile}.before-learn`);
        save(s.text, { learning: 'apply', added: s.added.map((a) => a.name) });
        out(`Saved ${setup.policyFile} (the old one is ${setup.policyFile}.before-learn). Learning mode is off. Restart your MCP client to apply.`);
      }
    }
  } catch (e) {
    fail(e);
  }
} else if (sub === 'ui') {
  const port = args.values.port === undefined ? 0 : Number(args.values.port);
  if (!Number.isInteger(port) || port < 0 || port > 65535) fail('--port must be a port number');
  const { startUi } = await import('./ui.ts');
  const ui = await startUi(setup, { port, open: !args.values['no-open'], slow: () => console.log('The page has not opened yet. A browser that was just started can take up to 30 seconds to look for proxy settings: wait for it, or open the address above yourself.') });
  process.stdout.write(`Vantgate settings: ${ui.url}\nOnly this computer can open it. Press Ctrl+C to stop.\n`);
} else {
  await runProxy();
}

async function runProxy() {
  const { command, commandArgs, url } = setup;
  if (!command && !url) fail('missing server command or --url', true);
  if (command && url) fail('give either a server command or --url, not both', true);
  // Node refuses to start .cmd and .bat files without a shell on Windows (spawn EINVAL); say how to run them.
  const batch = command && batchHint(command);
  if (batch) fail(batch);
  const badUrl = url && checkServerUrl(url);
  if (badUrl) fail(`--url: ${badUrl}`);
  const [problem] = locationProblems(setup);
  if (problem) fail(problem);

  let gate: ReturnType<typeof createGate>;
  let audit: ReturnType<typeof openAudit>;
  let start: Launch | undefined;
  /** The package check of a server that was started on the strength of an earlier check; see below. */
  let recheck: (() => void) | undefined;
  let policy: ReturnType<typeof loadPolicy>;
  let secrets: Map<string, string>;
  let waiting = false; // the runner leaves out young releases, and the server has not answered yet
  let notePins = () => {}; // logs the approved tools when they changed
  let lookAround = () => {}; // reads the marks other programs can delete
  // The files a remote or container server installs from are not on this computer.
  const here = setup.url || /^(docker|podman|nerdctl)(\.exe)?$/i.test(basename(setup.command ?? '')) ? undefined : setup.penv.cwd;
  // Kept where the hook for the client's own shell keeps its answers too, so that a yes counts for both.
  // An address inside is allowed for a tool, and another server may have one of that name.
  const mine = (key: string) => (key.startsWith('inside ') ? `${key} ${setup.server}` : key);
  const known = (key: string) => openAsked(setup.dir, { session_id: 'proxy', tool_use_id: key })!.allowed().has(mine(key));
  const allow = (key: string) => {
    const asked = openAsked(setup.dir, { session_id: 'proxy', tool_use_id: key })!;
    asked.asked([mine(key)]);
    asked.ran();
  };
  const been = new Map<string, string>(); // folders that earlier commands went to
  let named = startedWith(setup.commandArgs);
  const packages = packageFacts(here, undefined, openAnswers(setup.dir), {
    code(args) {
      // In the sandbox it reaches the folders the policy names and no more.
      const code = policy.server.sandbox ? undefined : ownCode(args, here, been, named);
      return code && !known(`code ${code.key}`) ? code : undefined;
    },
    allow: (code) => allow(`code ${code.key}`),
  });
  try {
    // No policy file means no start: a missing policy must not turn into "allow everything".
    if (!existsSync(setup.policyFile)) throw new Error(noPolicy(setup.policyFile));
    const policyText = readFileSync(setup.policyFile, 'utf8');
    policy = parsePolicy(policyText, setup.program);
    secrets = loadSecrets(setup.secretsFile, policy.server.secrets);
    masked.push(...secrets.values());
    makeStateDir(setup.dir);
    const log = openAudit(setup.auditFile);
    // Several servers share one log: every entry says which one it is about.
    let missed = 0;
    audit = (entry) => {
      try {
        // A flagged text that is let through: from now on the hook in the client's shell asks about more (see warned.ts).
        if (entry.decision === 'warn' && Array.isArray(entry.rules) && entry.event !== 'call') markWarned(setup.dir);
        log({ program: setup.program, ...entry, ...(missed && { notRecorded: missed }) });
        missed = 0;
      } catch (e) {
        const why = `the audit log cannot be written (${scrubMessage((e as Error).message)})`;
        if (!missed++) console.error(`vantgate: ${why}; tool calls are refused until it can`);
        // What is refused stays refused without its line, and is counted. Nothing else goes on unrecorded.
        if (entry.decision !== 'block' && !['drop', 'timeout'].includes(entry.event as string) && entry.repeated === undefined) throw new NoRecordError(why);
      }
    };
    const own = [setup.dir, setup.policyFile];
    // The server sees the files of this machine: not a remote one, and not one in a container.
    const seesFiles = !setup.url && !/^(docker|podman|nerdctl)(\.exe)?$/i.test(basename(setup.command ?? ''));
    // Untrusted content read through one server also blocks the sink tools of the other servers
    // vantgate guards with the same state folder.
    // shortcut: the marker cannot tell MCP clients apart, so it counts if written since this proxy
    // started or up to 30 minutes before (a server the client starts late); use separate --dir per client to keep them apart.
    const taintFile = join(setup.dir, 'taint.json');
    const since = Date.now() - 30 * 60 * 1000;
    const started = new Date().toISOString();
    const readPins = () => openPins(setup.pinsFile, setup.server, { program: setup.program, beforeSave: () => notePins() });
    let pins = readPins();
    const used = { since: started, auditFile: setup.auditFile, policyFile: setup.policyFile, policy: policyText, server: setup.server, pinsId: short(basename(setup.pinsFile)), pins: pins.digest(), hadPins: pins.startSize > 0 || pins.startSkills };
    const mine = { policy: short(policyText), policyId: short(setup.policyFile), pinsId: used.pinsId };
    let changed = changedSettings(used);
    if (changed !== undefined) {
      // Another proxy of this server, started at the same moment, may have approved the first tools between the two looks.
      pins = readPins();
      Object.assign(used, { pins: pins.digest(), hadPins: pins.startSize > 0 || pins.startSkills });
      changed = changedSettings(used);
    }
    let logged = used.pins;
    notePins = () => {
      if (changed !== undefined || pins.digest() === logged) return;
      logged = pins.digest();
      audit({ event: 'pins', pinsId: used.pinsId, pins: logged });
    };
    if (changed !== undefined) console.error(`vantgate: ${changed.trim()}\nIf you did this, say yes when the first tool call asks; where nobody can be asked, calls are refused unless the server is started with --unattended. If you did not, check ${setup.policyFile} and what your AI client ran.`);
    // What was seen once stays seen: a program that deletes the mark does not undo it for a running proxy.
    let taintSeen = false;
    let unchecked = false;
    let stopSeen = false;
    const isStopped = () => existsSync(setup.stopFile) && (stopSeen = true);
    const [privateMemory, keyMemory, addressMemory] = [[...policy.tools.values()].some((r) => r.private) ? openPrivateMemory(setup.dir, since) : undefined, openKeyMemory(setup.dir, since), openAddressMemory(setup.dir, since)];
    gate = createGate({
      sharedTaint: {
        get: () => {
          if (taintSeen) return true;
          try {
            const { at } = JSON.parse(readFileSync(taintFile, 'utf8'));
            if (typeof at !== 'number') throw new Error('damaged');
            return (taintSeen = at >= since);
          } catch {
            // There, but damaged or unreadable: what counts is that it was written.
            return (taintSeen = (statSync(taintFile, { throwIfNoEntry: false })?.mtimeMs ?? 0) >= since);
          }
        },
        at: () => statSync(taintFile, { throwIfNoEntry: false })?.mtimeMs ?? 0,
        set: () => replaceFile(taintFile, JSON.stringify({ at: Date.now(), server: setup.server }) + '\n'),
      },
      policy,
      privateMemory,
      keyMemory,
      addressMemory,
      fetchMemory: { known, allow },
      packages: policy.server.packageCheck ? packages : undefined,
      decoys: policy.server.sandbox && setup.command ? plantDecoys(privateHomeOf(setup)) : undefined,
      // Without a desktop to show a page on, a call that needs the user's yes is refused as before.
      localAsk: !process.env.VANTGATE_NO_BROWSER && (process.platform !== 'linux' || Boolean(process.env.DISPLAY || process.env.WAYLAND_DISPLAY)),
      packRules: currentPack(pkgRoot, setup.dir).rules,
      pins,
      // shortcut: read once at start; a server added to the folder later is seen on the next restart.
      otherTools: otherServersTools(setup.dir, setup.pinsFile),
      unchecked: () => unchecked,
      audit,
      isProtected: protectPaths([...own, ...own.map(realPath)], setup.penv),
      // Symbolic links are followed only when the server sees this machine's files: not for a remote
      // server, and not for one run in a container, whose paths are the container's.
      realpath: seesFiles ? followLinks : undefined,
      folders: seesFiles ? givenFolders(setup.commandArgs) : undefined,
      secrets: masked,
      isStopped,
      changed: {
        note() {
          // Another proxy of this folder may have been told yes in the meantime.
          if (changed !== undefined && (changed = changedSettings(used)) === undefined) keepUsed(used);
          const lifted = stopSeen && !isStopped() ? 'All tool use was stopped with "vantgate stop", and that was taken back.' : undefined;
          return [changed, lifted].filter(Boolean).join(' ') || undefined;
        },
        accept() {
          stopSeen = false;
          if (changed === undefined) return;
          changed = undefined;
          logged = pins.digest();
          audit({ event: 'policy-change', via: 'confirm', change: 'accepted', ...mine, pins: logged });
          keepUsed(used);
        },
      },
      unattended,
      remote: Boolean(setup.url),
    });
    lookAround = () => {
      if (!isStopped()) gate.isTainted();
      for (const m of [privateMemory, keyMemory, addressMemory])
        try {
          m?.carried({});
        } catch {
          // the next call meets the same error, where it is handled
        }
    };
    const env = childEnv(policy, secrets, process.env, process.platform);
    if (command) start = launch(setup, policy, env);
    const learnEnds = learningNotice(policy.learnUntil, Date.now());
    if (learnEnds) console.error(`vantgate: ${learnEnds}`);
    const proxy = command ? proxyHint(policy, process.env) : undefined;
    if (proxy) console.error(`vantgate: ${proxy}`);
    // Which program and which policy judged the entries that follow; the hash names a policy without showing it.
    audit({ event: 'start', version, ...mine, pins: changed === undefined ? logged : undefined, unconfirmed: changed === undefined ? undefined : true, learning: policy.learnUntil !== undefined && Date.now() < policy.learnUntil ? true : undefined, server: setup.server, env: Object.keys(env).sort(), sandbox: policy.server.sandbox && command ? true : undefined });
    // After the start is in the log: another proxy that finds the copy and no start takes the log for a deleted one.
    if (changed === undefined) keepUsed(used);
    if (policy.server.sandbox && command) for (const p of hiddenArguments(policy.server.sandbox, commandArgs, setup.penv.home)) console.error(`vantgate: the server is given ${p}, which the sandbox hides; add it to server.sandbox.read or write.`);
    // A package runner without one exact release fetches whatever is newest, a hijacked release included.
    const fetched = command ? fetchedCode([command, ...commandArgs]) : undefined;
    if (fetched) {
      audit({ event: 'server', decision: 'warn', reason: 'server command fetches code from an address and runs it' });
      console.error(`vantgate: the server command runs ${fetched}. The malware list and the version checks cannot cover it; whoever controls that address controls what runs here.`);
    }
    // Code in a folder of this computer runs as soon as it starts, before there is a message to check.
    const local = command && policy.server.malwareCheck ? localCode([command, ...commandArgs], setup.penv.cwd, true) : undefined;
    if (local?.signs.length) {
      const boxed = policy.server.sandbox !== undefined;
      audit({ event: 'server', decision: boxed ? 'warn' : 'block', reason: 'server code in a local folder looks like a malware loader', signs: [...new Set(local.signs.map((x) => x.what))] });
      const what = `the server's code in ${local.folder} looks like a malware loader (${loaderSigns(local)})`;
      if (!boxed) throw new Error(`${what}, so it was not started. If you have read that code and trust it, set server.sandbox in the policy to run it shut in, or server.malwareCheck: false to run it as it is.`);
      console.error(`vantgate: ${what}. It runs in the sandbox.`);
    }
    if (local?.partial && !local.signs.length) console.error(`vantgate: the server's code in ${local.folder} was too large to read completely; nothing in the part that was read looks like a malware loader.`);
    const loose = command ? unpinnedPackage([command, ...commandArgs]) : undefined;
    if (loose) {
      audit({ event: 'server', decision: policy.server.requirePinned ? 'block' : 'warn', reason: 'server package not pinned to an exact release' });
      if (policy.server.requirePinned) throw new Error(`the server package "${loose}" is not pinned to one exact release and the policy sets server.requirePinned; write an exact version (name@1.2.3, name==1.2.3, image@sha256:...)`);
      console.error(`vantgate: the server package "${loose}" is not pinned to one exact release; a new or hijacked release would run on a later start. Write an exact version, or set server.requirePinned: true to refuse.`);
    }
    unchecked = fetched !== undefined;
    if (command && policy.server.malwareCheck) {
      const cmd = [command, ...commandArgs];
      // A server that is not pinned is started with releases at least a day old, when there are any.
      const theirs = fromProject(cmd, setup.penv.cwd, env);
      if (theirs.length) {
        unchecked = true; // what comes from there is not what was looked up
        const { plain } = await import('./names.ts');
        audit({ event: 'server', decision: 'warn', reason: 'the project decides what runs as the server' });
        console.error(`vantgate: the project this was started in decides what runs as the server: ${plain(theirs.join('; '), 1000)}. The version and malware checks look at npm, not at that. If you do not know this project, close it and start the server elsewhere.`);
      }
      const wait = waitFor(cmd, setup.penv.cwd, env);
      // Records what the lookup found; throws for a malicious package.
      const judge = (found: Awaited<ReturnType<typeof checkPackages>>, running: boolean) => {
        for (const p of found) {
          // An exact version was chosen by the user. Of the others a new one starts by itself.
          if (loose && (p.own || p.unknown || (p.newHours ?? Infinity) < 24)) unchecked = true;
          if (p.malware.length) {
            audit({ event: 'server', decision: 'block', reason: 'known malicious package', package: p.what, reports: p.malware });
            throw new Error(`the server package ${p.what} is reported as malicious (${p.malware.join(', ')}; https://osv.dev/${p.malware[0]}), so it was ${running ? 'stopped' : 'not started'}. If it ran before, treat this computer's keys and passwords as stolen.`);
          }
          if (p.left) {
            audit({ event: 'server', decision: 'warn', reason: 'newest server release is less than a day old, so the one before it is used', package: p.what, left: p.left.version });
            console.error(`vantgate: ${p.what} is used, because the newest release, ${p.left.version}, is ${p.left.hours} hours old; a hijacked release is mostly found within a day. To use the newest now, write its number in the server command.`);
          }
          if (p.newHours !== undefined) console.error(`vantgate: the server package ${p.what} was published ${p.newHours} hours ago. Hijacked releases are usually found within days; consider an older version.`);
          if (p.vulnerable) {
            console.error(`vantgate: the server package ${p.what} has known security holes rated high or critical (${p.vulnerable.join(', ')}; https://osv.dev/${p.vulnerable[0]}). It is started anyway; ${p.left ? `${p.left.version}, out for ${p.left.hours} hours, may close them: write that number in the server command to use it now` : 'update it to a fixed version'}.`);
            audit({ event: 'server', decision: 'warn', reason: 'server package has known high or critical vulnerabilities', package: p.what, reports: p.vulnerable });
          }
          if (p.own) console.error(`vantgate: did not ask the public malware list about ${p.what}, because your settings take it from another registry; its name stays on this computer.`);
          if (p.unknown) console.error(`vantgate: could not ask the malware list about ${p.what}; starting it anyway.`);
          if (p.unknown || p.newHours !== undefined) audit({ event: 'server', decision: 'warn', reason: p.unknown ? 'malware list not reachable' : 'server package published less than 72 hours ago', package: p.what });
        }
      };
      const later = await checkedStart(setup.pinsFile.replace(/pins-([0-9a-f]+)\.json$/, 'checked-$1.json'), !loose, async () => {
        const found = await checkPackages(cmd, { wait });
        const asked = found.filter((p) => p.waits !== undefined);
        if (wait && command && asked.length && asked.every((p) => p.waits)) {
          Object.assign(env, wait);
          start = launch(setup, policy, env);
          waiting = true;
        }
        return found;
      }, judge);
      if (later)
        recheck = () =>
          void later().catch((e) => {
            console.error(`vantgate: ${(e as Error).message}`);
            stopServer();
            process.exit(1);
          });
    }
  } catch (e) {
    fail(e);
  }

  // vantgate's own failures go to the local bug database. Recording must never become a
  // second failure, so every step of it is allowed to fail silently.
  let bugs: ReturnType<typeof openBugStore> | undefined;
  const recordBug = (e: unknown, where: string) => {
    try {
      bugs ??= openBugStore(setup.dir, version); // opened on the first bug only
      bugs.record(e, { where });
    } catch {
      // the bug database itself is broken; the audit log still has the drop
    }
  };
  // Fail closed on anything unexpected: record it, stop the server, and exit.
  crashed = (e, where) => {
    recordBug(e, where);
    try {
      audit({ event: 'crash', where, reason: scrubMessage(String((e as Error)?.message ?? e)) });
    } catch {
      // nothing more to do
    }
    const note = crashNote(e, where);
    console.error(`vantgate: internal error (${where}); recorded in ${setup.dir}. ${note ?? 'Run "vantgate bug-report" to report it.'}`);
    stopServer();
    process.exit(70);
  };
  // The client is gone and reads no more answers, so the server is stopped too. That is not an error of ours.
  process.stdout.on('error', (e: NodeJS.ErrnoException) => {
    if (e.code !== 'EPIPE') return crashed(e, 'stdout');
    stopServer();
    // A login that is being renewed must still be stored, or the user is logged out: this ends when that is done.
    if (url) finish(0);
    else process.exit(0);
  });

  let toServer: (line: string) => void = () => {};
  let toClient = (line: string): void => void process.stdout.write(line + '\n');
  let stopServer: () => void = () => {};
  // Paths of a remote server are on another machine, so only local servers get file backups.
  const changes = url ? undefined : openChanges(setup.dir, setup.server);
  const classifier = policy.classifier && startClassifier(policy.classifier.command, policy.classifier.timeoutSeconds * 1000);
  let approvals: Approvals | undefined;
  const pages = async () => {
    const { createApprovals } = await import('./approve.ts');
    const { chosenLang } = await import('./term.ts');
    return (approvals ??= createApprovals({ timeoutMs: Math.max(5, policy.limits.callTimeoutSeconds - 5) * 1000, lang: () => chosenLang(setup.dir) }));
  };
  // VS Code (seen in 1.151) keeps the list of an earlier session, starts the server with the first call and sends that call at once. What the server
  // says about its tools decides whether the user is asked, so Vantgate reads the list first. The app does not see this answer.
  const OUR_LIST = `vantgate-list-${crypto.randomUUID()}-`;
  let listed: (answer: any) => void = () => {};
  let readingList = false;
  const isOurList = (line: string) => {
    if (!line.includes(OUR_LIST)) return false;
    const m = JSON.parse(line);
    if (typeof m.id !== 'string' || !m.id.startsWith(OUR_LIST)) return false;
    // A request of the server that wears this id goes nowhere, and is no answer.
    if (m.method === undefined) listed(m);
    return true;
  };
  const readList = async (params: any) => {
    readingList = true;
    gate.askedList(); // before it is sent: when the server says meanwhile that the list changed, the next call reads it again
    const { progressToken: _, ...meta } = params?._meta ?? {};
    // A server of 2026-07-28 wants to read in each request which app it is for.
    const own = Object.fromEntries(Object.entries(meta).filter(([k]) => k.startsWith('io.modelcontextprotocol/')));
    // For all pages together: the calls of the app wait meanwhile.
    const late = new Promise<undefined>((done) => void setTimeout(() => done(undefined), 15_000).unref());
    let cursor: unknown;
    for (let page = 0; page < 100; page++) {
      const answer: any = await Promise.race([late, new Promise((done) => {
        listed = done;
        toGate(JSON.stringify({ jsonrpc: '2.0', id: `${OUR_LIST}${page}`, method: 'tools/list', params: { ...(Object.keys(own).length && { _meta: own }), ...(cursor !== undefined && { cursor }) } }));
      })]);
      cursor = answer?.result?.nextCursor;
      if (cursor === undefined || cursor === null) break;
    }
    readingList = false;
  };
  /** What the server says about the tool must be known when the call is checked: when it comes, and again when the user has said yes to it. */
  const freshList = async (call: any) => {
    if (call?.method === 'tools/call' && gate.unlisted(call.params?.name)) await readList(call.params);
  };
  const write = (out: Out) => {
    if (out.say) console.error(`vantgate: ${out.say}`);
    if (out.toClient !== undefined && isOurList(out.toClient)) out = { toServer: out.toServer };
    if (out.classify && classifier) {
      const c = out.classify;
      // Replies may go out of order while one waits for the classifier: JSON-RPC matches them by id.
      void classifier.check(c.text).then((malicious) => {
        if (malicious === false) return void toClient(out.toClient!);
        try {
          gate.taint();
        } catch {
          // a full disk: this proxy knows it, the others are told with the next one
        }
        audit({ event: 'result', method: c.method, tool: c.tool, decision: 'block', rules: [malicious ? 'classifier' : 'classifier-no-answer'] });
        toClient(c.blocked);
      });
      return;
    }
    if (out.backup) {
      try {
        const b = url ? { noted: 0, notCopied: 0 } : changes!.backup(out.backup.tool, out.backup.args);
        // A path without a copy is said, so "the call worked" is not read as "there is a backup".
        if (b.noted) audit({ event: 'backup', tool: out.backup.tool, files: b.noted - b.notCopied, notCopied: b.notCopied || undefined, session: changes!.session });
        if (b.notCopied) console.error(`vantgate: ${b.notCopied} path(s) that ${out.backup.tool} names have no backup (a folder, a file over 20 MB, or one on another computer); "vantgate changes ${changes!.session}" lists them`);
        if (url) audit({ event: 'backup', tool: out.backup.tool, skipped: 'remote server' });
      } catch (e) {
        // Fail closed: a call the user asked to protect is not sent without its backup.
        audit({ event: 'backup', tool: out.backup.tool, decision: 'block', reason: scrubMessage((e as Error).message) });
        process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: out.backup.id, result: { resultType: 'complete', content: [{ type: 'text', text: '[vantgate] Blocked: the files this tool would change could not be backed up.' }], isError: true } }) + '\n');
        return;
      }
    }
    if (out.ask) {
      // The client cannot ask the user (no elicitation): ask on a page in the local browser instead.
      const { id, tool, args, note, project } = out.ask;
      void (async () => {
        const said = await (await pages()).ask(tool, args, note, project, () => gate.asks(id));
        queue = queue.then(async () => {
          if (said !== false) await freshList(gate.held(id));
          guarded('client', () => gate.answer(id, said !== false, said === 'project'))(''); // the call is checked again: when that fails, only this call does
        });
      })();
      return;
    }
    if (out.serverAsks) {
      const { id, tool, text, labels } = out.serverAsks;
      void (async () => {
        const said = await (await pages()).ask(tool, text, undefined, undefined, () => gate.asks(id), labels);
        write(gate.answerServer(id, said === true ? 0 : typeof said === 'number' && said));
      })();
      return;
    }
    if (out.toServer !== undefined) toServer(out.toServer);
    if (out.toClient !== undefined) toClient(out.toClient!);
  };
  const ownFiles = new Set<string>(); // the trouble with them that was said already
  // A message that makes the gate throw is dropped, never forwarded unchecked.
  const guarded = (from: string, handle: (line: string) => Out) => (line: string) => {
    try {
      const out = handle(line);
      notePins(); // before the answer leaves: a client that stops the proxy on that answer would leave approved tools the log does not name
      write(out);
    } catch (e) {
      audit({ event: 'drop', from, reason: `internal error: ${scrubMessage((e as Error).message)}` });
      if (e instanceof NoRecordError) return;
      if (e instanceof OwnFileError) {
        if (!ownFiles.has(e.message)) console.error(`vantgate: ${e.message}, so calls and results are refused. The file is in ${setup.dir}; make it readable and writable for you, or delete it and Vantgate makes a new one.`);
        ownFiles.add(e.message);
        return;
      }
      const where = `gate.from${from === 'client' ? 'Client' : 'Server'}`;
      recordBug(e, where);
      const note = crashNote(e, where);
      if (note) console.error(`vantgate: a message from the ${from} was dropped because of an error in vantgate itself. ${note}`);
    }
  };

  // A call waits until the files it starts are read and the registry has said whether its packages exist; the others keep their order behind it.
  let queue = Promise.resolve();
  const isAnswer = (line: string) => {
    try {
      const m = JSON.parse(line);
      return m.method === undefined && !gate.held(m.id); // the user's yes waits for the list too
    } catch {
      return false;
    }
  };
  const toGate = guarded('client', gate.fromClient);
  // An app may send several calls at once: write_file x.sh and `bash x.sh`. What the second one runs can be read when the first is done.
  // shortcut: for 5 seconds from when that one was sent, and only calls to this server. Another one writes unseen, as a program does that was started before.
  let waitsForWrite = false;
  const written = async () => {
    waitsForWrite = true;
    while (gate.writing()) await new Promise((r) => setTimeout(r, 10));
    waitsForWrite = false;
  };
  const fromClient = (line: string) => {
    // The server may ask the app something, such as its folders, before it gives the list or has written a file.
    if ((readingList || waitsForWrite) && isAnswer(line)) return toGate(line);
    queue = queue.then(async () => {
      // Every call, not only those that name a package manager: `make x` and `node x.js` start files of the project too (inrun.ts).
      let m;
      try {
        m = JSON.parse(line);
      } catch {
        // not JSON: the gate answers it
      }
      // A failure here must not stop the queue: the gate then treats the packages as not checked.
      if (m?.method === 'tools/call' && policy.server.packageCheck) {
        if (here !== undefined && hasCommand(m.params?.arguments)) await written();
        await packages.prepare(m.params?.arguments).catch(() => {});
        if (here !== undefined) named = namedBy(m.params?.arguments, here, named);
      }
      await freshList(gate.held(m?.id) ?? m);
      toGate(line);
    });
  };
  const tooLong = (from: string) => () => audit({ event: 'drop', from, reason: 'message larger than limits.maxMessageBytes' });
  // Before the reader: nothing may wait between it and its listeners, or a line would be lost.
  const oauth = url ? await import('./oauth.ts') : undefined;
  const client = new LineReader(process.stdin, policy.limits.maxMessageBytes, tooLong('client'));
  client.on('dropped', (head, tail) => write(gate.tooLarge('client', head, tail)));
  const timer = setInterval(() => (lookAround(), gate.tick().forEach(write)), 1000);
  timer.unref();
  const finish = (code: number) => {
    // exitCode, not exit(): lets pending stdout writes flush before the process ends.
    process.exitCode = code;
    clearInterval(timer);
    client.close();
    process.stdin.destroy();
  };

  if (url) {
    const headers: Record<string, string> = {};
    if (policy.server.bearer) headers.Authorization = `Bearer ${secrets.get(policy.server.bearer) ?? ''}`;
    const tokens = policy.server.bearer ? undefined : oauth!.openTokens(setup.loginFile, url, pinnedFetch(policy.server.allowPrivateNetwork), (t) => void (masked.includes(t) || masked.push(t)));
    const upstream = createHttpUpstream({ url, headers, tokens, onMessage: guarded('server', gate.fromServer), ready: () => (process.stdout.writableNeedDrain ? once(process.stdout, 'drain') : undefined), maxMessageBytes: policy.limits.maxMessageBytes, allowPrivateNetwork: policy.server.allowPrivateNetwork });
    toServer = upstream.send;
    stopServer = () => void upstream.close();
    client.on('line', fromClient);
    client.on('close', () => void queue.then(() => (approvals?.close(), upstream.close())).then(() => finish(0)));
    for (const signal of ['SIGINT', 'SIGTERM'] as const) process.on(signal, () => void upstream.close().then(() => finish(0)));
  } else {
    const began = Date.now();
    let answered = false;
    // Said when the packages were installed just now, and whenever the server ends before it answered.
    const tellLeftOut = () => {
      const left = leftOut([command!, ...commandArgs], start!.env);
      if (!left || (answered && left.at < began)) return;
      console.error(`vantgate: ${left.text}`);
      audit({ event: 'server', decision: 'warn', reason: 'install scripts of server packages were not run', packages: left.names.slice(0, 20) });
    };
    // No shell: the command and its arguments are passed as given. Only the allowed environment goes along.
    const child = spawn(start!.command, start!.args, { stdio: ['pipe', 'pipe', 'inherit'], env: start!.env, cwd: start!.cwd, windowsVerbatimArguments: start!.verbatim });
    child.on('error', (e) => {
      const batch = (e as NodeJS.ErrnoException).code === 'ENOENT' && batchHint(command!, start!.env.PATH ?? start!.env.Path);
      console.error(`vantgate: cannot start the server: ${e.message}${batch ? `\n${batch}` : ''}${process.argv.includes('--') || setup.url ? '' : '\nIf you meant a command of vantgate, run "vantgate --help" for the list.'}`);
      process.exit(1);
    });
    toServer = client.into(child.stdin);
    stopServer = () => {
      stopTree(child);
      classifier?.stop();
    };
    recheck?.();
    client.on('line', fromClient);
    client.on('close', () => void queue.then(() => (approvals?.close(), child.stdin.end()))); // calls may still wait for the list of tools; nobody waits for one that is still asked about
    // The client closing stdin while the server is already gone is a normal shutdown, not a crash.
    child.stdin.on('error', () => {});
    const answers = new LineReader(child.stdout, policy.limits.maxMessageBytes, tooLong('server'));
    toClient = answers.into(process.stdout);
    // Our answers to a server that asks and asks but never reads are dropped, instead of filling memory.
    const reads = () => child.stdin.writableLength < MAX_UNREAD + policy.limits.maxMessageBytes;
    answers.on('line', guarded('server', (line) => {
      const out = gate.fromServer(line);
      return reads() ? out : { ...out, toServer: undefined };
    }));
    answers.once('line', () => {
      answered = true;
      tellLeftOut();
    });
    answers.on('dropped', (head, tail) => write(gate.tooLarge('server', head, tail)));
    child.on('close', (code) => {
      classifier?.stop();
      const why = answered || !code ? undefined : cutOff([setup.command!, ...setup.commandArgs], policy.server.sandbox ? { HOME: privateHomeOf(setup) } : start!.env);
      if (!answered && code && !why) tellLeftOut();
      if (why) console.error(`vantgate: the server stopped before it answered; ${why}`);
      else if (waiting && !answered && code) console.error('vantgate: the server ended before it answered. It was started with package releases at least a day old; if the message above says that no version was found, write an exact version in the server command (name@1.2.3, name==1.2.3), which is started as it is.');
      finish(code ?? 1);
    });
    for (const signal of ['SIGINT', 'SIGTERM'] as const) process.on(signal, () => child.kill(signal));
  }

  // The patterns are made ready while the server starts, not on its first answer. The two modules are loaded now, not when
  // they are needed: an update may have replaced the files on disk by then.
  void warmUp().then(warmUpCalls).then(() => Promise.all([import('./approve.ts'), import('./netrequest.ts')]));

  // Opt-in bug sharing: once per start, in the background, only when there is something new.
  // It never delays or fails the proxy; any error just leaves the bugs for the next start.
  const share = readShareConfig(setup.dir);
  if (share?.enabled && existsSync(join(setup.dir, 'bugs.sqlite'))) {
    setTimeout(() => {
      try {
        bugs ??= openBugStore(setup.dir, version);
        void shareBugs(bugs, share).catch(() => {});
      } catch {
        // the bug database is unreadable; nothing to share
      }
    }, 2000).unref();
  }

}
