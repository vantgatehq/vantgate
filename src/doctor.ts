import { spawn } from 'node:child_process';
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { basename, delimiter, dirname, isAbsolute, join } from 'node:path';
import { verifyAudit } from './audit.ts';
import { createGate } from './gate.ts';
import { openPins, otherServersTools, printable, VERSION } from './pins.ts';
import { loadPolicy, noPolicy, type Policy } from './policy.ts';
import { fetchedCode, runnerPackages, unpinnedPackage } from './configs.ts';
import { loaderSigns, localCode } from './localcode.ts';
import { waitFor } from './listed.ts';
import { checkPackages, cutOff, leftOut } from './packages.ts';
import { LineReader } from './lines.ts';
import { hiddenArguments, type Sandbox } from './sandbox.ts';
import { openFolder } from './winacl.ts';
import { addressProblem, checkServerUrl, createHttpUpstream, pinnedFetch } from './http.ts';
import { loginIsEncrypted, openTokens } from './oauth.ts';
import { learningNotice } from './learn.ts';
import { rootProblem } from './held.ts';
import { batchHint, childEnv, closedMode, foreignState, launch, loadSecrets, locationProblems, privateHomeOf, proxyHint, type Setup, stopTree } from './setup.ts';

type Level = 'ok' | 'warn' | 'fail' | 'info';
/** The release of the `vantgate` that client configs call by name, when it is not this one. */
export function otherOnPath(mine: string, path = process.env.PATH ?? ''): string | undefined {
  for (const d of path.split(delimiter).filter(Boolean)) {
    const bin = ['vantgate.cmd', 'vantgate'].map((f) => join(d, f)).find((f) => existsSync(f));
    if (!bin) continue;
    // npm on Windows puts the package next to the .cmd file; elsewhere the name is a link into the package.
    for (const pkg of [join(d, 'node_modules', 'vantgate', 'package.json'), join(dirname(realpathSync(bin)), '..', 'package.json')]) {
      try {
        const v: unknown = JSON.parse(readFileSync(pkg, 'utf8')).version;
        if (typeof v === 'string') return v === mine ? undefined : v;
      } catch {
        // not there: try the other place
      }
    }
    return undefined;
  }
  return undefined;
}

const MARK: Record<Level, string> = { ok: '[ ok ]', warn: '[warn]', fail: '[FAIL]', info: '[info]' };

/**
 * Checks a setup without changing anything: where the files are, what the policy allows, the
 * audit chain, and (when a server command is given) which of the server's tools would be
 * offered, hidden or blocked. Returns the exit code: 1 when anything failed.
 * `trial`: start the server in this sandbox instead of the policy's.
 */
export async function doctor(s: Setup, write: (line: string) => void = (l) => process.stdout.write(l + '\n'), serverOnly = false, trial?: Sandbox): Promise<number> {
  let failed = false;
  // With serverOnly the checks of the policy and the state folder were printed by an earlier call.
  let quiet = serverOnly;
  // `doctor` is not the proxy, so its report goes to stdout (or to the bug report).
  const say = (level: Level, text: string) => {
    if (quiet) return;
    if (level === 'fail') failed = true;
    write(`${MARK[level]} ${printable(text)}`); // tool names and server messages are the server's text
  };

  const [major, minor] = process.versions.node.split('.').map(Number) as [number, number];
  say(major > 22 || (major === 22 && minor >= 18) ? 'ok' : 'fail', `Node.js ${process.versions.node} (22.18 or newer needed)`);
  say('info', `state folder: ${s.dir}`);
  say('info', `policy file:  ${s.policyFile}`);
  const problems = locationProblems(s);
  for (const p of problems) say('fail', p);
  if (!problems.length) say('ok', 'policy and state are outside the project and outside the folders given to the server');
  const foreign = foreignState(s.dir);
  if (foreign) say('fail', foreign);
  const link = rootProblem(s.dir);
  if (link) say('fail', link);
  const open = process.platform === 'win32' && existsSync(s.dir) ? openFolder(s.dir) : undefined;
  if (open) say('warn', open);
  const mode = closedMode(s.dir);
  if (mode && mode.now & 0o022) say('warn', `other accounts of this computer can write in ${s.dir}, so they could change the policy; run chmod 700 on it`);
  else if (mode && mode.now & 0o044) say('warn', `other accounts of this computer can read ${s.dir} (policy, audit log, copies of changed files); run chmod 700 on it`);

  let policy: Policy | undefined;
  try {
    if (!existsSync(s.policyFile)) throw new Error(noPolicy(s.policyFile));
    policy = loadPolicy(s.policyFile, s.program);
    if (trial) policy.server.sandbox = trial;
    say('ok', 'policy loads without errors');
  } catch (e) {
    say('fail', (e as Error).message);
  }
  // An `under` folder missing on this machine means links cannot be followed for it (fine for a
  // container or remote server, a likely typo for a local one).
  const container = /^(docker|podman|nerdctl)(\.exe)?$/i.test(basename(s.command ?? ''));
  if (policy && !s.url && !container)
    for (const [tool, rule] of policy.tools)
      for (const [arg, r] of rule.args)
        for (const folder of r.under ?? [])
          if (!existsSync(folder)) say('warn', `tools.${tool}.args.${arg}.under: ${folder} does not exist on this computer, so paths under it are checked as written, without following links`);

  if (policy) {
    say(policy.default === 'deny' ? 'ok' : 'warn', `default: ${policy.default}${policy.default === 'allow' ? ' (tools not in the policy are allowed)' : ''}`);
    say(policy.onInjection === 'block' ? 'ok' : 'warn', `onInjection: ${policy.onInjection}`);
    say(policy.onToolChange === 'block' ? 'ok' : 'warn', `onToolChange: ${policy.onToolChange} (tool definitions and the server's name)`);
    const rules = [...policy.tools.entries()];
    const sinks = rules.filter(([, r]) => r.sink && r.action === 'allow').map(([n]) => n);
    const sources = rules.filter(([, r]) => r.source).map(([n]) => n);
    if (sinks.length) say('info', `tools that send data out (blocked after untrusted input): ${sinks.join(', ')}`);
    if (sinks.length && !sources.length) say('info', 'no tool is marked source: only resources/read, prompts/get and detected injections taint the session');
    for (const r of policy.server.requests) say('warn', `the server may send ${r} to the client`);
    const learnEnds = learningNotice(policy.learnUntil, Date.now());
    if (learnEnds) say('warn', learnEnds);
    try {
      const secrets = loadSecrets(s.secretsFile, policy.server.secrets);
      if (secrets.size) say('ok', `secrets brokered to the server: ${[...secrets.keys()].join(', ')}`);
      if (secrets.size && process.platform !== 'win32' && (statSync(s.secretsFile).mode & 0o077) !== 0)
        say('warn', `${s.secretsFile} can be read by other users; run chmod 600 on it`);
    } catch (e) {
      say('fail', (e as Error).message);
    }
  }

  if (existsSync(s.stopFile)) say('warn', 'everything is stopped (vantgate stop): every tool call is blocked until you run vantgate resume');
  const log = verifyAudit(s.auditFile);
  if (!existsSync(s.auditFile)) say('info', 'no audit log yet');
  else say(log.ok ? 'ok' : 'fail', log.ok ? `audit log: ${log.lines} lines, hash chain intact` : `audit log broken${log.brokenAt ? ` at line ${log.brokenAt}` : ''}: ${log.reason}`);

  quiet = false;
  if (s.url) {
    const bad = checkServerUrl(s.url) ?? (await addressProblem(s.url, policy?.server.allowPrivateNetwork ?? false));
    say(bad ? 'fail' : 'ok', bad ? `--url: ${bad}` : `remote server: ${new URL(s.url).origin}`);
    if (policy && !bad) await probe(s, policy, say);
  } else if (s.command) {
    const box = policy?.server.sandbox;
    if (box) {
      say('info', `sandbox: ${box.network ? 'network allowed' : 'no network'}; reads ${[...box.read, ...box.write].join(', ') || 'no folder of yours'}; writes ${box.write.join(', ') || 'none'}`);
      for (const p of hiddenArguments(box, s.commandArgs, s.penv.home)) say('warn', `the server is given ${p}, which the sandbox hides; add it to server.sandbox.read or write`);
    }
    // A package runner fetches whatever version is newest today unless the version is written down.
    const pkg = unpinnedPackage([s.command, ...s.commandArgs]);
    if (pkg) say('warn', `the server package "${pkg}" is not pinned to one exact release; write an exact version (name@1.2.3, name==1.2.3, image@sha256:...) so a new or hijacked release cannot slip in`);
    const fetched = fetchedCode([s.command, ...s.commandArgs]);
    if (fetched) say('warn', `the server command runs ${fetched}; the malware list and the version checks cannot cover it`);
    let malicious = false;
    let wait: Record<string, string> | undefined;
    // As the proxy does it: a server that is not pinned is started with releases at least a day old, when there are any.
    const look = async (cmd: string[]) => {
      wait = policy && waitFor(cmd, s.penv.cwd, childEnv(policy, new Map(), process.env, process.platform));
      const found = await checkPackages(cmd, { wait });
      if (!found.length || found.some((p) => p.waits === false)) wait = undefined;
      return found;
    };
    const local = localCode([s.command, ...s.commandArgs], s.penv.cwd, true);
    if (local?.signs.length) {
      malicious = !box && policy?.server.malwareCheck !== false;
      say(malicious ? 'fail' : 'warn', `the server's code in ${local.folder} looks like a malware loader (${loaderSigns(local)})${malicious ? '; it was not started' : ''}`);
    } else if (local) say('info', `the server runs from ${local.folder}, which no registry or malware list covers; nothing in its code looks like a malware loader${local.partial ? ', but it was too large to read completely' : ''}${box ? '' : '. If you did not write it, server.sandbox keeps it away from your files'}`);
    for (const p of policy?.server.malwareCheck === false ? [] : await look([s.command, ...s.commandArgs])) {
      malicious ||= p.malware.length > 0;
      if (p.malware.length) say('fail', `the server package ${p.what} is reported as malicious: ${p.malware.join(', ')}; it was not started`);
      else if (p.own) say('info', `did not ask the public malware list about ${p.what}, because your settings take it from another registry; its name stays on this computer`);
      else if (p.unknown) say('warn', `could not ask the malware list about ${p.what}`);
      else say('ok', `${p.what} is not on the malware list${p.dependencies ? `, nor are the ${p.dependencies} packages it depends on` : ''}`);
      if (p.vulnerable) say('warn', `${p.what} has known security holes rated high or critical (${p.vulnerable.join(', ')}); ${p.left ? `${p.left.version}, out for ${p.left.hours} hours, may close them` : 'update it to a fixed version'}`);
      if (!p.malware.length && !p.unknown && !p.own && p.dependencies === undefined) say('info', `no list of what ${p.what} depends on was found, so only the package itself was checked`);
      if (p.left) say('info', `${p.what} is used, because the newest release, ${p.left.version}, is ${p.left.hours} hours old; to use that one now, write its number in the server command`);
      if (p.newHours !== undefined) say('warn', `${p.what} was published ${p.newHours} hours ago; hijacked releases are usually found within days`);
    }
    if (policy && !malicious && !link) await probe(s, policy, say, wait); // it makes the home of a server in the sandbox
    if (!box && !container && !failed) say('info', 'not in a sandbox, so the server can read all your files; to see whether it can be shut off from them: vantgate doctor --sandbox');
  }
  return failed ? 1 : 0;
}

async function probe(s: Setup, policy: Policy, say: (level: Level, text: string) => void, wait?: Record<string, string>) {
  let env: Record<string, string>;
  let secrets: Map<string, string>;
  try {
    secrets = loadSecrets(s.secretsFile, policy.server.secrets);
    env = { ...childEnv(policy, secrets, { ...process.env, ...s.given }, process.platform), ...wait };
  } catch {
    return; // already reported above
  }
  const proxy = s.command ? proxyHint(policy, process.env) : undefined;
  if (proxy) say('warn', proxy);
  const pins = openPins(s.pinsFile, s.server, { readOnly: true, program: s.program });
  const otherTools = otherServersTools(s.dir, s.pinsFile);
  const gate = createGate({ policy, pins, audit: () => {}, otherTools, remote: Boolean(s.url) });
  const replies = new Map<number, { raw: unknown; passed?: string }>();
  let wake: () => void = () => {};
  let gone: string | undefined;
  const onLine = (line: string) => {
    try {
      const raw = JSON.parse(line);
      replies.set(raw.id, { raw, passed: gate.fromServer(line).toClient });
      wake();
    } catch {
      // not a reply we asked for
    }
  };
  let sendLine: (line: string) => void;
  let stop: () => void;
  let half: () => string | undefined = () => undefined;
  if (s.url) {
    const headers: Record<string, string> = {};
    if (policy.server.bearer) headers.Authorization = `Bearer ${secrets.get(policy.server.bearer) ?? ''}`;
    const encrypted = policy.server.bearer ? undefined : loginIsEncrypted(s.loginFile);
    if (encrypted !== undefined) say(encrypted ? 'ok' : 'warn', encrypted ? 'the stored login is encrypted' : 'the stored login is a plain file that only your user can read; where the system has a keystore, log in again to store it encrypted');
    const tokens = policy.server.bearer ? undefined : openTokens(s.loginFile, s.url, pinnedFetch(policy.server.allowPrivateNetwork), () => {});
    const up = createHttpUpstream({ url: s.url, headers, tokens, onMessage: onLine, maxMessageBytes: policy.limits.maxMessageBytes, allowPrivateNetwork: policy.server.allowPrivateNetwork });
    sendLine = up.send;
    stop = () => void up.close();
  } else {
    const batch = batchHint(s.command!);
    if (batch) return say('fail', batch);
    let start;
    try {
      start = launch(s, policy, env);
    } catch (e) {
      return say('fail', (e as Error).message);
    }
    const child = spawn(start.command, start.args, { stdio: ['pipe', 'pipe', 'pipe'], env: start.env, cwd: start.cwd ?? s.penv.cwd, windowsVerbatimArguments: start.verbatim });
    let missing = false; // only this is looked for: what a server prints is not shown
    child.stderr.on('data', (d) => (missing ||= /ERR_MODULE_NOT_FOUND|Cannot find (module|package)/.test(String(d))));
    // A part can also be missing because an install script did not make it; `stop` says that. npm 10 marks half a download as whole, so it can be either.
    const left = () => leftOut([s.command!, ...s.commandArgs], start.env);
    half = () => {
      const why = cutOff([s.command!, ...s.commandArgs], policy.server.sandbox ? { HOME: privateHomeOf(s) } : start.env, missing);
      return why && left() ? `a part of it is missing. Run its install scripts first, as said below. If that does not help, ${why}` : why;
    };
    child.on('error', (e: NodeJS.ErrnoException) => ((gone = e.code === 'ENOENT' ? 'not found' : 'could not be started'), wake()));
    // A little later, so that what the server printed last is read first.
    child.on('exit', (code) => setTimeout(() => ((gone = `stopped with exit code ${code}`), wake()), 300));
    new LineReader(child.stdout, policy.limits.maxMessageBytes, () => {}).on('line', onLine);
    // A server that has already stopped closes its end: without this the write error would end doctor with no message.
    child.stdin.on('error', () => {});
    sendLine = (line) => child.stdin.write(line + '\n');
    stop = () => {
      stopTree(child);
      const without = left();
      if (without) say(gone && !replies.size ? 'fail' : 'info', without.text);
    };
  }
  // Windows can only end a program at once, and npx then keeps half a download as if it were whole. So a download gets its time.
  const downloads = s.command !== undefined && runnerPackages([s.command, ...s.commandArgs]).length > 0;
  const patience = s.patience ?? 20_000;
  const ask = async (id: number, method: string, params: unknown, waitMs = patience) => {
    const out = gate.fromClient(JSON.stringify({ jsonrpc: '2.0', id, method, params }));
    if (out.toServer) sendLine(out.toServer);
    const deadline = Date.now() + waitMs;
    while (!replies.has(id) && !gone && Date.now() < deadline) await new Promise<void>((r) => ((wake = r), setTimeout(r, 200)));
    return replies.get(id);
  };
  try {
    // 2026-07-28 servers answer server/discover; older ones get initialize, as the spec's
    // stdio backward-compatibility rules describe (any error or silence means "older").
    type Info = { name?: string; version?: string };
    const meta = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {}, 'io.modelcontextprotocol/clientInfo': { name: 'vantgate-doctor', version: '0' } };
    const discover = await ask(1, 'server/discover', { _meta: meta }, 5_000);
    const modern = (discover?.raw as { result?: { supportedVersions?: unknown } })?.result?.supportedVersions !== undefined;
    let hello = discover;
    let info: Info | undefined = (discover?.raw as { result?: { _meta?: Record<string, Info> } })?.result?._meta?.['io.modelcontextprotocol/serverInfo'];
    if (!modern) {
      const note = downloads ? setTimeout(() => process.stderr.write(`${process.stderr.isTTY ? '\r\x1b[K' : ''}The server is still being downloaded, as at a first start. Waiting up to 3 minutes...${process.stderr.isTTY ? '' : '\n'}`), 10_000) : undefined;
      hello = await ask(2, 'initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'vantgate-doctor', version: '0' } }, downloads ? 180_000 : patience);
      clearTimeout(note);
      if (!hello && gone === 'not found') return say('fail', batchHint(s.command!, env.PATH ?? env.Path) ?? `the program ${s.command} was not found, so the server could not be started; check that it is installed and on the PATH`);
      if (!hello && gone) return say('fail', `the server ${gone} before it answered; ${half() ?? 'run its command by hand to see what it prints'}`);
      if (!hello) return say('fail', downloads ? 'the server did not answer within 3 minutes; the network or the package registry may be slow' : `the server answered neither server/discover nor initialize within ${patience / 1000} seconds`);
      info = (hello.raw as { result?: { serverInfo?: Info } }).result?.serverInfo;
    }
    const refused = (hello!.raw as { error?: { message?: unknown } }).error;
    if (refused) {
      // Only our own sentence is shown: a server's error text does not go to the terminal.
      const ours = /^the server asks for a login; run: vantgate login --url \S+$/.exec(String(refused.message))?.[0];
      return say('fail', ours ?? 'the server answered the first request with an error, so its tools could not be checked');
    }
    const waited = pins.pending().has(VERSION);
    const seen = info && pins.checkServer({ name: info.name, version: info.version });
    say(
      hello!.passed?.includes('"error"') ? 'fail' : 'ok',
      `server: ${info ? `${info.name ?? '?'} ${info.version ?? '?'}` : '(it does not report serverInfo, so its version cannot be pinned)'}${seen === 'changed' ? ' (CHANGED since it was pinned; see vantgate pins)' : seen === 'updated' ? ` (updated since it was last used${waited ? '; it waited for your yes then, see vantgate pins' : ''})` : ''}, protocol ${modern ? '2026-07-28' : 'before 2026-07-28'}`,
    );
    if ((hello!.raw as { result?: { instructions?: unknown } }).result?.instructions && !JSON.parse(hello!.passed ?? '{}').result?.instructions) say('warn', "the server's instructions for the AI are held back (they look like an injection, or changed since they were approved; see vantgate pins)");
    if (hello!.passed?.includes('"error"')) return; // blocked as a whole, so its tools are not asked for
    if (!modern) sendLine(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }));
    const list = await ask(3, 'tools/list', modern ? { _meta: meta } : {});
    if (!list) return say('fail', `the server did not answer tools/list within ${patience / 1000} seconds`);
    const tools = (list.raw as { result?: { tools?: { name: string; inputSchema?: unknown }[] } }).result?.tools ?? [];
    const all = tools.map((t) => t.name);
    const kept = new Set((JSON.parse(list.passed ?? '{}').result?.tools ?? []).map((t: { name: string }) => t.name));
    for (const name of all) {
      if (otherTools.has(name)) say('warn', `tool ${name}: another server in this settings folder has a tool with the same name, so a call meant for one may reach the other`);
      const rule = policy.tools.get(name);
      const learning = policy.learnUntil !== undefined && Date.now() < policy.learnUntil;
      if (!rule && policy.default === 'deny' && learning && kept.has(name)) say('info', `tool ${name}: not in the policy; allowed and recorded while learning mode is on, blocked and hidden after it`);
      else if (!rule && policy.default === 'deny' && !learning) say('info', `tool ${name}: not in the policy, so blocked and hidden`);
      else if (rule?.action === 'deny') say('info', `tool ${name}: denied by the policy, so hidden`);
      else if (!kept.has(name)) say('warn', `tool ${name}: hidden (its definition looks like an injection, changed since it was pinned, appeared after the list was approved, or copies another server's tool; see vantgate pins)`);
      else if (!rule) say('warn', `tool ${name}: not in the policy, so allowed`);
      else
        say('ok', `tool ${name}: allowed${rule.args.size ? ` with rules on ${[...rule.args.keys()].join(', ')}` : ''}${rule.source ? ', untrusted source' : ''}${rule.private ? ', private data' : ''}${rule.sink ? ', sends data out' : ''}${rule.perMinute ? `, at most ${rule.perMinute} calls a minute` : ''}`);
    }
    const box = s.command ? policy.server.sandbox : undefined;
    if (box && !box.read.length && !box.write.length) {
      const take = tools.filter((t) => Object.keys((t.inputSchema as { properties?: object })?.properties ?? {}).some((a) => PATH_ARG.test(a))).map((t) => t.name);
      if (take.length) say('warn', `${take.length} of its tools ${take.length === 1 ? 'takes' : 'take'} a path (${take.slice(0, 3).join(', ')}), and the sandbox opens no folder of yours; if they work on your files, add the folder, such as write: ["/path/to/project"]`);
    }
    const lines = suggestLimits(tools.filter((t) => kept.has(t.name)), policy, s.url ? [] : s.commandArgs);
    if (lines.length) {
      say('info', 'allowed tools take paths or URLs with no limit on them. To limit them, replace these tools\' lines under "tools:" (check the folders, and put the real hosts in place of example.com):');
      for (const l of lines) say('info', `  ${l}`);
    }
  } finally {
    stop();
  }
}

const PATH_ARG = /^(path|paths|file|files|filename|filepath|dir|directory|source|destination|target|root)$|(path|_dir|Dir|directory)$/i;
const URL_ARG = /^(url|urls|uri|href|endpoint)$|(Url|_url)$/;

/**
 * One policy line per allowed tool whose path or URL arguments have no condition yet: its current
 * settings plus `under` (the folders named in the server command) or `hosts` (a placeholder to fill in).
 * Each line replaces that tool's line under `tools:`.
 */
export function suggestLimits(tools: { name: string; inputSchema?: unknown }[], policy: Policy, commandArgs: string[]): string[] {
  const folders = commandArgs.filter((a) => isAbsolute(a) && existsSync(a) && statSync(a).isDirectory());
  const out: string[] = [];
  for (const t of tools) {
    const rule = policy.tools.get(t.name);
    if (rule?.action === 'deny') continue;
    const props = (t.inputSchema as { properties?: Record<string, { type?: unknown; items?: { type?: unknown } }> })?.properties ?? {};
    const conds: string[] = [];
    for (const [arg, p] of Object.entries(props)) {
      if (rule?.args.has(arg)) continue;
      const stringy = p?.type === 'string' || (p?.type === 'array' && p.items?.type === 'string');
      if (!stringy || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(arg)) continue;
      if (PATH_ARG.test(arg) && folders.length) conds.push(`${arg}: { under: [${folders.map((f) => JSON.stringify(f)).join(', ')}] }`);
      else if (URL_ARG.test(arg)) conds.push(`${arg}: { hosts: [example.com] }`);
    }
    if (!conds.length) continue;
    const keep = rule ? [...rule.args].map(([a, r]) => `${a}: { ${[r.pattern && `pattern: ${JSON.stringify(r.pattern.source)}`, r.under && `under: ${JSON.stringify(r.under)}`, r.hosts && `hosts: ${JSON.stringify(r.hosts)}`].filter(Boolean).join(', ')} }`) : [];
    const flags = rule ? (['source', 'sink', 'private', 'confirm', 'backup'] as const).filter((f) => rule[f]).map((f) => `${f}: true`).concat(rule.perMinute ? [`perMinute: ${rule.perMinute}`] : []) : [];
    out.push(`${t.name}: { ${[...flags, `args: { ${[...keep, ...conds].join(', ')} }`].join(', ')} }${rule?.confirm === 'unless-read' ? ' # unless-read' : ''}`);
  }
  return out;
}
