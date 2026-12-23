// `vantgate setup`: puts every server in the user's own MCP client configs behind vantgate in one step,
// with a policy that starts in learning mode, so nothing the user relies on stops working on the first day.
// `--undo` takes vantgate out again. Without --write it only says what it would do.

import { copyFileSync, constants, existsSync, readFileSync, realpathSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { delimiter, join } from 'node:path';
import { isMap, parseDocument } from 'yaml';
import { behindVantgate, isToml, parseConfig, serversIn, unwrapConfig, userFiles, wrapConfig } from './configs.ts';
import { setLearning } from './learn.ts';
import { parsePolicy } from './policy.ts';
import { locationProblems, makeStateDir, type Setup } from './setup.ts';
import { parseToml } from './toml.ts';

const NEW_POLICY = `# Created by "vantgate setup". Until learnUntil, tools that are not listed under "tools" are allowed and
# logged; every other protection is on. Then "vantgate learn" suggests entries from the tools you used.
# All settings: https://github.com/vantgatehq/vantgate/blob/main/vantgate.example.yaml
version: 1
default: deny
tools: {}
`;

/** Adds environment variable names to the policy's server.env, keeping its comments. */
export function passEnv(policyText: string, names: string[]): string {
  const doc = parseDocument(policyText);
  if (!isMap(doc.contents)) doc.contents = doc.createNode({}) as never;
  const policy = parsePolicy(policyText);
  // A name listed as a secret is already handed over, from secrets.env.
  const missing = names.filter((n) => !policy.server.env.includes(n) && !policy.server.secrets.includes(n));
  if (!missing.length) return policyText;
  doc.setIn(['server', 'env'], [...policy.server.env, ...missing]);
  const text = doc.toString();
  parsePolicy(text);
  return text;
}

const onPath = (name: string, env: NodeJS.ProcessEnv, platform: NodeJS.Platform) =>
  (env.PATH ?? env.Path ?? '').split(delimiter).some((d) => d && (platform === 'win32' ? ['.cmd', '.exe'] : ['']).some((ext) => existsSync(join(d, name + ext))));

const NETWORK = /^((https?|all|no)_proxy|node_extra_ca_certs|ssl_cert_(file|dir)|requests_ca_bundle)$/i;

/**
 * The variables that say how this computer reaches the network. A server started through npx or uvx downloads itself
 * first, so without them it never answers behind a company proxy. `held`: proxy addresses with a user name or password in them.
 */
export function networkEnv(env: NodeJS.ProcessEnv): { pass: string[]; held: string[] } {
  const set = Object.keys(env).filter((n) => env[n] && NETWORK.test(n)).sort();
  const held = set.filter((n) => /^(https?|all)_proxy$/i.test(n) && env[n]!.includes('@'));
  return { pass: set.filter((n) => !held.includes(n)), held };
}

/** Writes through a symbolic link, keeps the file's mode, and never leaves half a file behind. */
function replaceFile(file: string, text: string, mode?: number) {
  const target = existsSync(file) ? realpathSync(file) : file;
  const tmp = `${target}.${process.pid}.tmp`;
  writeFileSync(tmp, text, { mode: mode ?? statSync(target).mode });
  renameSync(tmp, target);
}

export interface OnboardResult {
  lines: string[];
  changed: boolean;
  /** For the audit log. */
  event?: Record<string, unknown>;
}

export function onboard(s: Setup, { write, undo, days }: { write: boolean; undo: boolean; days: number }): OnboardResult {
  const { home, platform, env } = s.penv;
  // A look without --write works before installing (npx vantgate setup); writing needs the command clients will start.
  const missing = !undo && !onPath('vantgate', env, platform);
  if (missing && write) throw new Error('the command "vantgate" is not on your PATH, so clients could not start it; install it first: npm install -g vantgate');
  const lines: string[] = [];
  const envNames = new Set<string>();
  const logins: string[] = [];
  const jobs: { file: string; before: string; after: string }[] = [];
  let servers = 0;
  for (const file of userFiles(home, platform, env)) {
    if (!existsSync(file)) continue;
    const before = readFileSync(file, 'utf8');
    if (isToml(file)) {
      // Codex and Grok: said, not changed, because rewriting TOML would lose the user's comments.
      let found: string[] | undefined;
      try {
        found = serversIn(parseToml(before)).filter(({ spec }) => (behindVantgate(spec) !== undefined) === undo).map(({ name }) => name);
      } catch {
        // said below
      }
      if (found && !found.length) continue;
      lines.push(file, `  ${found ? `${found.join(', ')}: left as ${found.length > 1 ? 'they are' : 'it is'}, setup does not change TOML files` : 'not read: not valid TOML'}; see "Codex and Grok" in USAGE.md to ${undo ? 'take a server out' : 'put a server behind vantgate'} by hand`);
      servers++; // so it does not say there are none
      continue;
    }
    lines.push(file);
    try {
      // A server that may read the state folder could switch vantgate off, so vantgate would refuse to start in front of it.
      const reason = (inner: string[]) => (locationProblems({ ...s, penv: { ...s.penv, cwd: home }, commandArgs: inner.slice(1) }).length ? `is given a folder that holds vantgate's own settings (${s.dir}); give it a narrower folder first` : undefined);
      const r = undo ? unwrapConfig(before, file) : wrapConfig(before, platform, reason);
      for (const n of r.wrapped) lines.push(`  ${n}: ${write ? '' : 'would '}${undo ? (write ? 'taken out of vantgate' : 'be taken out of vantgate') : write ? 'put behind vantgate' : 'be put behind vantgate'}`);
      for (const k of r.skipped) lines.push(`  ${k.name}: left as it is, ${k.reason}`);
      if (!r.wrapped.length && !r.skipped.length) lines.push(undo ? '  nothing behind vantgate' : '  nothing to do');
      if (r.wrapped.length) jobs.push({ file, before, after: r.text });
      servers += serversIn(parseConfig(before).data).length;
      if (!undo)
        for (const { spec } of serversIn(parseConfig(r.text).data)) {
          const v = behindVantgate(spec);
          if (!v) continue;
          if (v.url) logins.push(v.url);
          else if (typeof spec.env === 'object' && spec.env !== null) for (const n of Object.keys(spec.env)) if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(n)) envNames.add(n);
        }
    } catch (e) {
      lines.push(`  not changed: ${(e as Error).message}`);
      servers++; // unread, so do not say there are none
    }
  }
  if (!lines.length) return { lines: ['no MCP client configs found (looked for Claude Code, Claude Desktop, Cursor, Gemini CLI, Windsurf, VS Code, Cline, Codex and Grok)'], changed: false };

  // The policy goes first: a client that starts vantgate without one gets no server at all.
  let policy: string | undefined;
  if (!undo && (jobs.length || envNames.size)) {
    const { pass, held } = networkEnv(env);
    for (const n of pass) envNames.add(n);
    const fresh = !existsSync(s.policyFile);
    const now = fresh ? setLearning(NEW_POLICY, new Date(Date.now() + days * 864e5)) : readFileSync(s.policyFile, 'utf8');
    const next = passEnv(now, [...envNames].sort());
    if (fresh || next !== now) policy = next;
    lines.push(`${s.policyFile}`);
    if (fresh) lines.push(`  ${write ? 'created' : 'would be created'}, in learning mode for ${days} days: tools are allowed and logged, every other protection is on${next === now ? '' : `; your servers get the environment variables they need: ${[...envNames].sort().join(', ')}`}`);
    else lines.push(next === now ? '  your policy is kept as it is' : `  ${write ? 'now passes' : 'would also pass'} the environment variables your servers use: ${[...envNames].sort().join(', ')}`);
    const kept = held.filter((n) => !parsePolicy(next).server.env.includes(n));
    if (kept.length) lines.push(`  not passed on, because the address holds a user name or password: ${kept.join(', ')}. A server that has to download something needs it; to allow that, add the name to server.env in this file`);
    if (!fresh && parsePolicy(now).learnUntil === undefined && parsePolicy(now).default === 'deny') lines.push('  it blocks tools it does not list; to learn them from use: vantgate learn --start');
  }
  if (!write) {
    lines.push(jobs.length || policy !== undefined ? `Nothing was changed. ${missing ? 'Install it first (npm install -g vantgate), close' : 'Close'} your MCP clients, then run: vantgate setup ${undo ? '--undo ' : ''}--write` : servers || undo ? 'Nothing to change.' : 'These files have no MCP servers yet. Add one in your client (for Claude Code: claude mcp add <name> -- <server command>), then run vantgate setup again.');
    return { lines, changed: false };
  }
  makeStateDir(s.dir);
  if (policy !== undefined) replaceFile(s.policyFile, policy, 0o600);
  for (const { file, before, after } of jobs) {
    // Clients rewrite these files themselves (Claude Code does so all the time).
    if (readFileSync(file, 'utf8') !== before) {
      lines.push(`${file} changed while it was being read; close the client and run this again`);
      continue;
    }
    let backup = `${file}.before-vantgate${undo ? '-undo' : ''}`;
    if (existsSync(backup)) backup += `-${Date.now()}`;
    copyFileSync(file, backup, constants.COPYFILE_EXCL);
    replaceFile(file, after);
    lines.push(`old file kept: ${backup}`);
  }
  if (jobs.length) {
    lines.push('Restart your MCP clients.');
    if (!undo) {
      for (const url of new Set(logins)) lines.push(`If ${new URL(url).host} needs a login: vantgate login --url ${new URL(url).search ? '<its address>' : url}`); // a query may hold a key
      lines.push('To check that every server starts behind vantgate: vantgate doctor');
      lines.push(`After a few days of normal use: vantgate learn, then vantgate learn --write. To go back: vantgate setup --undo --write`);
    }
  }
  return { lines, changed: jobs.length > 0 || policy !== undefined, event: { event: 'policy-change', via: 'setup', undo: undo || undefined, files: jobs.length, env: [...envNames].sort() } };
}
