// `vantgate setup`: puts every server in the user's own MCP client configs behind vantgate in one step,
// with a policy that starts in learning mode, so nothing the user relies on stops working on the first day.
// `--undo` takes vantgate out again. Without --write it only says what it would do.

import { closeSync, existsSync, fchmodSync, fchownSync, fsyncSync, mkdirSync, openSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, type Stats, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { isMap, parseDocument } from 'yaml';
import { behindVantgate, byHand, guide, isToml, readConfig, serversIn, unwrapConfig, unwrapToml, userFiles, wrapConfig, wrapToml } from './configs.ts';
import { linkedTo } from './held.ts';
import { folderOnPath, launcherText } from './launcher.ts';
import { setLearning } from './learn.ts';
import { withFolderLock } from './lock.ts';
import { plain, plainPath } from './names.ts';
import { parsePolicy } from './policy.ts';
import { locationProblems, makeStateDir, type Setup } from './setup.ts';
import { parseToml } from './toml.ts';

const NO_SERVERS = "Add one in your client (for Claude Code: claude mcp add <name> -- <server command>), then run vantgate setup again. For the servers in a project's own .mcp.json: vantgate wrap .mcp.json";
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

/** The text of a file, or an error when writing it back would change bytes (UTF-16, or an old code page). */
export function readText(file: string): string {
  const raw = readFileSync(file);
  const text = raw.toString('utf8');
  if (!Buffer.from(text).equals(raw)) throw new Error('it is not UTF-8 text; save it as UTF-8 in your editor first');
  return text;
}

/** Writes a file as a whole: whoever is stopped in between leaves the old one or the new one. */
function put(file: string, text: string, mode: number, like?: Stats, last = () => {}, tmp = `${file}.vantgate-tmp`) {
  rmSync(tmp, { force: true }); // from a run that was stopped
  try {
    const fd = openSync(tmp, 'wx', 0o600);
    try {
      writeFileSync(fd, text);
      fsyncSync(fd); // or a power cut could leave the new name with nothing in it
      // By the open file and not by its name, which whoever owns the folder can give to a link meanwhile.
      fchmodSync(fd, mode & 0o777);
      // Run with sudo, the file still has to belong to its user.
      if (like && process.getuid && (like.uid !== process.getuid() || like.gid !== process.getgid!())) fchownSync(fd, like.uid, like.gid);
    } finally {
      closeSync(fd);
    }
    for (let left = 10; ; left--) {
      last();
      try {
        renameSync(tmp, file);
        return;
      } catch (e) {
        // Windows, while another program reads the file.
        if (process.platform !== 'win32' || !left) throw e;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
      }
    }
  } catch (e) {
    rmSync(tmp, { force: true });
    throw e;
  }
}

/**
 * Replaces a client's config, through a symbolic link too, and returns the name of the copy of the old one.
 * Throws, with the file as it was, when it is read-only or no longer holds `before`.
 */
export function replaceConfig(file: string, before: string, after: string, suffix: string): string {
  const link = linkedTo(file);
  if (link) throw new Error(`${link} is a link that another account made to a file it does not own`);
  const target = realpathSync(file);
  // Beside the link, not beside what it points to: that is where Claude Code makes it.
  return withFolderLock(file, () => {
    const st = statSync(target);
    if (!(st.mode & 0o200)) throw new Error('it is read-only');
    const check = () => {
      if (readText(target) !== before) throw new Error('it changed while it was being read; close the client and run this again');
    };
    check();
    let backup = `${file}.before-vantgate${suffix}`;
    if (existsSync(backup) && readFileSync(backup, 'utf8') !== before) backup += `-${Date.now()}`;
    if (!existsSync(backup)) put(backup, before, st.mode, st, undefined, `${file}.vantgate-tmp`);
    // shortcut: a client that takes no lock and writes in the moment between this check and the rename loses that write.
    put(target, after, st.mode, st, check);
    return backup;
  });
}

/** The copies kept of a config before servers were put behind vantgate, newest first. */
function keptCopies(file: string): string[] {
  const base = `${basename(file)}.before-vantgate`;
  return readdirSync(dirname(file))
    .filter((n) => n.startsWith(base) && !n.startsWith(`${base}-undo`))
    .flatMap((n) => {
      const st = statSync(join(dirname(file), n), { throwIfNoEntry: false });
      return st?.isFile() ? [{ at: st.mtimeMs, text: readFileSync(join(dirname(file), n), 'utf8') }] : []; // no folder or broken link of that name keeps a server behind vantgate
    })
    .sort((a, b) => b.at - a.at)
    .map((c) => c.text);
}

/** What was found and done, for the short form a terminal gets (summary.ts). The lines say the same at length. */
export interface Facts {
  undo: boolean;
  write: boolean;
  /** An app has `vantgate mcp`, the entry of the MCP registry, which protects nothing. */
  own?: boolean;
  /** With `undo`: what the user put in without setup, so setup leaves it, and how to take it out. */
  stays?: { what: string; folder?: string; how: string }[];
  /** The command "vantgate" is not installed yet. */
  missing: boolean;
  files: { file: string; put: string[]; already: string[]; left: { name: string; reason: string }[]; problem?: string }[];
  policy?: { file: string; fresh: boolean; next: boolean; env: string[]; notes: string[]; learnUntil?: number };
  backups: string[];
  logins: string[];
}

export interface OnboardResult {
  lines: string[];
  facts: Facts;
  changed: boolean;
  /** Configs that should have been changed and were not. */
  failed: number;
  /** For the audit log. */
  event?: Record<string, unknown>;
}

/** The Claude Code plugin, from Claude Code's own list. A list that cannot be read says nothing: this is only a hint. */
function pluginStays(home: string, env: NodeJS.ProcessEnv): NonNullable<Facts['stays']> {
  try {
    const { plugins } = JSON.parse(readText(join(env.CLAUDE_CONFIG_DIR || join(home, '.claude'), 'plugins', 'installed_plugins.json')));
    return Object.entries(plugins as Record<string, { scope?: unknown; projectPath?: unknown }[]>).filter(([id]) => /^vantgate@[\w.-]+$/.test(id)).flatMap(([id, of]) => of.map((p) => {
      const scope = p.scope === 'project' || p.scope === 'local' ? p.scope : 'user';
      return { what: 'the Claude Code plugin, which goes on checking commands', folder: typeof p.projectPath === 'string' ? plainPath(p.projectPath) : undefined, how: `claude plugin uninstall ${id} --scope ${scope}` };
    }));
  } catch {
    return [];
  }
}
/** How to take a server out of an app's config. A name that a shell could read as more than a name is not put into a command. */
function removal(file: string, name: string, project: string | undefined): string {
  if (/^\w[\w.-]*$/.test(name)) {
    if (basename(file) === '.claude.json') return `claude mcp remove ${name} --scope ${project === undefined ? 'user' : 'local'}`;
    if (/[\\/]\.codex[\\/]config\.toml$/.test(file)) return `codex mcp remove ${name}`;
  }
  return `delete "${plain(name)}" from ${file}`;
}

export function onboard(s: Setup, { write, undo, days }: { write: boolean; undo: boolean; days: number }): OnboardResult {
  const { home, platform, env } = s.penv;
  // A look without --write works before installing (npx vantgate setup); writing needs the command clients will start.
  const missing = !undo && !folderOnPath('vantgate', env, platform);
  const starter = undo ? undefined : launcherText(env, platform);
  const program = starter && join(s.dir, 'bin', 'vantgate');
  if (missing && write) throw new Error('the command "vantgate" is not on your PATH, so clients could not start it; install it first: npm install -g vantgate');
  const lines: string[] = [];
  const stays = undo ? pluginStays(home, env) : [];
  const facts: Facts = { undo, write, missing, files: [], backups: [], logins: [], stays };
  const staysText = () => stays.map((x) => `Still there, because setup did not put it in: ${x.what}. To take it out${x.folder ? `, in ${x.folder}` : ''}: ${x.how}`);
  const envNames = new Set<string>();
  const logins: string[] = [];
  const jobs: { file: string; before: string; after: string }[] = [];
  let servers = 0;
  for (const file of userFiles(home, platform, env)) {
    if (!existsSync(file)) continue;
    if (byHand(file)) {
      const before = readFileSync(file, 'utf8');
      let found: string[] | undefined;
      try {
        found = serversIn(parseToml(before)).filter(({ spec }) => (behindVantgate(spec) !== undefined) === undo).map(({ name }) => plain(name));
      } catch {
        // said below
      }
      if (found && !found.length) continue;
      const see = `see ${guide('codex-and-grok')} to ${undo ? 'take a server out' : 'put a server behind vantgate'} by hand`;
      facts.files.push({ file, put: [], already: [], left: (found ?? []).map((name) => ({ name, reason: `setup does not change this file; ${see}` })), problem: found ? undefined : `not read, because it is not valid TOML; ${see}` });
      lines.push(file, `  ${found ? `${found.join(', ')}: left as ${found.length > 1 ? 'they are' : 'it is'}, setup does not change this file` : 'not read: not valid TOML'}; ${see}`);
      servers++; // so it does not say there are none
      continue;
    }
    lines.push(file);
    const seen: Facts['files'][number] = { file, put: [], already: [], left: [] };
    facts.files.push(seen);
    try {
      const before = readText(file);
      // A server that may read the state folder could switch vantgate off, so vantgate would refuse to start in front of it.
      const reason = (inner: string[]) => (locationProblems({ ...s, penv: { ...s.penv, cwd: home }, commandArgs: inner.slice(1) }).length ? `is given a folder that holds vantgate's own settings (${s.dir}); give it a narrower folder first` : undefined);
      const toml = isToml(file);
      // Codex starts a server without the variables that say where the state folder is and how to reach the network.
      const proxied = Object.values(networkEnv(env)).some((names) => names.length);
      const tomlReason = (inner: string[]) => (inner.length ? reason(inner) : proxied ? `is a remote server, and Codex does not hand vantgate the proxy settings of this computer; see ${guide('codex-and-grok')}` : undefined);
      const r = toml ? (undo ? unwrapToml(before) : wrapToml(before, platform, tomlReason, env.VANTGATE_HOME || env.XDG_STATE_HOME ? ['--dir', s.dir] : [], program)) : undo ? unwrapConfig(before, file, platform, keptCopies(file)) : wrapConfig(before, platform, reason, program);
      for (const n of r.wrapped) lines.push(`  ${plain(n)}: ${write ? '' : 'would '}${undo ? (write ? 'taken out of vantgate' : 'be taken out of vantgate') : write ? 'put behind vantgate' : 'be put behind vantgate'}`);
      for (const k of r.skipped) lines.push(`  ${plain(k.name)}: left as it is, ${k.reason}`);
      if (!r.wrapped.length && !r.skipped.length) lines.push(undo ? '  nothing behind vantgate' : '  nothing to do');
      seen.put = r.wrapped.map((n) => plain(n));
      seen.left = r.skipped.map((k) => ({ name: plain(k.name), reason: k.reason }));
      const alone = (w: ReturnType<typeof behindVantgate>) => w && !w.url && !w.inner.length;
      const there = serversIn(readConfig(file, before)).map(({ name, spec, project }) => ({ name, project, w: behindVantgate(spec) }));
      const own = there.filter(({ w }) => alone(w));
      facts.own ||= own.length > 0;
      if (undo) for (const { name, project } of own) {
        const how = removal(file, name, project);
        const folder = project === undefined ? undefined : plainPath(project);
        if (!stays.some((x) => x.how === how && x.folder === folder)) stays.push({ what: `${plain(name)}, the entry that runs vantgate mcp`, folder, how });
      }
      seen.already = there.filter(({ w }) => w && !alone(w)).map(({ name }) => plain(name)).filter((n) => !seen.put.includes(n) && !seen.left.some((l) => l.name === n));
      if (r.wrapped.length) jobs.push({ file, before, after: r.text });
      servers += serversIn(readConfig(file, before)).length;
      if (!undo)
        for (const { spec } of serversIn(readConfig(file, r.text))) {
          const v = behindVantgate(spec);
          if (!v) continue;
          if (v.url) logins.push(v.url);
          // env_vars: names of the user's own variables that Codex hands to the server.
          const own = Array.isArray(spec.env_vars) ? spec.env_vars.map((e) => String((e as { name?: unknown }).name ?? e)) : [];
          if (!v.url) for (const n of [...(typeof spec.env === 'object' && spec.env !== null ? Object.keys(spec.env) : []), ...own]) if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(n)) envNames.add(n);
        }
    } catch (e) {
      lines.push(`  not changed: ${(e as Error).message}`);
      seen.problem = `not changed: ${(e as Error).message}`;
      servers++; // unread, so do not say there are none
    }
  }
  if (!lines.length) return { lines: ['no MCP client configs found (looked for Claude Code, Claude Desktop, Cursor, Gemini CLI, Windsurf, VS Code, GitHub Copilot, Cline, Codex and Grok)', ...(undo ? staysText() : [NO_SERVERS])], facts, changed: false, failed: 0 };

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
    const p = parsePolicy(next);
    facts.policy = { file: s.policyFile, fresh, next: next !== now, env: [...envNames].sort(), notes: [] };
    if (kept.length) facts.policy.notes.push(`Not passed on, because the address holds a user name or password: ${kept.join(', ')}. A server that has to download something needs it; to allow that, add the name to server.env in this file`);
    if (!fresh && (p.learnUntil ?? 0) < Date.now() && p.default === 'deny') facts.policy.notes.push('Tools that are not in your policy are blocked. To learn them from use: vantgate learn --start');
    if (kept.length) lines.push(`  not passed on, because the address holds a user name or password: ${kept.join(', ')}. A server that has to download something needs it; to allow that, add the name to server.env in this file`);
    if (!fresh && (parsePolicy(now).learnUntil ?? 0) < Date.now() && parsePolicy(now).default === 'deny') lines.push('  it blocks tools it does not list; to learn them from use: vantgate learn --start');
  }
  // The same moment that `vantgate learn --start` and `vantgate doctor` name.
  const text = policy ?? (!undo && existsSync(s.policyFile) ? readFileSync(s.policyFile, 'utf8') : undefined);
  const learns = text === undefined ? undefined : parsePolicy(text);
  if (learns?.default === 'deny' && (learns.learnUntil ?? 0) > Date.now()) facts.policy = { ...(facts.policy ?? { file: s.policyFile, fresh: false, next: false, env: [], notes: [] }), learnUntil: learns.learnUntil };
  if (!write) {
    lines.push(jobs.length || policy !== undefined ? `Nothing was changed. ${missing ? 'Install it first (npm install -g vantgate), close' : 'Close'} your MCP clients, then run: vantgate setup ${undo ? '--undo ' : ''}--write` : servers || undo ? 'Nothing to change.' : `These files have no MCP servers yet. ${NO_SERVERS}`);
    lines.push(...staysText());
    return { lines, facts, changed: false, failed: 0 };
  }
  makeStateDir(s.dir);
  if (program) {
    mkdirSync(dirname(program), { recursive: true, mode: 0o700 });
    put(program, starter!, 0o700);
  }
  if (policy !== undefined) put(existsSync(s.policyFile) ? realpathSync(s.policyFile) : s.policyFile, policy, 0o600);
  let done = 0;
  for (const { file, before, after } of jobs) {
    try {
      const kept = replaceConfig(file, before, after, undo ? '-undo' : '');
      facts.backups.push(kept);
      lines.push(`old file kept: ${kept}`);
      done++;
    } catch (e) {
      lines.push(`NOT changed: ${file}: ${(e as Error).message}`);
      const seen = facts.files.find((x) => x.file === file)!;
      seen.problem = `not changed: ${(e as Error).message}`;
      seen.left.push(...seen.put.map((name) => ({ name, reason: 'its file was not changed' })));
      seen.put = [];
    }
  }
  if (done) {
    lines.push('Restart your MCP clients.');
    if (!undo) {
      facts.logins = [...new Set(logins)].map((url) => (new URL(url).search ? '<its address>' : url)); // a query may hold a key
      for (const url of new Set(logins)) lines.push(`If ${new URL(url).host} needs a login: vantgate login --url ${new URL(url).search ? '<its address>' : url}`);
      lines.push('To check that every server starts behind vantgate: vantgate doctor');
      lines.push(`After a few days of normal use: vantgate learn, then vantgate learn --write. To go back: vantgate setup --undo --write`);
    }
  }
  lines.push(...staysText());
  return { lines, facts, changed: done > 0 || policy !== undefined, failed: jobs.length - done, event: { event: 'policy-change', via: 'setup', undo: undo || undefined, files: done, env: [...envNames].sort() } };
}
