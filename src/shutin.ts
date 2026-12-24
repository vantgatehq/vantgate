// `vantgate doctor --sandbox`: for each local server the one policy line that shuts it off from the user's files.
// A line is shown only after the server was started with exactly that line and offered the same tools as without it.

import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { basename, dirname, extname, isAbsolute, join, resolve } from 'node:path';
import { runnerPackages } from './configs.ts';
import { doctor } from './doctor.ts';
import { localCode } from './localcode.ts';
import { npmCache, npxFolder } from './packages.ts';
import { elsewhere, isInside } from './paths.ts';
import { printable } from './pins.ts';
import { loadPolicy, noPolicy, parsePolicy, type Policy } from './policy.ts';
import { hidesPath, type Sandbox, sandboxed } from './sandbox.ts';
import { privateHomeOf, realPath, type Setup } from './setup.ts';

// Whose login a server needs, by the name of its package, and where the maker's own tool keeps it. To read only: a
// changed ~/.kube/config or ~/.aws/config can start a program the next time the user runs kubectl or aws.
// shortcut: servers that keep a login of their own elsewhere in the home folder are not known here; the text says so.
const LOGINS: [RegExp, string[]][] = [
  [/kube|k8s|\bhelm\b/i, ['.kube']],
  [/\baws|\bamazon\b/i, ['.aws']],
  [/\bazure\b/i, ['.azure']],
  [/google-cloud|gcloud|cloud-run|bigquery/i, ['.config/gcloud']],
  [/\bfirebase\b/i, ['.config/gcloud', '.config/configstore/firebase-tools.json']],
];

/** What a server has to see of the user's: what its command names, its own code, and the login of the service it is for. Or why it should not be shut in. */
export function folderNeeds(s: Setup, policy: Policy): { read: string[]; write: string[]; login: string[] } | { no: string } {
  if (s.url || !s.command) return { no: 'it runs on another computer, so none of its code runs here' };
  if (/^(docker|podman|nerdctl)(\.exe)?$/i.test(basename(s.command))) return { no: 'it already runs in a container' };
  const { home, cwd, platform } = s.penv;
  const read = new Set<string>();
  const write = new Set<string>();
  const holdsHome = (p: string) => isInside(realPath(home), realPath(p), platform);
  const code = localCode([s.command, ...s.commandArgs], cwd, true)?.folder;
  if (code !== undefined) {
    // Its packages lie next to its package.json, which can be some folders above the script.
    let top = code;
    while (!['package.json', 'pyproject.toml'].some((f) => existsSync(join(top, f))) && dirname(top) !== top) top = dirname(top);
    const own = dirname(top) === top || holdsHome(top) ? code : top;
    if (holdsHome(own)) return { no: `its code lies in ${own}, next to all your files; move it into a folder of its own` };
    read.add(own);
  }
  const given = [
    // --key=/home/me/.ssh/id, ./data. A bare word is not taken for a file that happens to have its name.
    ...s.commandArgs.map((a) => a.replace(/^--?[\w-]+=/, '')).filter((a) => isAbsolute(a) || /^\.{1,2}$|[\\/]|\.\w+$/.test(a)),
    // A folder such as ~/.config, which a variable can name as well, holds the logins of every program.
    ...policy.server.env.map((n) => s.given?.[n] ?? process.env[n] ?? '').filter((v) => isAbsolute(v) && !basename(v).startsWith('.')),
  ].map((a) => resolve(cwd, a));
  for (const p of given) {
    if (elsewhere(p) || !existsSync(p)) continue;
    if (holdsHome(p)) return { no: `it is given ${p}, which holds all your files; give it only the folder it works in` };
    if (statSync(p).isDirectory()) write.add(p);
    else if (hidesPath(p, home, platform) && ![...read].some((r) => isInside(p, r, platform))) read.add(p);
  }
  const login = LOGINS.flatMap(([name, at]) => (name.test(s.program) && !/\bdoc(s|umentation)?\b|knowledge/i.test(s.program) ? at.map((f) => join(home, f)).filter(existsSync) : []));
  for (const p of login) read.add(p);
  return { read: [...read].filter((p) => !write.has(p)), write: [...write], login };
}

const STARTS = /["'](?:node:)?(?:child_process|execa|cross-spawn|nano-spawn|tinyexec|simple-git|shelljs|zx|node-pty|node-machine-id|playwright|playwright-core|puppeteer|puppeteer-core|chrome-launcher)(?:\/[^"']*)?["']/;

/** The first file of a package that starts other programs; undefined when none does. Its dependencies are not read: nearly every one has some file that could. */
export function startsPrograms(folder: string): string | undefined {
  for (const e of readdirSync(folder, { withFileTypes: true, recursive: true })) {
    const at = join(e.parentPath, e.name);
    if (!e.isFile() || !/^\.[cm]?[jt]s$/.test(extname(e.name)) || /[\\/]node_modules[\\/]/.test(at.slice(folder.length))) continue;
    if (statSync(at).size > 5e7 || STARTS.test(readFileSync(at, 'utf8'))) return at.slice(folder.length + 1);
  }
}

/** Windows: why a server that started well may still stop answering later. Node in the container cannot read the output of a program it starts (see winbox.ts). */
export function windowsDoubt(s: Setup, privateHome: string): string | undefined {
  const cmd = [s.command!, ...s.commandArgs];
  const packages = runnerPackages(cmd);
  if (packages.length ? packages.every((p) => p.ecosystem === 'PyPI') : /^(python[\d.]*|py|uv)(\.exe)?$/i.test(basename(s.command!))) return undefined;
  const cache = npmCache({ LOCALAPPDATA: join(privateHome, 'AppData', 'Local') }, 'win32');
  const folder = packages.length ? join(npxFolder(cache, packages.map((p) => p.spec)), 'node_modules', packages[0]!.name) : localCode(cmd, s.penv.cwd, true)?.folder;
  if (!folder || !existsSync(folder)) return 'its code was not found, so it is not known whether it starts other programs; on Windows such a call would never return in the sandbox';
  const file = startsPrograms(folder);
  return file && `it can start other programs (${file}), and on Windows such a call never returns in the sandbox: the server would hang`;
}

// Names of tools are the server's text: a line break in one must not look like a line of this report.
const oneLine = (s: string) => s.replace(/\s+/g, ' ');
const list = (paths: string[]) => paths.map((p) => JSON.stringify(p)).join(', ');
/** The line for `server.sandboxes`. Always with the network: whether a server can do without is not seen from its start. */
export const boxLine = (program: string, box: { read: string[]; write: string[] }) =>
  `${JSON.stringify(program)}: { ${[box.read.length && `read: [${list(box.read)}]`, box.write.length && `write: [${list(box.write)}]`, 'network: true'].filter(Boolean).join(', ')} }`;
const parsed = (line: string, program: string): Sandbox => parsePolicy(`server:\n  sandboxes:\n    ${line}\n`, program).server.sandbox!;

/** Whether this computer lets a program run in the sandbox at all; else why not. */
function noSandbox(s: Setup): string | undefined {
  if (process.platform === 'win32') return undefined; // nothing to install; each server says what is wrong
  const privateHome = join(s.dir, 'sandbox', 'check');
  try {
    const l = sandboxed({ read: [], write: [], network: false }, { command: process.execPath, args: ['--version'], env: { PATH: process.env.PATH ?? '', HOME: s.penv.home } }, { platform: process.platform, home: s.penv.home, cwd: s.penv.cwd, own: [s.dir], privateHome });
    const r = spawnSync(l.command, l.args, { env: l.env, cwd: l.cwd, encoding: 'utf8', timeout: 20_000 });
    if (r.status !== 0) return `This system does not let the sandbox start (${(r.stderr ?? '').trim().split('\n')[0] || r.error?.message || `exit code ${r.status}`}). On Ubuntu 23.10 and later, AppArmor needs a profile for bwrap that allows user namespaces.`;
  } catch (e) {
    return (e as Error).message;
  } finally {
    rmSync(privateHome, { recursive: true, force: true });
  }
}

/** Starts a server and reads its report: the tools it offers, what failed, and the remark on tools that take paths. */
async function tried(one: Setup, box?: Sandbox) {
  const s = { ...one, patience: 120_000 };
  const tools = new Set<string>();
  let fail: string | undefined;
  let paths: string | undefined;
  await doctor(s, (line) => {
    const tool = /^\[[^\]]*\] tool (.+?): /s.exec(line)?.[1];
    if (tool) tools.add(tool);
    if (line.startsWith('[FAIL] ') && !/\(CHANGED since/.test(line)) fail ??= line.slice(7);
    paths ??= /^\[warn\] (\d+ of its tools takes? a path .*)$/s.exec(line)?.[1];
  }, true, box);
  return { tools, fail, paths };
}

export async function sandboxHelp(main: Setup, servers: { name: string; setup: Setup }[], out: (line: string) => void, step: (text: string) => void): Promise<number> {
  if (!existsSync(main.policyFile)) throw new Error(noPolicy(main.policyFile));
  const short = (p: string) => (isInside(p, main.penv.home, main.penv.platform) ? `~${p.slice(main.penv.home.length)}` : p);
  const no: [string, string][] = [];
  const good: { program: string; line: string; names: string[]; says: string[] }[] = [];
  let ready = 0;
  const cannot = noSandbox(main);
  // Two entries for one program share a line: it has to hold for both.
  const programs = new Map<string, { name: string; setup: Setup }[]>();
  for (const x of servers) programs.set(x.setup.program, [...(programs.get(x.setup.program) ?? []), x]);
  let i = 0;
  for (const [program, of] of programs) {
    const names = of.map((x) => oneLine(x.name));
    const policy = loadPolicy(main.policyFile, program);
    if (policy.server.sandbox) {
      ready += of.length;
      continue;
    }
    const needs = of.map((x) => folderNeeds(x.setup, policy));
    const refused = needs.find((n) => 'no' in n);
    if (refused) {
      no.push([names.join(', '), refused.no]);
      continue;
    }
    if (cannot) continue;
    const all = needs as Exclude<(typeof needs)[number], { no: string }>[];
    const write = [...new Set(all.flatMap((n) => n.write))];
    const read = [...new Set(all.flatMap((n) => n.read))].filter((p) => !write.includes(p));
    const login = new Set(all.flatMap((n) => n.login));
    const line = boxLine(program, { read, write });
    const box = parsed(line, program);
    let why: string | undefined;
    let paths: string | undefined;
    for (const { name, setup } of of) {
      step(`Starting ${printable(oneLine(name))}, then once more in the sandbox (${++i} of ${servers.length}; the first time it is downloaded again)...`);
      const open = await tried(setup);
      if (open.fail) {
        why = `it was not tried, because without a sandbox it does not start here either: ${open.fail}`;
        break;
      }
      const shut = await tried(setup, box);
      paths ??= shut.paths;
      const lost = [...open.tools].filter((t) => !shut.tools.has(t));
      why = shut.fail ? `it does not work in the sandbox: ${shut.fail}${login.size ? `. It may have to write in ${[...login].map(short).join(', ')}, which is not recommended: it could change there what your own programs log in with or start` : ''}${process.platform === 'win32' ? '. A program in C:\\Program Files, npx for one, can run in the sandbox only after an administrator allowed it once: see "icacls" in the guide' : ''}` : lost.length ? `in the sandbox ${lost.length} of its ${open.tools.size} tools are missing (${lost.slice(0, 3).join(', ')})` : process.platform === 'win32' ? windowsDoubt(setup, privateHomeOf(setup)) : undefined;
      if (why) break;
    }
    if (why) {
      no.push([names.join(', '), why]);
      continue;
    }
    const opens = [...write.map((p) => short(p)), ...read.map((p) => `${short(p)} (to read${login.has(p) ? '; the login of its own service' : ''})`)];
    good.push({ program, line, names, says: [`sees ${opens.length ? `only ${opens.join(', ')}` : 'none of your files'}`, ...(paths ? [paths] : [])] });
  }
  step('');
  const rest = servers.length - ready;
  const yes = good.reduce((n, g) => n + g.names.length, 0);
  const say = (text: string) => out(printable(text));
  if (cannot) say(`No server can be shut in yet. ${cannot}`);
  else if (yes) {
    say(`${rest === 1 ? 'This server' : `${yes} of ${rest} servers`} can run in a sandbox, away from your files and keys. ${yes === 1 ? 'It' : 'Each'} was just started in it and offered all its tools.`);
    const text = readFileSync(main.policyFile, 'utf8');
    const under = /^ +sandboxes:/m.test(text) ? 2 : /^server:/m.test(text) ? 1 : 0;
    say(`To turn it on, add this to ${main.policyFile}${under ? `, below its line "${under === 2 ? 'sandboxes:' : 'server:'}"` : ''}, and restart your AI apps:`);
    say('');
    if (under < 1) say('server:');
    if (under < 2) say('  sandboxes:');
    for (const g of good) say(`    ${g.line}`);
    say('');
    for (const g of good) say(`${g.names.join(', ')}: ${oneLine(g.says.join('. '))}`);
    say('');
    say('In the sandbox a server starts with an empty home folder of its own: one that kept a login of its own in yours has to log in again. Only the start was tried, not the calls. To undo it, delete the line.');
  } else if (rest) say(rest === 1 ? 'This server is not recommended for a sandbox.' : `None of ${ready ? 'the other' : 'your'} ${rest} servers is recommended for a sandbox.`);
  if (no.length) {
    say('');
    say('Not recommended, or not tried:');
    for (const [name, why] of no) say(`${name}: ${oneLine(why)}`);
  }
  if (ready) say(`${rest ? '\n' : ''}${ready} already ${ready === 1 ? 'runs' : 'run'} in a sandbox.`);
  return cannot ? 1 : 0;
}
