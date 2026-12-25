import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join, parse } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { openAudit } from '../src/audit.ts';
import { unwrapConfig, userFiles, wrapConfig } from '../src/configs.ts';
import { launcherText } from '../src/launcher.ts';
import { networkEnv, passEnv, replaceConfig } from '../src/onboard.ts';
import { parsePolicy } from '../src/policy.ts';
import { locationProblems, resolveSetup, stopTree } from '../src/setup.ts';

const root = join(import.meta.dirname, '..');
const CLI = process.env.VANTGATE_CLI ?? join(root, 'src/cli.ts');
const win = process.platform === 'win32';

/** A user account in a temp folder, with `vantgate` installed on its PATH. */
function account() {
  const home = mkdtempSync(join(tmpdir(), 'vantgate-home-'));
  const bin = join(home, 'bin');
  mkdirSync(bin);
  if (win) writeFileSync(join(bin, 'vantgate.cmd'), `@"${process.execPath}" "${CLI}" %*\r\n`);
  else {
    writeFileSync(join(bin, 'vantgate'), `#!/bin/sh\nexec "${process.execPath}" "${CLI}" "$@"\n`);
    chmodSync(join(bin, 'vantgate'), 0o755);
  }
  const state = join(home, 'state');
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: home, USERPROFILE: home, APPDATA: join(home, 'AppData', 'Roaming'), LOCALAPPDATA: join(home, 'AppData', 'Local'), VANTGATE_HOME: state };
  for (const n of [...networkEnv(env).pass, ...networkEnv(env).held]) delete env[n]; // the test machine's own network
  const pathKey = Object.keys(env).find((k) => k.toLowerCase() === 'path')!;
  env[pathKey] = bin + delimiter + env[pathKey];
  const [claude, desktop, cursor, , windsurf] = userFiles(home, process.platform, env) as [string, string, string, string, string];
  for (const f of [desktop, cursor, windsurf]) mkdirSync(dirname(f), { recursive: true });
  const run = (...a: string[]) => {
    const r = spawnSync(process.execPath, [CLI, ...a], { encoding: 'utf8', cwd: home, env });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  return { home, state, env, pathKey, claude, desktop, cursor, windsurf, run };
}

test('setup: wraps every client config, the wrapped server really works, and undo restores the files', async () => {
  const a = account();
  const fake = join(root, 'test', 'fake-server.ts');
  const claude = JSON.stringify({ numStartups: 7, mcpServers: { files: { command: process.execPath, args: [fake], env: { MY_TOKEN: 'value-not-to-print' } } }, projects: { '/p': { mcpServers: { deep: { type: 'http', url: 'https://mcp.example.com/mcp' } } } } }, null, 2);
  const cursor = '{\n\t"mcpServers": {\n\t\t"old": {\n\t\t\t"url": "https://a.example/sse"\n\t\t},\n\t\t"own": {\n\t\t\t"url": "https://b.example/mcp",\n\t\t\t"headers": {\n\t\t\t\t"Authorization": "Bearer x"\n\t\t\t}\n\t\t}\n\t}\n}\n';
  const windsurf = JSON.stringify({ mcpServers: { w: { serverUrl: 'https://w.example/mcp' } } }, null, 4) + '\n';
  writeFileSync(a.claude, claude, { mode: 0o600 });
  writeFileSync(a.cursor, cursor);
  writeFileSync(a.windsurf, windsurf);
  writeFileSync(a.desktop, '{ // mine\n "mcpServers": { "c": { "command": "x" } } }');

  const dry = a.run('setup');
  assert.equal(dry.code, 0, dry.out);
  assert.match(dry.out, /files: would be put behind vantgate/);
  assert.match(dry.out, /old: left as it is, uses the old HTTP\+SSE/);
  assert.match(dry.out, /own: left as it is, sends its own headers/);
  assert.match(dry.out, /c: would be put behind vantgate/);
  assert.doesNotMatch(dry.out, /value-not-to-print|Bearer x/);
  assert.equal(readFileSync(a.claude, 'utf8'), claude);
  assert.ok(!readdirSync(a.home).includes('state'), 'a dry run writes nothing');

  const done = a.run('setup', '--write');
  assert.equal(done.code, 0, done.out);
  assert.match(done.out, /vantgate login --url https:\/\/mcp\.example\.com\/mcp/);
  const policy = parsePolicy(readFileSync(join(a.state, 'policy.yaml'), 'utf8'));
  assert.deepEqual([policy.default, policy.server.env, policy.learnUntil! > Date.now()], ['deny', ['MY_TOKEN'], true]);
  assert.equal(readFileSync(a.cursor, 'utf8'), cursor, 'nothing to change, so not rewritten');
  if (!win) assert.equal(statSync(a.claude).mode & 0o777, 0o600);

  // Start the server the way a client would, from the new config, with the home folder as working folder.
  const spec = JSON.parse(readFileSync(a.claude, 'utf8')).mcpServers.files;
  const p = spawn(spec.command, spec.args, { cwd: a.home, env: { ...a.env, ...spec.env }, stdio: ['pipe', 'pipe', 'inherit'] });
  const lines = createInterface({ input: p.stdout })[Symbol.asyncIterator]();
  const ask = async (id: number, method: string, params: unknown) => (p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n'), JSON.parse((await lines.next()).value));
  await ask(1, 'initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '0' } });
  assert.match(JSON.stringify(await ask(2, 'tools/call', { name: 'echo', arguments: { text: 'works' } })), /works/, 'an unlisted tool works while learning');
  p.stdin.end();

  assert.match(a.run('setup', '--write').out, /nothing to do/);
  const undo = a.run('setup', '--undo', '--write');
  assert.equal(undo.code, 0, undo.out);
  assert.equal(readFileSync(a.claude, 'utf8'), claude);
  assert.equal(readFileSync(a.windsurf, 'utf8'), windsurf);
});

test('setup: undo after a server was added and setup ran again takes out the servers of both runs', () => {
  const a = account();
  const first = '{ "mcpServers": { "one": { "command": "x", "args": ["1"] }, "web": { "type": "http", "url": "https://a.example/mcp" } /* here */ } }';
  const both = first.replace(' /* here */', ', "two": { "command": "y" } /* here */');
  writeFileSync(a.claude, first);
  assert.equal(a.run('setup', '--write').code, 0);
  writeFileSync(a.claude, readFileSync(a.claude, 'utf8').replace(' /* here */', ', "two": { "command": "y" } /* here */'));
  assert.match(a.run('setup', '--write').out, /two: put behind vantgate/);
  const undo = a.run('setup', '--undo', '--write');
  assert.match(undo.out, /one: taken out of vantgate/);
  assert.equal(readFileSync(a.claude, 'utf8'), both);
  assert.match(a.run('setup', '--undo').out, /nothing behind vantgate/);
});

test('setup: a config it cannot or may not change stays as it is, is named, and the others are still done', () => {
  const a = account();
  const good = '{ "mcpServers": { "g": { "command": "x" } } }';
  writeFileSync(a.windsurf, good);
  writeFileSync(a.desktop, Buffer.from(good.replace('x', '\xe9'), 'latin1'));
  writeFileSync(a.cursor, good, { mode: 0o444 });
  mkdirSync(a.claude);
  const r = a.run('setup', '--write');
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /not changed: it is not UTF-8 text/);
  assert.match(r.out, /NOT changed: .*mcp\.json: it is read-only/);
  assert.equal(readFileSync(a.cursor, 'utf8'), good);
  assert.match(readFileSync(a.windsurf, 'utf8'), /vantgate"/);
});

test('setup: replacing a config keeps its mode and link, waits for Claude Code, and never writes over a newer file', { skip: win }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-replace-'));
  const real = join(dir, 'real.json');
  const link = join(dir, 'link.json');
  writeFileSync(real, 'old');
  chmodSync(real, 0o664);
  symlinkSync(real, link);
  // Claude Code holds the folder link.json.lock while it writes.
  const other = spawn(process.execPath, ['-e', `const fs = require('fs'); fs.mkdirSync(${JSON.stringify(`${link}.lock`)}); console.log('held'); setTimeout(() => { fs.writeFileSync(${JSON.stringify(real)}, 'newer'); fs.rmdirSync(${JSON.stringify(`${link}.lock`)}); }, 400)`], { stdio: ['ignore', 'pipe', 'inherit'] });
  await once(other.stdout, 'data');
  assert.throws(() => replaceConfig(link, 'old', 'mine', ''), /changed while it was being read/);
  assert.equal(readFileSync(real, 'utf8'), 'newer');
  assert.equal(replaceConfig(link, 'newer', 'mine', ''), `${link}.before-vantgate`);
  assert.deepEqual([readFileSync(link, 'utf8'), readFileSync(`${link}.before-vantgate`, 'utf8'), statSync(real).mode & 0o777, lstatSync(link).isSymbolicLink()], ['mine', 'newer', 0o664, true]);
  assert.deepEqual(readdirSync(dir).sort(), ['link.json', 'link.json.before-vantgate', 'real.json']);
});

test('doctor: without a server it checks every server that setup put behind vantgate', () => {
  const a = account();
  assert.match(a.run('doctor').out, /no server behind vantgate was found in your client configs/);
  const fake = join(root, 'test', 'fake-server.ts');
  writeFileSync(a.claude, JSON.stringify({ mcpServers: { files: { command: process.execPath, args: [fake] }, gone: { command: 'no-such-program-here' }, again: { command: process.execPath, args: [fake] } } }));
  const done = a.run('setup', '--write');
  assert.match(done.out, /To check that every server starts behind vantgate: vantgate doctor/);
  const check = a.run('doctor');
  assert.match(check.out, /policy loads without errors[\s\S]*\nfiles \(.*\.claude\.json\)\n[\s\S]*echo/, check.out);
  assert.match(check.out, /\ngone \(.*\)\n.*the program no-such-program-here was not found/, check.out);
  assert.equal(check.out.match(/policy loads without errors/g)!.length, 1, 'the general checks are printed once');
  assert.doesNotMatch(check.out, /\nagain \(/, 'the same command is checked once');
  assert.equal(check.code, 1, 'one server does not start');
  // A server that is not behind vantgate is named as such, and what was not looked at is said.
  const spec = JSON.parse(readFileSync(a.claude, 'utf8'));
  spec.mcpServers.bare = { command: process.execPath, args: [fake, 'x'] };
  writeFileSync(a.claude, JSON.stringify(spec));
  const cover = a.run('doctor').out;
  assert.match(cover, /\[warn\] bare \(.*\) is not behind vantgate: its calls are not checked or logged/);
  assert.match(cover, /2 servers are behind vantgate and were each started once above; 1 is not/);
  assert.match(cover, /not looked at: project config files/);
});

test('doctor: starts a server in the project it was added for, and in the folder its entry names', () => {
  const a = account();
  const [project, sub, gone] = [join(a.home, 'project'), join(a.home, 'project', 'sub'), join(a.home, 'gone')];
  mkdirSync(sub, { recursive: true });
  // As `claude mcp add` writes it: only for that project, with a path of that folder.
  writeFileSync(join(project, 'mine.ts'), `import ${JSON.stringify(pathToFileURL(join(root, 'test', 'fake-server.ts')).href)};\n`);
  writeFileSync(join(sub, 'other.ts'), readFileSync(join(project, 'mine.ts')));
  const server = (file: string, more = {}) => ({ command: process.execPath, args: [file], ...more });
  writeFileSync(a.claude, JSON.stringify({ projects: { [project]: { mcpServers: { mine: server('mine.ts'), below: server('other.ts', { cwd: 'sub' }) } }, [gone]: { mcpServers: { lost: server('lost.ts') } } }, mcpServers: {} }));
  a.run('setup', '--write');
  const { out } = a.run('doctor');
  for (const name of ['mine', 'below']) assert.match(out, new RegExp(`\\n${name} \\([^\\n]*\\n(\\[(?!FAIL)[^\\n]*\\n)*\\[ ok \\] server: `), out);
  assert.match(out, /\nlost \([^\n]*\n(?:[^\n]+\n)*?\[FAIL\]/, out);
});

test('setup: refuses when clients could not start vantgate, and keeps an existing policy with its comments', () => {
  const a = account();
  writeFileSync(a.claude, JSON.stringify({ mcpServers: { s: { command: 'node', args: ['s.js'], env: { NEW_KEY: 'x' } }, home: { command: 'node', args: ['fs.js', a.home] } } }));
  const saved = a.env[a.pathKey];
  a.env[a.pathKey] = join(a.home, 'nothing');
  const empty = account();
  writeFileSync(empty.claude, '{}');
  assert.match(empty.run('setup').out, /have no MCP servers yet[^]*claude mcp add[^]*vantgate wrap \.mcp\.json/);
  // The Microsoft Store build of Claude Desktop keeps its config in another place.
  const storeDir = join(a.home, 'AppData', 'Local', 'Claude-Data', 'claude_abc123');
  mkdirSync(storeDir, { recursive: true });
  assert.equal(userFiles(a.home, 'win32', { LOCALAPPDATA: join(a.home, 'AppData', 'Local') }).at(-1), join(storeDir, 'claude_desktop_config.json'));
  const msix = join(a.home, 'AppData', 'Local', 'Packages', 'Claude_pzs8sxrjxfjjc', 'LocalCache', 'Roaming', 'Claude');
  for (const d of [msix, join(a.home, 'AppData', 'Local', 'Packages', 'Other_1')]) mkdirSync(d, { recursive: true });
  assert.deepEqual(userFiles(a.home, 'win32', { LOCALAPPDATA: join(a.home, 'AppData', 'Local') }).filter((f) => /Packages|Claude-Data/.test(f)), [msix, storeDir].map((d) => join(d, 'claude_desktop_config.json')), 'both, so that a file left behind never hides the one in use');
  const look = a.run('setup');
  assert.equal(look.code, 0, look.out);
  assert.match(look.out, /s: would be put behind vantgate[^]*Install it first \(npm install -g vantgate\), close your MCP clients/);
  const no = a.run('setup', '--write');
  assert.equal(no.code, 1);
  assert.match(no.out, /npm install -g vantgate/);
  a.env[a.pathKey] = saved;

  mkdirSync(a.state);
  writeFileSync(join(a.state, 'policy.yaml'), 'default: deny # mine\nserver:\n  env: [OLD]\ntools:\n  echo: {}\n');
  const r = a.run('setup', '--write');
  assert.match(r.out, /home: left as it is, is given a folder that holds vantgate's own settings/);
  const text = readFileSync(join(a.state, 'policy.yaml'), 'utf8');
  assert.match(text, /# mine/);
  assert.deepEqual(parsePolicy(text).server.env, ['OLD', 'NEW_KEY']);
  assert.equal(parsePolicy(text).learnUntil, undefined, 'learning is never switched on in a policy that exists');
  assert.equal(passEnv(text, ['OLD']), text);

  // An old setup: its learning mode is over, so a server added now would have every tool blocked.
  const c = JSON.parse(readFileSync(a.claude, 'utf8'));
  writeFileSync(a.claude, JSON.stringify({ mcpServers: { ...c.mcpServers, later: { command: 'node', args: ['l.js'] } } }));
  writeFileSync(join(a.state, 'policy.yaml'), 'default: deny\nlearnUntil: 2026-01-01T00:00:00.000Z\n');
  assert.match(a.run('setup').out, /blocks tools it does not list; to learn them from use: vantgate learn --start/);
});

test('wrap: npm commands on Windows get a shell, and files that cannot be read are refused', () => {
  const cfg = (spec: unknown, more = {}) => JSON.stringify({ mcpServers: { s: spec }, ...more });
  const argsOf = (command: string, platform: NodeJS.Platform) => JSON.parse(wrapConfig(cfg({ command, args: ['-y', 'x@1.0.0'] }), platform).text).mcpServers.s.args;
  assert.deepEqual(argsOf('npx', 'win32'), ['/c', 'vantgate', '--', 'cmd', '/c', 'npx', '-y', 'x@1.0.0']);
  assert.deepEqual(argsOf('C:\\nodejs\\npx.cmd', 'win32').slice(3, 6), ['cmd', '/c', 'C:\\nodejs\\npx.cmd']);
  assert.deepEqual(argsOf('uvx', 'win32'), ['/c', 'vantgate', '--', 'uvx', '-y', 'x@1.0.0']);
  assert.deepEqual(argsOf('npx', 'linux'), ['--', 'npx', '-y', 'x@1.0.0']);
  assert.doesNotThrow(() => wrapConfig(cfg({ command: 'x' }, { id: ': 12345678901234567890' }), 'linux'));
  // Neither the parser's message nor the login hint may show what the file holds.
  assert.throws(() => wrapConfig('{"key": ghp_live0000}', 'linux'), (e: Error) => e.message === 'not valid JSON');
  assert.deepEqual(wrapConfig('\uFEFF' + cfg({ command: 'node' }), 'linux').wrapped, ['s'], 'a byte order mark is fine');
  for (const url of ['not a url', 'ftp://x.example/', 'https://user:pw@x.example/mcp']) assert.deepEqual(wrapConfig(cfg({ url }), 'linux').wrapped, [], url);
  const gemini = join('h', '.gemini', 'settings.json');
  assert.equal(JSON.parse(unwrapConfig(wrapConfig(cfg({ httpUrl: 'https://g.example/mcp' }), 'linux').text, gemini, 'linux').text).mcpServers.s.httpUrl, 'https://g.example/mcp');
});

test('start: the home folder or / as working folder is fine, a project or a server argument that holds the state is not', () => {
  const home = mkdtempSync(join(tmpdir(), 'vantgate-home-'));
  const s = resolveSetup({ dir: join(home, 'state') }, ['node', 'server.js']);
  const at = (cwd: string, args: string[] = []) => locationProblems({ ...s, commandArgs: args, penv: { ...s.penv, home, cwd } }).length;
  assert.equal(at(home), 0);
  assert.equal(at(parse(home).root), 0);
  const link = `${home}-link`; // the system reports the real working folder, while HOME may name a link to it
  symlinkSync(home, link, 'junction');
  assert.equal(locationProblems({ ...s, commandArgs: [], penv: { ...s.penv, home: link, cwd: home } }).length, 0);
  mkdirSync(join(home, 'state', 'sub'), { recursive: true });
  assert.ok(at(join(home, 'state')) > 0);
  assert.ok(at(home, [home]) > 0);
});

test('records: a key written in the server command or URL is not copied into the audit log, the pins file or reports', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-rec-'));
  const secret = ['myserver', '--api-key=sk-live-abcdefghijklmnop1234567890', '--token', 'SECRETTOKENVALUE123456', '-e', 'DB_PASSWORD=hunter2hunter2', 'postgres://app:pw12345678@db.example/x', '--port', '8080'];
  const s = resolveSetup({ dir }, secret);
  assert.equal(s.server, 'myserver --api-key=[hidden] --token [hidden] -e DB_PASSWORD=[hidden] [hidden] --port 8080');
  assert.equal(s.program, 'myserver [hidden]');
  assert.deepEqual(s.commandArgs, secret.slice(1), 'the server itself still gets the real arguments');
  const plain = ['npx', '-y', '@modelcontextprotocol/server-filesystem@2.5.0', '/home/me/notes'];
  assert.equal(resolveSetup({ dir }, plain).server, plain.join(' '), 'a command without secrets is recorded as it is');
  const u = resolveSetup({ dir, url: 'https://mcp.example/mcp?api_key=abcdef123456&team=7' }, []);
  assert.equal(u.server, 'https://mcp.example/mcp?api_key=[hidden]&team=[hidden]');
  assert.equal(u.url, 'https://mcp.example/mcp?api_key=abcdef123456&team=7');
  const key = 'q7Zk29fLmX4tRb8WvN3c';
  const hides = (cmd: string[], shown: string) => assert.equal(resolveSetup({ dir }, cmd).server, shown);
  for (const h of [`X-Api-Key: ${key}`, `X-Api-Key:${key}`]) hides(['npx', 'mcp-remote', '--header', h], 'npx mcp-remote --header X-Api-Key:[hidden]');
  hides(['s', '-H', `Cookie: a=${key}; b=1`, `--header=Authorization: Basic ${key}`], 's -H Cookie:[hidden] --header=Authorization:[hidden]');
  hides(['env', 'DB_PASS=short', 's', '--pwd', 'short', '--pat', 'x', '--token', `-${key}`, '-p', key, '-p', '8080'], 'env DB_PASS=[hidden] s --pwd [hidden] --pat [hidden] --token [hidden] -p [hidden] -p 8080');
  hides(['s', '--config', '{"apiKey": "short", "port": 1}', 'Server=h;Password=a b;Port=1'], 's --config {"apiKey":"[hidden]","port":1} Server=h;Password=[hidden];Port=1');
  hides(['sh', '-c', `cd "/a b" && s --api-key ${key} --header 'X-A: short' --port 1`], 'sh -c cd "/a b" && s --api-key [hidden] --header X-A:[hidden] --port 1');
  for (const part of [key, 'ab12cd34ef56ab78cd90', '0b0f1f3e-2c4d-4e5f-8a9b-0c1d2e3f4a5b']) {
    const r = resolveSetup({ dir, url: `https://mcp.example/s/${part}/mcp?${part}#t=${part}` }, []);
    assert.deepEqual([r.server, r.program], ['https://mcp.example/s/[hidden]/mcp?[hidden]#[hidden]', 'https://mcp.example/s/[hidden]/mcp']);
  }
  for (const cmd of ['npx -y mcp-remote https://mcp.example/mcp-server-2025-11-25/v2?debug#tools', 'docker run -v /home/me/keys:/keys:ro -e API_KEY quay.io/keycloak/keycloak:26.0', 'uvx --from https://github.com/a/b/archive/0123456789abcdef0123456789abcdef01234567.zip b', 'npx -y @modelcontextprotocol/server-filesystem@2025.11.25 --title Notes: x', 'npx s --viewport-size=1280,720', 'mcp --pwd /home/me/x --author Kim', 'docker run -u 1000:1000 -v tokens:/tokens quay.io/oauth2-proxy/oauth2-proxy:v7.6.0', 'node /root/.npm/_npx/15b07286cbcc3329/s.js', 'docker run mcp/x:1.2@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', 's postgresql://me@localhost:5432/db --time 10:30 --build-sha=0123456789abcdef0123456789abcdef01234567'])
    hides(cmd.split(' '), cmd);
  // Ways of writing that the rules above did not know, and names in other languages.
  hides(['npx', 'supergateway', '--stdio', 'npx s --api-key short --port 1'], 'npx supergateway --stdio npx s --api-key [hidden] --port 1');
  hides(['s', '--dbPwd=short', '--jwt', 'short', '--비밀번호', 'short', '--contraseña=short', 'пароль=short', 'ｔｏｋｅｎ=short', '/password:short'], 's --dbPwd=[hidden] --jwt [hidden] --비밀번호 [hidden] --contraseña=[hidden] пароль=[hidden] ｔｏｋｅｎ=[hidden] /password:[hidden]');
  hides(['curl', '-u', 'me:short', '--custom-header', 'X-A: short', '--signature=short', '--headers', 'X-A', 'short', '--header', 'short'], 'curl -u me:[hidden] --custom-header X-A:[hidden] --signature=[hidden] --headers X-A [hidden] --header [hidden]');
  hides(['s', '{"auth":{"value":"short"},"list":[{"token":"a,\\"b"}],"n":1}', 'host=h password=short dbname=d', 'root:short@tcp(h:1)/db', '--url=wss://x.example/a?x=short'], 's {"auth":{"value":"[hidden]"},"list":[{"token":"[hidden]"}],"n":1} host=h password=[hidden] root:[hidden]@tcp(h:1)/db --url=wss://x.example/a?x=[hidden]');
  hides(['bash', '-ceu', '--', 'API_KEY="a b" s --token \\\n short --port 1'], 'bash -ceu -- API_KEY=[hidden] s --token \\\n [hidden] --port 1');
  hides(['s', 'https://short@x.example/', 'redis://:short@h:1', "don't --token short --port 1", 'a\\ -b x'], "s https://[hidden]@x.example/ redis://:[hidden]@h:1 don't --token [hidden] --port 1 a\\ -b x");
  hides(['s', `${'['.repeat(50_000)}`, `{"a":${'['.repeat(20_000)}${']'.repeat(20_000)}}`], `s ${'['.repeat(50_000)} [hidden]`);
  const long = performance.now();
  for (const s of ['a', '1', 'a-', 'key', 'key ', '"', '"a\\', 'a://', 'key=', '{"a":']) resolveSetup({ dir }, ['sh', '-c', s.repeat(20_000), s.repeat(20_000), `https://x.example/${s.repeat(20_000)}`]);
  assert.ok(performance.now() - long < 5000, 'a long command does not hold up the start');
  // Through the real proxy: nothing of the key reaches the state folder.
  writeFileSync(join(dir, 'policy.yaml'), 'default: allow\n');
  const fake = join(import.meta.dirname, 'fake-server.ts');
  spawnSync(process.execPath, [join(import.meta.dirname, '..', 'src', 'cli.ts'), '--dir', dir, '--', process.execPath, fake, '--api-key=sk-live-abcdefghijklmnop1234567890', '--token', 'SECRETTOKENVALUE123456'], {
    input: '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n',
    timeout: 30_000,
  });
  const written = readdirSync(dir).filter((f) => f !== 'policy.yaml' && statSync(join(dir, f)).isFile());
  assert.ok(written.includes('audit.jsonl') && written.some((f) => f.startsWith('pins-')), written.join());
  for (const f of written) assert.doesNotMatch(readFileSync(join(dir, f), 'utf8'), /sk-live|SECRETTOKEN/, f);
});

test('records: a key that an older version left in them does not leave with a report, an export or a list', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-old-'));
  const key = 'correct-horse';
  const log = openAudit(join(dir, 'audit.jsonl'));
  const server = `npx s --header X-Api-Key: ${key} --port 1`;
  const url = 'https://mcp.example/s/q7Zk29fLmX4tRb8WvN3c/mcp';
  log({ program: 'npm:s', event: 'start', version: '0.1.19', server });
  log({ program: url, event: 'call', tool: 'x', decision: 'block', reason: 'not in the policy' });
  log({ program: 'npm:s', event: 'start', server: 'npx s --token [hidden] /home/me' });
  log({ program: 'npm:s', event: 'start', version: '0.1.19', server: 's --config { "password": "correct-horse -b correct-horse" } --port 2' });
  mkdirSync(join(dir, 'changes', '1'), { recursive: true });
  writeFileSync(join(dir, 'changes', '1', 'manifest.json'), JSON.stringify({ session: '1', server, started: '2026-12-25T00:00:00.000Z', entries: [] }));
  const before = readFileSync(join(dir, 'audit.jsonl'), 'utf8');
  for (const [sub, shown] of [['export-log', 'X-Api-Key:[hidden] --port 1'], ['bug-report', 'X-Api-Key:[hidden] --port 1'], ['changes', 'X-Api-Key:[hidden] --port 1'], ['activity', 'mcp.example/s/[hidden]/mcp']] as const) {
    const out = spawnSync(process.execPath, [CLI, sub, '--dir', dir], { encoding: 'utf8', timeout: 30_000 }).stdout;
    assert.ok(out.includes(shown), `${sub}: ${out}`);
    assert.doesNotMatch(out, /correct-horse|q7Zk29/, sub);
    if (sub === 'export-log' || sub === 'bug-report') assert.ok(out.includes('--token [hidden] /home/me'), 'a record of today stays as it is');
  }
  assert.equal(readFileSync(join(dir, 'audit.jsonl'), 'utf8'), before, 'the log itself is not touched');
  // The complaint about a policy shows the line it stands in.
  for (const policy of ['version: 1\nserver:\n  secrets: ["API_KEY=correct-horse"]\n', 'version: 1\ntools:\n  x: {allow, args: {k: {deny: "correct-horse"\n']) {
    writeFileSync(join(dir, 'policy.yaml'), policy);
    const out = spawnSync(process.execPath, [CLI, 'bug-report', '--dir', dir], { encoding: 'utf8', timeout: 30_000 }).stdout;
    assert.match(out, /policy not loaded: /);
    assert.doesNotMatch(out, /correct-horse/);
  }
});

test('setup: the user files of VS Code and Cline are found on each system, and their format is wrapped', () => {
  const at = (platform: NodeJS.Platform, env: NodeJS.ProcessEnv) => userFiles('/h', platform, env).map((p) => p.replaceAll('\\', '/'));
  assert.deepEqual(at('win32', { APPDATA: '', LOCALAPPDATA: 'x' }), at('win32', {}), 'an empty or relative folder is not one in the project');
  const tail = ['Code/User/mcp.json', 'Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json'];
  for (const t of tail) {
    assert.ok(at('win32', { APPDATA: '/h/AppData/Roaming' }).includes(`/h/AppData/Roaming/${t}`), t);
    assert.ok(at('darwin', {}).includes(`/h/Library/Application Support/${t}`), t);
    assert.ok(at('linux', {}).includes(`/h/.config/${t}`), t);
  }
  // Claude Code keeps its file in CLAUDE_CONFIG_DIR when that is set.
  assert.deepEqual(at('linux', { CLAUDE_CONFIG_DIR: '/work' }).slice(0, 2), ['/h/.claude.json', '/work/.claude.json']);
  // VS Code writes "servers" with a type; Cline writes "mcpServers" with its own switches. Both keep their other fields.
  const vscode = wrapConfig(JSON.stringify({ servers: { fs: { type: 'stdio', command: 'npx', args: ['-y', 'pkg@1.0.0'] } }, inputs: [] }), 'linux');
  assert.deepEqual(JSON.parse(vscode.text), { servers: { fs: { type: 'stdio', command: 'vantgate', args: ['--', 'npx', '-y', 'pkg@1.0.0'] } }, inputs: [] });
  const cline = wrapConfig(JSON.stringify({ mcpServers: { fs: { command: 'npx', args: ['-y', 'pkg@1.0.0'], disabled: false, autoApprove: ['read'] } } }), 'linux');
  assert.deepEqual(JSON.parse(cline.text).mcpServers.fs, { command: 'vantgate', args: ['--', 'npx', '-y', 'pkg@1.0.0'], disabled: false, autoApprove: ['read'] });
  assert.ok(at('linux', {}).includes('/h/.copilot/mcp-config.json'));
  assert.ok(at('linux', { COPILOT_HOME: '/c' }).includes('/c/mcp-config.json'));
  // The Cline command line program: a folder of its own, and the command under `transport`.
  assert.ok(at('linux', {}).includes('/h/.cline/data/settings/cline_mcp_settings.json'));
  assert.ok(at('linux', { CLINE_DIR: '/c' }).includes('/c/data/settings/cline_mcp_settings.json'));
  assert.ok(at('linux', { CLINE_MCP_SETTINGS_PATH: '/x.json' }).includes('/x.json'));
  const nested = '{ "mcpServers": {\n  "a": { "transport": { "type": "stdio", "command": "npx", "args": ["-y", "pkg@1.0.0"], "env": { "K": "v" } }, "timeout": 9 },\n  "b": { "transport": { "type": "streamableHttp", "url": "https://b.example/mcp" } },\n  "both": { "command": "one", "transport": { "type": "stdio", "command": "two" } } } }';
  const w = wrapConfig(nested, 'linux');
  assert.deepEqual(JSON.parse(w.text).mcpServers, {
    a: { transport: { type: 'stdio', command: 'vantgate', args: ['--', 'npx', '-y', 'pkg@1.0.0'], env: { K: 'v' } }, timeout: 9 },
    b: { transport: { type: 'stdio', command: 'vantgate', args: ['--url', 'https://b.example/mcp'] } },
    both: { command: 'vantgate', args: ['--', 'one'], transport: { type: 'stdio', command: 'vantgate', args: ['--', 'two'] } },
  });
  const file = '/h/.cline/data/settings/cline_mcp_settings.json';
  assert.equal(unwrapConfig(w.text, file, 'linux', [nested]).text, nested);
  // Without the kept copy the address comes back under the one type name Cline accepts.
  assert.deepEqual(JSON.parse(unwrapConfig(w.text, file, 'linux').text).mcpServers.b, { transport: { type: 'streamableHttp', url: 'https://b.example/mcp' } });
});

test('stop: on Windows the program a launcher started is stopped too, not only the launcher', { skip: process.platform !== 'win32' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-stop-'));
  const pidFile = join(dir, 'pid');
  // The launcher starts the real server, which ignores its input and would run for a minute.
  // cmd is the launcher, as in "cmd /c npx ...": stopping cmd alone leaves the program it started running.
  const script = join(dir, 'server.cjs');
  writeFileSync(script, "require('node:fs').writeFileSync(process.argv[2], String(process.pid)); setTimeout(() => {}, 60000);");
  const child = spawn('cmd', ['/c', process.execPath, script, pidFile], { stdio: 'ignore' });
  let pid = 0;
  for (let i = 0; i < 100 && !pid; i++) {
    await new Promise((r) => setTimeout(r, 50));
    try {
      pid = Number(readFileSync(pidFile, 'utf8'));
    } catch {
      // not started yet
    }
  }
  assert.ok(pid > 0, 'the server started');
  const alive = () => {
    try {
      process.kill(pid, 0);
      return true;
    } catch {
      return false;
    }
  };
  assert.equal(alive(), true);
  stopTree(child);
  for (let i = 0; i < 40 && alive(); i++) await new Promise((r) => setTimeout(r, 50));
  assert.equal(alive(), false, 'the real server is gone');
});

test('setup: behind a company proxy the servers are told how to reach the network, but not a proxy password', () => {
  assert.deepEqual(networkEnv({ HTTPS_PROXY: 'http://proxy.corp:8080', http_proxy: 'http://me:pw@proxy.corp:8080', no_proxy: 'localhost', NODE_EXTRA_CA_CERTS: '/ca.pem', ALL_PROXY: '', PATH: '/bin', MY_PROXY: 'x' }), { pass: ['HTTPS_PROXY', 'NODE_EXTRA_CA_CERTS', 'no_proxy'], held: ['http_proxy'] });
  const a = account();
  writeFileSync(a.claude, JSON.stringify({ mcpServers: { files: { command: 'npx', args: ['-y', 'some-server@1.0.0'] } } }));
  a.env.HTTPS_PROXY = 'http://proxy.corp:8080';
  a.env.ALL_PROXY = 'http://me:not-to-print@proxy.corp:8080';
  assert.match(a.run('setup').out, /would be created.*your servers get the environment variables they need: HTTPS_PROXY/);
  const r = a.run('setup', '--write');
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /not passed on, because the address holds a user name or password: ALL_PROXY/);
  assert.doesNotMatch(r.out, /not-to-print/);
  const policy = readFileSync(join(a.state, 'policy.yaml'), 'utf8');
  assert.deepEqual(parsePolicy(policy).server.env, ['HTTPS_PROXY']);
  assert.doesNotMatch(policy, /proxy\.corp/, 'names only, no values');
});

test('a server whose own argument is --url is not taken for a remote one', () => {
  // The kept copies are gone, so undo has only the command line to go by.
  const was = '{ "mcpServers": { "a": { "command": "npx", "args": ["x", "--url", "https://a.example/mcp"] } } }';
  assert.equal(unwrapConfig(wrapConfig(was, 'linux').text, 'mcp.json', 'linux').text, was);
});

test('someone who has set nothing up is told what to do next, whatever they type first', () => {
  const a = account();
  assert.match(a.run('setup').out, /no MCP client configs found[^]*claude mcp add[^]*vantgate setup again/);
  for (const c of [['doctor'], ['learn'], ['--', process.execPath, '-e', '0']]) assert.match(a.run(...c).out, /no policy file at .*run "vantgate setup"/, c.join(' '));
  assert.match(a.run('ui', '--help').out, /^usage:/);
  a.run('init');
  assert.match(a.run('setpu').out, /cannot start the server[^]*vantgate --help/);
  const own = a.run('--', process.execPath, '-e', 'console.error(process.argv[1])', '--', '--help'); // the server's own option
  assert.doesNotMatch(own.out, /^usage:/);
});

test('the installed command can still speak on a Node too old for the rest', () => {
  assert.equal(JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).bin.vantgate, 'dist/start.js');
  assert.doesNotMatch(readFileSync(join(root, 'src/start.ts'), 'utf8'), /^(import|export) /m); // loaded before the first line runs
});

test('setup: an app that was opened without the PATH of the shell still finds vantgate, also after a change of Node.js version', { skip: win && 'npm is on the PATH of every app there' }, () => {
  const home = mkdtempSync(join(tmpdir(), "vantgate it's "));
  const manager = join(home, 'versions');
  const install = (version: string) => {
    const bin = join(manager, version, 'bin');
    mkdirSync(bin, { recursive: true });
    symlinkSync(process.execPath, join(bin, 'node'));
    writeFileSync(join(bin, 'vantgate'), `#!/bin/sh\necho "${version} $*"\n`, { mode: 0o755 });
    return bin;
  };
  const first = install('v22.18.0');
  const terminal = join(home, 'terminal'); // like fnm: gone when the terminal closes
  symlinkSync(first, terminal);
  const env = { ...process.env, HOME: home, VANTGATE_HOME: join(home, 'state'), PATH: `${terminal}:/usr/bin:/bin` };
  const was = '{ "mcpServers": { "a": { "command": "npx", "args": ["-y", "x@1.0.0"] } } } // mine\n';
  const config = join(home, '.claude.json');
  writeFileSync(config, was);
  const setup = (...more: string[]) => spawnSync(process.execPath, [CLI, 'setup', '--write', ...more], { encoding: 'utf8', cwd: home, env });
  assert.equal(setup().status, 0);
  unlinkSync(terminal);
  const { command, args } = JSON.parse(readFileSync(config, 'utf8').replace('// mine', '')).mcpServers.a;
  assert.equal(command, join(home, 'state', 'bin', 'vantgate'));
  const start = (PATH = '/usr/bin:/bin') => spawnSync(command, args, { encoding: 'utf8', env: { PATH } });
  assert.equal(start().stdout, 'v22.18.0 -- npx -y x@1.0.0\n');
  // Another version, and the old one taken away.
  const second = install('v24.1.0');
  rmSync(join(manager, 'v22.18.0'), { recursive: true });
  assert.equal(start().stdout, 'v24.1.0 -- npx -y x@1.0.0\n');
  // What PATH has goes first, as when the name alone stood in the config.
  const own = join(home, 'own');
  mkdirSync(own);
  writeFileSync(join(own, 'vantgate'), '#!/bin/sh\necho own\n', { mode: 0o755 });
  assert.equal(start(`${own}:/usr/bin:/bin`).stdout, 'own\n');
  assert.equal(start(`${dirname(command)}:${second}:/usr/bin:/bin`).status, 0, 'does not start itself for ever');
  // Without vantgate the server is not started either.
  rmSync(manager, { recursive: true });
  const none = start();
  assert.deepEqual([none.status, none.stdout], [127, '']);
  assert.match(none.stderr, /not found, so this server was not started/);
  // A launcher that was deleted is named by doctor, and setup puts it back.
  rmSync(command);
  env.PATH = `${install('v24.1.0')}:/usr/bin:/bin`;
  const doctor = spawnSync(process.execPath, [CLI, 'doctor'], { encoding: 'utf8', cwd: home, env });
  assert.match(doctor.stdout, /\[FAIL\] your client configs start .*vantgate, which is not there/);
  assert.equal(doctor.status, 1);
  assert.equal(setup().status, 0);
  assert.equal(start().stdout, 'v24.1.0 -- npx -y x@1.0.0\n');
  assert.equal(setup('--undo').status, 0);
  assert.equal(readFileSync(config, 'utf8'), was);
});

test('setup: the name alone stays in the configs where every app finds it', () => {
  const node = '/usr/bin/node';
  assert.equal(launcherText({ PATH: 'C:\\npm' }, 'win32', node), undefined);
  assert.equal(launcherText({ PATH: '/nowhere' }, 'linux', node), undefined);
});

test('setup --undo: says what the user put in without setup, with the command that takes it out, and leaves it', () => {
  const a = account();
  const own = { command: 'vantgate', args: ['mcp'] };
  writeFileSync(a.claude, JSON.stringify({ mcpServers: { files: { command: 'node', args: ['s.js'] }, vantgate: own }, projects: { '/work/shop': { mcpServers: { guard: { command: 'npx', args: ['-y', 'vantgate', 'mcp'] } } } } }));
  writeFileSync(a.cursor, JSON.stringify({ mcpServers: { 'my; rm -rf x': own } }));
  mkdirSync(join(a.home, '.codex'));
  writeFileSync(join(a.home, '.codex', 'config.toml'), '[mcp_servers.vantgate]\ncommand = "vantgate"\nargs = ["mcp"]\n');
  // As Claude Code 2 writes it.
  const list = join(a.home, '.claude', 'plugins', 'installed_plugins.json');
  mkdirSync(dirname(list), { recursive: true });
  writeFileSync(list, JSON.stringify({ version: 2, plugins: { 'other@shop': [{ scope: 'user' }], 'vantgate@vantgate': [{ scope: 'user' }, { scope: 'project', projectPath: '/work/shop' }], 'vantgate@x; rm -rf y': [{ scope: 'user' }] } }));
  delete a.env.CLAUDE_CONFIG_DIR;
  assert.doesNotMatch(a.run('setup', '--write').out, /Still there/);
  for (const args of [['setup', '--undo'], ['setup', '--undo', '--write'], ['setup', '--undo', '--write']]) {
    const { out, code } = a.run(...args);
    assert.equal(code, 0, out);
    const still = out.split(/\r?\n/).filter((l) => l.startsWith('Still there')).map((l) => l.replace(/^.*To take it out/, ''));
    assert.deepEqual(still.sort(), [
      ': claude mcp remove vantgate --scope user',
      ': claude plugin uninstall vantgate@vantgate --scope user',
      ': codex mcp remove vantgate',
      `: delete "my; rm -rf x" from ${a.cursor}`,
      ', in /work/shop: claude mcp remove guard --scope local',
      ', in /work/shop: claude plugin uninstall vantgate@vantgate --scope project',
    ].sort());
  }
  assert.deepEqual(JSON.parse(readFileSync(a.claude, 'utf8')).mcpServers.vantgate, own);
  // A list that is broken, or of a shape not known, is no reason to fail.
  for (const text of ['{', '[]', '{"plugins":{"vantgate@vantgate":"1.0"}}', '{"plugins":{"vantgate@vantgate":[null]}}']) {
    writeFileSync(list, text);
    const r = a.run('setup', '--undo');
    assert.equal(r.code, 0, r.out);
    assert.doesNotMatch(r.out, /plugin uninstall/);
  }
});
