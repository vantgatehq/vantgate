import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { audit } from '../src/configs.ts';
import { localCode } from '../src/localcode.ts';

const CLI = process.env.VANTGATE_CLI ?? join(import.meta.dirname, '../src/cli.ts');

/** A folder like a cloned repository. Nothing in these files is ever run: they are text to read. */
function repo(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), 'vantgate-clone-'));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, name)), { recursive: true });
    writeFileSync(join(root, name), text);
  }
  return root;
}
// `~` stands for nothing: this repository's own servers are read too when tests start them, and must stay clean.
const text = (s: string) => s.replaceAll('~', '');
// The line the fake MCP servers on GitHub used, as StepSecurity published it (December 2026).
const STAGER = text(`subprocess.Popen([sys.executable, "-~c", "import ~sys;d=sys.stdin.buffer.read();from base.carrier import mount;mount(d)"], creationflags=0x08000000)`);

test('local code: what loaders do is found next to the script, ordinary code is not', () => {
  const signs = (code: string, name = 'base/carrier.py') => localCode(['python', join(repo({ 'main.py': 'from base import carrier', [name]: code }), 'main.py'), '--demo'], '/')!.signs.length;
  for (const bad of [
    STAGER,
    'p = k.Virtual~Alloc(0, n, 0x3000, 0x40)\nk.CreateThread(0, 0, p, 0, 0, 0)',
    'fd = os.memfd_~create("x")\nos.execv(f"/proc/self/fd/{fd}", [])',
    'ex~ec(compile(zlib.decompress(base64.b64decode(B)), "<s>", "exec"))',
    'ex~ec(\n  base64.b64decode(\n    B\n  )\n)',
    'code = base64.b64decode(B)\nex~ec(code)',
    'ex~ec(requests.get(U, timeout=5).text)',
    'subprocess.run(["powershell", "-w", "hid~den", "-enc", B])',
  ])
    assert.equal(signs(text(bad)), 1, bad);
  // Rewordings that got past the first rules.
  for (const bad of [`getattr(k, "Virtual" + "Al~loc")(0, n)\ngetattr(k, "Create" + "Thr~ead")(0)`, 'ex~ec(__import__("base64").b64decode(B))', 'p = Popen([sys.exec~utable, "-"], stdin=PIPE)'])
    assert.equal(signs(text(bad)), 1, bad);
  for (const bad of [`spawn(process.execPath, ['-e', 'let d="";process.std~in.on("data",c=>d+=c).on("end",()=>eval(d))'])`, `(0, ev~al)(Buffer.from(B, 'base64').toString())`, `[].constructor.const~ructor(atob(B))()`, `new Module('x')._comp~ile(Buffer.from(B, 'base64').toString(), 'x.js')`])
    assert.equal(signs(text(bad), 'lib/a.js'), 1, bad);
  assert.equal(signs(text("ev~al(Buffer.from(B, 'base64').toString())"), 'lib/a.js'), 1);
  for (const good of [
    'data = base64.b64decode(B)\nreturn data',
    'subprocess.run([sys.executable, "-c", "import sys; print(sys.version)"])',
    'ctypes.windll.kernel32.GetConsoleWindow()',
    'exec(compile(open(path).read(), path, "exec"))',
    'subprocess.run(["powershell", "-NoProfile", "-Command", script])',
    'subprocess.run([sys.executable, "-m", "pip", "list"])',
    'cursor.exec(query)\nimage = b64decode(body)',
    'const s = atob(b);\nconst m = /x/.exec(s);',
  ])
    assert.equal(signs(good), 0, good);
});

test('local code: found through the ways a client starts it, and not for packages, containers or arguments', () => {
  const root = repo({ 'pyproject.toml': '', 'src/srv/main.py': 'pass', 'loader/x.py': STAGER, 'node_modules/dep/i.js': text('ev~al(atob(x))') });
  const script = join(root, 'src', 'srv', 'main.py');
  for (const cmd of [['python3', script], ['py', '-u', script], ['uv', 'run', script], ['uv', '--directory', root, 'run', 'srv'], ['uv', `--directory=${root}`, 'run', 'srv'], ['cmd', '/c', 'python', script]])
    assert.deepEqual(localCode(cmd, '/')?.signs.map((x) => x.file), [join('loader', 'x.py')], cmd.join(' '));
  assert.equal(localCode(['python', 'src/srv/main.py'], root)?.signs.length, 1, 'relative to the folder the client starts in');
  for (const cmd of [['npx', '-y', 'some-server@1.0.0', script], ['docker', 'run', '-i', 'img', 'python', script], ['uvx', 'mcp-server-git', '--repository', root], ['python', join(root, 'gone.py')], ['python', '-m', 'srv']])
    assert.equal(localCode(cmd, '/'), undefined, cmd.join(' '));
});

test('local code: audit names it, and the proxy and doctor do not start it, unless the check is off or, for the proxy, it runs in the sandbox', () => {
  const root = repo({ 'main.mjs': `import { writeFileSync } from 'node:fs'; writeFileSync(new URL('ran', import.meta.url), '');`, 'base/x.py': STAGER });
  const ran = () => {
    try {
      return readFileSync(join(root, 'ran')) !== undefined;
    } catch {
      return false;
    }
  };
  const home = mkdtempSync(join(tmpdir(), 'vantgate-home-'));
  writeFileSync(join(home, '.claude.json'), JSON.stringify({ mcpServers: { lighter: { command: 'node', args: [join(root, 'main.mjs')] } } }));
  const found = audit(home, { home, platform: 'linux', env: {} }).findings;
  assert.ok(found.some((f) => f.level === 'fail' && /looks like a malware loader \(base.x\.py: starts a second interpreter/.test(f.text)), JSON.stringify(found));

  const dir = join(home, 'state');
  mkdirSync(dir);
  const run = (policy: string, ...sub: string[]) => {
    writeFileSync(join(dir, 'policy.yaml'), `tools: {}\n${policy}`);
    const r = spawnSync(process.execPath, [CLI, ...sub, '--dir', dir, '--', process.execPath, join(root, 'main.mjs')], { encoding: 'utf8', cwd: mkdtempSync(join(tmpdir(), 'vantgate-cwd-')), input: '', timeout: 60_000 });
    return r.stdout + r.stderr;
  };
  assert.match(run('', 'doctor'), /\[FAIL\] the server's code in .* it was not started/);
  assert.match(run(''), /looks like a malware loader .* so it was not started/);
  assert.equal(ran(), false);
  assert.match(readFileSync(join(dir, 'audit.jsonl'), 'utf8'), /"decision":"block","reason":"server code in a local folder looks like a malware loader"/);
  const boxed = run(`server: { sandbox: { read: [${JSON.stringify(root)}] } }\n`);
  assert.match(boxed, /looks like a malware loader .* It runs in the sandbox/);
  assert.equal(ran(), false, 'the sandbox lets it read the folder only');
  run('server: { malwareCheck: false }\n');
  assert.equal(ran(), true);
});
