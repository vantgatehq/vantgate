import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { batchHint, batchLine } from '../src/setup.ts';

test('batchLine: only cmd starting a batch file is rewritten', () => {
  const on = (hit: string) => (f: string) => f.toLowerCase().endsWith(hit);
  assert.equal(batchLine('node', ['/c', 'npx', 'x'], 'C:\\bin', on('npx.cmd')), undefined);
  assert.equal(batchLine('cmd', ['/c', 'node', 'x&y'], 'C:\\bin', on('node.exe')), undefined);
  assert.equal(batchLine('cmd', ['/c', 'nothing', 'x'], 'C:\\bin', () => false), undefined);
  assert.equal(batchLine('cmd', ['/k', 'npx'], 'C:\\bin', on('npx.cmd')), undefined);
  assert.equal(batchLine('cmd', ['echo', '/c', 'npx'], 'C:\\bin', on('npx.cmd')), undefined);
  const r = batchLine('C:\\Windows\\System32\\CMD.EXE', ['/C', 'npx', '-y', 'a"b&calc'], 'C:\\bin', on('npx.cmd'))!;
  assert.equal(r.verbatim, true);
  assert.deepEqual(r.args.slice(0, 3), ['/d', '/s', '/c']);
  // No & or " is left without a ^ before it, so cmd reads neither as its own.
  assert.doesNotMatch(r.args[3]!.slice(1, -1), /(?<!\^)[&"|<>%]/);
  assert.ok(batchLine('cmd', ['/c', 'run.bat'], '', () => false));
  assert.throws(() => batchLine('cmd', ['/c', 'run.bat', 'a\ncalc'], '', () => false), /line break/);
});

test('batchHint: a program that only cmd can start is named with the command to write', () => {
  const on = (hit: string) => (f: string) => f.toLowerCase() === `c:\\bin\\${hit}`;
  const hint = (command: string, hit: string, path?: string, platform: NodeJS.Platform = 'win32') => /as: (.*)$/.exec(batchHint(command, path, on(hit), platform) ?? '')?.[1];
  assert.equal(hint('npx', 'npx.cmd', 'C:\\bin'), 'cmd /c npx ...');
  assert.equal(hint('C:\\a b\\npx.cmd', ''), 'cmd /c "C:\\a b\\npx.cmd" ...');
  for (const none of [hint('npx', 'npx.exe', 'C:\\bin'), hint('nonesuch', 'npx.cmd', 'C:\\bin'), hint('npx', 'npx.cmd'), hint('npx.cmd', '', '', 'linux'), hint('npx.cmd\nx.cmd', '')]) assert.equal(none, undefined);
});

test('batchLine: arguments reach a batch-file server unchanged and none runs as a command', { skip: process.platform !== 'win32' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-batch '));
  try {
    writeFileSync(join(dir, 'print.js'), "process.stdout.write(JSON.stringify(process.argv.slice(2)))");
    writeFileSync(join(dir, 'srv.cmd'), '@node "%~dp0print.js" %*\r\n');
    const marker = join(dir, 'ran.txt');
    const sets = [
      ['a b', 'x&y', '100%', '%PATH%', '^c', 'p|q', 'e!x', '(p)', 'b\\s\\', '', '한글 인자', '<i>o', 's;c,d'],
      ['a"b&echo x>ran.txt&rem '],
      ['q"q', 'p&echo x>ran.txt&rem '],
      ['\\"', 'end\\\\"q', '"', '&', '^^', '%%', '!OS!'],
    ];
    for (const args of sets) {
      const b = batchLine('cmd', ['/c', 'srv', ...args], dir)!;
      const r = spawnSync(process.env.ComSpec ?? 'cmd.exe', b.args, { encoding: 'utf8', windowsVerbatimArguments: true, cwd: dir, env: { ...process.env, PATH: `${dir};${process.env.PATH}` } });
      assert.equal(r.stdout, JSON.stringify(args), r.stderr);
      assert.equal(existsSync(marker), false, JSON.stringify(args));
    }
    // Without it, the same line runs the part after & as a command: the reason this exists.
    spawnSync('cmd', ['/c', 'srv', 'a"b&echo x>ran.txt&rem '], { encoding: 'utf8', cwd: dir, env: { ...process.env, PATH: `${dir};${process.env.PATH}` } });
    assert.equal(existsSync(marker), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Windows helper programs are started by their full path, never by name alone', async () => {
  const { readdirSync, readFileSync, existsSync } = await import('node:fs');
  const { CMD } = await import('../src/setup.ts');
  for (const f of readdirSync('src')) assert.doesNotMatch(readFileSync(`src/${f}`, 'utf8'), /\['(cmd|powershell|pwsh)(\.exe)?', \[|spawn(Sync)?\('(cmd|powershell|pwsh|taskkill|icacls)/, f);
  assert.match(CMD(), /^[A-Za-z]:\\.*\\System32\\cmd\.exe$/);
  if (process.platform === 'win32') assert.ok(existsSync(CMD()));
  assert.equal(batchLine('cmd', ['/c', 'npx', 'x'], 'C:\\bin', (f) => f.endsWith('npx.cmd'))?.command, CMD());
  assert.equal(batchLine('D:\\tools\\cmd.exe', ['/c', 'npx', 'x'], 'C:\\bin', (f) => f.endsWith('npx.cmd'))?.command, 'D:\\tools\\cmd.exe');
});

test('batchLine: a dot in the name and switches written together do not get around it', () => {
  assert.ok(batchLine('cmd', ['/c', 'my.tool', 'a&b'], 'C:\\bin', (f) => f.endsWith('my.tool.cmd'))?.verbatim);
  assert.ok(batchLine('cmd', ['/d/c', 'npx', 'a&b'], 'C:\\bin', (f) => f.endsWith('npx.cmd'))?.verbatim);
});
