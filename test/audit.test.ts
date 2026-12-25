import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { hostname, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';
import { openAudit, readAudit, verifyAudit } from '../src/audit.ts';
import { toOtlp } from '../src/otlp.ts';

const make = (n = 6) => {
  const file = join(mkdtempSync(join(tmpdir(), 'vantgate-audit-')), 'audit.jsonl');
  const write = openAudit(file);
  for (let i = 0; i < n; i++) write({ event: 'call', tool: `t${i}` });
  return { file, write, lines: () => readFileSync(file, 'utf8').split('\n').filter(Boolean) };
};

test('audit: what was done to the end of the log stays visible after the next write', () => {
  const attacks: Record<string, (a: ReturnType<typeof make>) => void> = {
    'last line cut off': (a) => writeFileSync(a.file, a.lines().slice(0, -1).join('\n') + '\n'),
    'last line changed': (a) => writeFileSync(a.file, readFileSync(a.file, 'utf8').replace('t5', 'xx')),
    'cut in the middle of a line': (a) => writeFileSync(a.file, readFileSync(a.file, 'utf8').slice(0, -40)),
    'log emptied': (a) => writeFileSync(a.file, ''),
    'log deleted': (a) => rmSync(a.file),
    'cut off, and the head file deleted': (a) => (writeFileSync(a.file, a.lines().slice(0, 3).join('\n') + '\n'), rmSync(`${a.file}.head`)),
    'cut off, and the head file emptied': (a) => (writeFileSync(a.file, a.lines().slice(0, 3).join('\n') + '\n'), writeFileSync(`${a.file}.head`, '')),
  };
  for (const [name, attack] of Object.entries(attacks)) {
    const a = make();
    attack(a);
    assert.equal(verifyAudit(a.file).ok, false, name);
    a.write({ event: 'call' });
    a.write({ event: 'call' });
    const after = verifyAudit(a.file);
    assert.equal(after.ok, false, `${name}, after two more lines`);
    assert.match(after.reason!, /the log was changed/, name);
  }
});

test('audit: a program stopped in the middle of a write is not taken for a change', () => {
  const a = make();
  const head = readFileSync(`${a.file}.head`);
  a.write({ event: 'call', tool: 'last' });
  writeFileSync(`${a.file}.head`, head); // stopped after the line, before the head
  assert.equal(verifyAudit(a.file).ok, true);
  a.write({ event: 'call' });
  assert.equal(verifyAudit(a.file).ok, true);

  appendFileSync(a.file, '{"ts":"2026-01-01T00:00:00.000Z","eve'); // a power cut in the middle of the line
  assert.deepEqual([verifyAudit(a.file).ok, verifyAudit(a.file).lines, verifyAudit(a.file).unfinished], [true, 8, 37]);
  assert.match(JSON.stringify(toOtlp(readAudit(a.file), '1')), /unreadable/);
  a.write({ event: 'call', tool: 'next' });
  assert.deepEqual([verifyAudit(a.file).ok, verifyAudit(a.file).lines, verifyAudit(a.file).unfinished], [true, 9, undefined]);
  assert.equal(JSON.parse(a.lines().at(-1)!).halfLineRemoved, 37);
});

test('audit: a lock left behind is taken over, also when the clock is set back meanwhile', () => {
  const a = make(1);
  writeFileSync(`${a.file}.lock`, `${hostname()} ${spawnSync(process.execPath, ['-e', '']).pid}`);
  const start = performance.now();
  const real = Date.now;
  Date.now = () => real() - (performance.now() - start > 5 ? 3_600_000 : 0);
  try {
    a.write({ event: 'call' });
  } finally {
    Date.now = real;
  }
  assert.ok(performance.now() - start < 4000);
  assert.equal(existsSync(`${a.file}.lock`), false);
  assert.equal(verifyAudit(a.file).lines, 2);
});

test('audit: a log that is written to while it is checked is not taken for a changed one, also when a new file is begun', { timeout: 60_000 }, async (t) => {
  const a = make(8000);
  const writer = spawn(process.execPath, ['--input-type=module', '-e', `import { openAudit } from ${JSON.stringify(new URL('../src/audit.ts', import.meta.url).href)}; const write = openAudit(${JSON.stringify(a.file)}, 2_000_000); console.log('on'); for (;;) write({ event: 'call', tool: 'x' });`], { stdio: ['ignore', 'pipe', 'inherit'] });
  t.after(() => writer.kill('SIGKILL'));
  await once(writer.stdout, 'data');
  const seen = new Set<number>();
  for (let i = 0; i < 25; i++) {
    const check = verifyAudit(a.file);
    assert.equal(check.ok, true, check.reason);
    seen.add(check.lines);
  }
  assert.ok(seen.size > 5, 'the log grew meanwhile');
});

test('audit: a clock set back is said', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-05-02T00:00:00Z') });
  const a = make(2);
  t.mock.timers.setTime(Date.parse('2026-05-01T00:00:00Z'));
  a.write({ event: 'call' });
  const check = verifyAudit(a.file);
  assert.deepEqual([check.ok, check.clockBack], [true, { ts: '2026-05-01T00:00:00.000Z', before: '2026-05-02T00:00:00.000Z', times: 1 }]);
});

test('audit: several programs write one log and are killed at any moment', { timeout: 60_000 }, async (t) => {
  const { file } = make(1);
  const code = `const { openAudit } = await import(${JSON.stringify(new URL('../src/audit.ts', import.meta.url).href)}); const w = openAudit(${JSON.stringify(file)}, 20_000); for (let i = 0; ; i++) { let out = process.pid + '-' + i; try { w({ event: 'call', tool: out }); } catch (e) { out = 'refused ' + (e.code ?? e.message); } await new Promise((r) => process.stdout.write(out + '\\n', r)); }`;
  const acked: string[] = [];
  const refused: string[] = []; // on Windows a virus scanner may hold a file for a moment: the call is refused then, which is right
  const start = () => {
    const p = spawn(process.execPath, ['--input-type=module', '-e', code], { stdio: ['ignore', 'pipe', 'inherit'] });
    const lines = createInterface({ input: p.stdout }).on('line', (l) => (l.startsWith('refused') ? refused : acked).push(l));
    return { p, wrote: once(lines, 'line'), closed: once(p, 'close') }; // from the start: one that ended by itself would be waited for without end
  };
  const running = [start(), start(), start()];
  for (let i = 0; i < 9; i++) {
    await new Promise((r) => setTimeout(r, 250));
    const old = running[i % 3]!;
    await old.wrote; // a busy computer may need longer than that to start it
    old.p.kill('SIGKILL');
    await old.closed;
    if (i < 6) running[i % 3] = start();
  }
  const check = verifyAudit(file);
  assert.equal(check.ok, true, check.reason);
  const written = new Set(readAudit(file).split('\n').filter(Boolean).map((l) => JSON.parse(l).tool));
  if (refused.length) t.diagnostic(`${refused.length} refused: ${[...new Set(refused)].join(', ')}`);
  assert.ok(acked.length > refused.length);
  assert.deepEqual(acked.filter((t) => !written.has(t)), []);
});

test('audit: a lock let go between two looks is not taken from whoever has it next', async () => {
  const { file } = make(1);
  const lock = `${file}.lock`;
  writeFileSync(lock, `${hostname()} ${process.pid}`);
  // A program that has run for a minute, for which the lock is gone at the first look and held by another at the next.
  const code = `import fs from 'node:fs'; import { syncBuiltinESMExports } from 'node:module';
    const [stat, now] = [fs.statSync, performance.now.bind(performance)]; let looks = 0;
    fs.statSync = (p, o) => (String(p).endsWith('.lock') && !looks++ ? undefined : stat(p, o)); syncBuiltinESMExports(); performance.now = () => now() + 60_000;
    const { openAudit } = await import(${JSON.stringify(new URL('../src/audit.ts', import.meta.url).href)});
    process.stdout.write('looking'); openAudit(${JSON.stringify(file)})({ event: 'call', tool: 'late' });`;
  const p = spawn(process.execPath, ['--input-type=module', '-e', code], { stdio: ['ignore', 'pipe', 'inherit'] });
  await once(p.stdout, 'data');
  await new Promise((r) => setTimeout(r, 700));
  assert.equal(existsSync(lock), true, 'the lock of a running program was removed');
  rmSync(lock);
  assert.deepEqual(await once(p, 'close'), [0, null]);
  assert.match(readAudit(file), /"late"/);
});

test('audit: two lines written at once are told from a line that was changed or removed, and the log can be started anew', () => {
  const { file, write, lines } = make(3);
  const all = lines();
  const second = JSON.stringify({ ...JSON.parse(all[2]!), tool: 'other' });
  writeFileSync(file, [...all, second].join('\n') + '\n');
  const { ok, brokenAt, twin } = verifyAudit(file);
  assert.deepEqual([ok, brokenAt, twin], [false, 4, true]);
  const out = spawnSync(process.execPath, ['src/cli.ts', 'verify-log', '--dir', dirname(file)], { encoding: 'utf8' });
  assert.equal(out.status, 1);
  assert.match(out.stdout, /BROKEN.*line 4: [^]*\nnote: .*read both lines/);
  for (const changed of [[all[0]!, all[2]!], [all[0]!, all[1]!.replace('t1', 'xx'), all[2]!]]) {
    writeFileSync(file, changed.join('\n') + '\n');
    assert.equal(verifyAudit(file).ok, false);
    assert.equal(verifyAudit(file).twin, undefined);
  }
  for (const f of [file, `${file}.head`]) rmSync(f);
  write({ event: 'call', tool: 'new' });
  assert.deepEqual([verifyAudit(file).ok, verifyAudit(file).lines], [true, 1]);
});

test('audit: of programs that find the lock of a dead one, only one goes on', { timeout: 60_000 }, async () => {
  const lock = JSON.stringify(join(mkdtempSync(join(tmpdir(), 'vantgate-lock-')), 'x.lock'));
  const dead = JSON.stringify(`${hostname()} ${spawnSync(process.execPath, ['-e', '']).pid}`);
  // Each takes the lock, sees after 2 ms whether it still has it, and leaves it behind as one that was killed.
  const code = `import { writeFileSync } from 'node:fs'; const { clear, isMine, take } = await import(${JSON.stringify(new URL('../src/lock.ts', import.meta.url).href)});
    let held = 0, lost = 0; for (const end = Date.now() + 3000; Date.now() < end; ) { if (!take(${lock})) { clear(${lock}, 10_000); continue; } held++; Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2); if (isMine(${lock})) writeFileSync(${lock}, ${dead}); else lost++; }
    process.stdout.write(held + ' ' + lost);`;
  const done = await Promise.all([1, 2, 3, 4].map(async () => {
    const p = spawn(process.execPath, ['--input-type=module', '-e', code], { stdio: ['ignore', 'pipe', 'inherit'] });
    let out = '';
    p.stdout.on('data', (d) => (out += d));
    await once(p, 'close');
    return out.split(' ').map(Number) as [number, number];
  }));
  assert.ok(done.reduce((n, [held]) => n + held, 0) > 10, String(done));
  assert.equal(done.reduce((n, [, lost]) => n + lost, 0), 0, String(done));
});

test('audit: a mark left by one that was killed while it removed a dead lock holds nobody up, also when the clock was set back', () => {
  for (const seconds of [-3600, 3600]) {
    const { file, write } = make(1);
    const lock = `${file}.lock`;
    const dead = `${hostname()} ${spawnSync(process.execPath, ['-e', '']).pid}`;
    for (const f of [lock, `${lock}.clear`]) writeFileSync(f, dead);
    const at = Date.now() / 1000 + seconds;
    utimesSync(`${lock}.clear`, at, at);
    const start = performance.now();
    write({ event: 'call', tool: 'after' });
    assert.ok(performance.now() - start < 5000, String(performance.now() - start));
    assert.deepEqual([existsSync(lock), existsSync(`${lock}.clear`)], [false, false]);
  }
});

test('audit: when the log cannot be written a call is refused, and goes on when it can', { timeout: 30_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-audit-'));
  writeFileSync(join(dir, 'policy.yaml'), 'default: allow\nserver: { packageCheck: false }\n');
  const root = join(import.meta.dirname, '..');
  const p = spawn(process.execPath, [join(root, 'src/cli.ts'), '--dir', dir, '--', process.execPath, join(root, 'test/fake-server.ts')], { stdio: ['pipe', 'pipe', 'pipe'] });
  const lines = createInterface({ input: p.stdout })[Symbol.asyncIterator]();
  let err = '';
  p.stderr.on('data', (d) => (err += d));
  const call = async (id: number) => {
    p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'echo', arguments: { text: 'hi' } } }) + '\n');
    return JSON.parse((await lines.next()).value).result.content[0].text;
  };
  assert.equal(await call(1), 'hi');
  // A folder in the place of the head's new file: the line can be written, the head cannot.
  mkdirSync(join(dir, 'audit.jsonl.head.tmp'));
  assert.match(await call(2), /Blocked: the audit log cannot be written/);
  assert.match(await call(3), /Blocked: the audit log cannot be written/);
  rmSync(join(dir, 'audit.jsonl.head.tmp'), { recursive: true });
  assert.equal(await call(4), 'hi');
  p.stdin.end();
  await once(p, 'close');
  assert.equal(err.match(/cannot be written/g)?.length, 1);
  const file = join(dir, 'audit.jsonl');
  assert.equal(verifyAudit(file).ok, true);
  const calls = readFileSync(file, 'utf8').trim().split('\n').map((l) => JSON.parse(l)).filter((e) => e.event === 'call');
  assert.equal(calls.length, 2);
  assert.ok(calls[1].notRecorded >= 2);
});
