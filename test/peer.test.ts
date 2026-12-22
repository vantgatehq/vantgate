import assert from 'node:assert/strict';
import { execFile, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createApprovals, opener } from '../src/approve.ts';
import { sameUser } from '../src/peer.ts';
import { resolveSetup } from '../src/setup.ts';
import { startUi } from '../src/ui.ts';

const linux = process.platform === 'linux';
const us = { remoteAddress: '127.0.0.1', remotePort: 40000, localAddress: '127.0.0.1', localPort: 8080 };
const row = (from: string, to: string, uid: number, state = '01') => `   7: ${from} ${to} ${state} 00000000:00000000 00:00000000 00000000 ${String(uid).padStart(5)}        0 123 1 0000 20 4 30 10 -1`;
const [caller, server] = ['0100007F:9C40', '0100007F:1F90'];
const ours = row(server, caller, 1000);

test('peer: only this account and root count as the user', { skip: !linux }, () => {
  const is = (...tables: (string[] | undefined)[]) => {
    let i = 0;
    return sameUser(us, () => tables[Math.min(i++, tables.length - 1)]?.join('\n'), 1000);
  };
  assert.equal(is([ours, row(caller, server, 1000)]), true);
  assert.equal(is([ours, row(caller, server, 0)]), true, 'root, which can do anything anyway');
  assert.equal(is([ours, row(caller, server, 1001)]), false);
  const v6 = '0000000000000000FFFF0000';
  assert.equal(is([ours, row(v6 + caller, v6 + server, 1001)]), false, 'through an IPv6 socket');
  assert.equal(is([row('0200007F:9C40', server, 1000), ours, row(caller, server, 1001)]), false, "the user's own connection from another address with the same port");
  assert.equal(is([row(server, caller, 0, '08'), row(caller, server, 0, '05')]), false, 'hung up: such a line has no owner and says 0');
  assert.equal(is([]), false);
  assert.equal(is([ours], []), false, 'hung up while the table was read');
  assert.equal(is([ours], [ours]), true, 'a caller outside this Linux, such as a Windows browser');
  assert.equal(is(undefined), true, 'the system does not tell');
});

test('peer: on macOS the address is not on the command line, and osascript understands it', () => {
  const url = 'http://127.0.0.1:8080/#t=0123456789abcdef&id=1';
  const { cmd, args, input } = opener(url, 'darwin');
  assert.doesNotMatch([cmd, ...args].join(' '), /127\.0\.0\.1|0123456789abcdef/);
  assert.equal(input, `open location "${url}"\n`);
  // Read by the real program, without opening a browser.
  if (process.platform === 'darwin') assert.equal(spawnSync(cmd, args, { input: `if false then\n${input}end if\nreturn "read"\n`, encoding: 'utf8' }).stdout, 'read\n');
});

test('peer: another account that has the address cannot use the settings page or answer a question', { skip: !linux || !(process.getuid!() === 0 || process.env.CI) }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-peer-'));
  writeFileSync(join(dir, 'policy.yaml'), 'default: deny\n');
  const ui = await startUi(resolveSetup({ dir }, []), {});
  let page = '';
  const approvals = createApprovals({ open: (u) => (page = u), timeoutMs: 20_000 });
  const answer = approvals.ask('delete_file', {});
  while (!page) await new Promise((r) => setTimeout(r, 10));
  const send = (url: string, path: string, body: object, other = false) =>
    new Promise<string>((ok) => {
      const u = new URL(url);
      const headers = { 'content-type': 'application/json', 'x-vantgate-token': new URLSearchParams(u.hash.slice(1)).get('t') };
      const code = `fetch(${JSON.stringify(u.origin + path)},{method:'POST',headers:${JSON.stringify(headers)},body:${JSON.stringify(JSON.stringify(body))}}).then(r=>console.log(r.status))`;
      // CI lets its account use sudo without a password; as root it works the same.
      const [cmd, ...args] = [...(other ? ['sudo', '-n', '-u', 'nobody'] : []), process.execPath, '-e', code];
      execFile(cmd!, args, { cwd: '/', env: { PATH: process.env.PATH } }, (_e, out) => ok(out.trim()));
    });
  try {
    const off = { id: 'default-deny', on: false };
    assert.equal(await send(ui.url, '/api/switches', off, true), '403');
    assert.match(readFileSync(join(dir, 'policy.yaml'), 'utf8'), /deny/);
    assert.equal(await send(ui.url, '/api/switches', off), '200');
    assert.equal(await send(page, '/answer', { id: '1', yes: true }, true), '403');
    assert.equal(await send(page, '/answer', { id: '1', yes: false }), '200');
    assert.equal(await answer, false, "the user's own answer counts");
  } finally {
    ui.close();
    approvals.close();
  }
});
