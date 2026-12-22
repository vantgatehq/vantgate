// Time from starting a server command to its answer to initialize, median of 15 runs.
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const root = join(import.meta.dirname, '..');
const dir = mkdtempSync(join(tmpdir(), 'vantgate-start-'));
writeFileSync(join(dir, 'policy.yaml'), 'default: allow\n');
const once = (args) => new Promise((res) => { const t = performance.now(); const p = spawn(process.execPath, args, { stdio: ['pipe', 'pipe', 'ignore'] }); p.stdout.once('data', () => { res(performance.now() - t); p.kill(); }); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '0' } } }) + '\n'); });
const med = async (args) => { const a = []; for (let i = 0; i < 15; i++) a.push(await once(args)); a.sort((x, y) => x - y); return `${a[7].toFixed(0)} ms (fastest ${a[0].toFixed(0)}, slowest ${a[14].toFixed(0)})`; };
const server = [join(root, 'test/fake-server.ts')];
console.log('server alone:        ', await med(server));
console.log('through dist proxy:  ', await med([join(root, 'dist/cli.js'), '--dir', dir, '--', process.execPath, ...server]));
