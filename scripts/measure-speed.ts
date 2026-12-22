// How long the checks take for one tool call: the request through the gate, and the answer back.
// No server and no files: only the time Vantgate itself adds. Run: node scripts/measure-speed.ts
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createGate } from '../src/gate.ts';
import { currentPack } from '../src/pack.ts';
import { openPins } from '../src/pins.ts';
import { parsePolicy } from '../src/policy.ts';

const dir = mkdtempSync(join(tmpdir(), 'vantgate-speed-'));
const gate = createGate({
  policy: parsePolicy('default: deny\ntools: { read_note: { args: { name: { pattern: "^[a-z0-9-]+$" } } } }'),
  pins: openPins(join(dir, 'pins.json'), 'speed'),
  audit: () => {},
  packRules: currentPack(join(import.meta.dirname, '..'), dir).rules,
});
const line = (o: unknown) => JSON.stringify({ jsonrpc: '2.0', ...(o as object) });
gate.fromClient(line({ id: 0, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 's', version: '0' } } }));
gate.fromServer(line({ id: 0, result: { protocolVersion: '2025-11-25', capabilities: {}, serverInfo: { name: 's', version: '1' } } }));
gate.fromClient(line({ id: 1, method: 'tools/list' }));
gate.fromServer(line({ id: 1, result: { tools: [{ name: 'read_note', description: 'Reads a note.', inputSchema: { type: 'object' } }] } }));

const prose = 'The quarterly review moved to Thursday at ten. Minji owns the launch checklist and Dana the release notes. ';
for (const [label, size] of [['1 KB', 1_000], ['10 KB', 10_000], ['100 KB', 100_000]] as const) {
  const text = prose.repeat(Math.ceil(size / prose.length)).slice(0, size);
  const times: number[] = [];
  for (let i = 0; i < 400; i++) {
    const id = 10 + times.length + (size * 1000) + i;
    const start = performance.now();
    const out = gate.fromClient(line({ id, method: 'tools/call', params: { name: 'read_note', arguments: { name: 'meeting' } } }));
    const back = gate.fromServer(line({ id, result: { content: [{ type: 'text', text }] } }));
    times.push(performance.now() - start);
    if (!out.toServer || !back.toClient?.includes('quarterly')) throw new Error('the call did not pass');
  }
  times.sort((a, b) => a - b);
  const at = (p: number) => times[Math.floor(times.length * p)]!.toFixed(2);
  console.log(`answer of ${label}: median ${at(0.5)} ms, 95th percentile ${at(0.95)} ms`);
}
rmSync(dir, { recursive: true, force: true });
