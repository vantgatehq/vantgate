import { mkdtempSync } from 'node:fs';
import { Script } from 'node:vm';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createGate } from '../src/gate.ts';
import { openPins } from '../src/pins.ts';
import { parsePolicy } from '../src/policy.ts';

/**
 * A small world to run every order in which the messages of an app, Vantgate and a server can meet around the list of tools.
 * The gate and the pins are the real ones. What cli.ts does around them (it reads the list itself before the first call of a tool that it does
 * not know, and holds the later messages of the app back meanwhile) is repeated here in `call`; test/e2e.test.ts runs the real program.
 */
export type Mode = 'whole' | 'paged' | 'error' | 'silent' | 'empty' | 'empty first';
/** What the server changes once, at any moment: `mark` says that tidy is destructive from now on, `add` brings a tool, `fill` ends `empty first`. */
export type Change = 'none' | 'mark' | 'add' | 'fill';
/** list, next page, the calls, and a restart of the program (`new`: the server comes back in another version, in which tidy is destructive). */
export type Op = 'list' | 'next' | 'tidy' | 'save' | 'get' | 'zap' | 'restart' | 'new';
export interface World {
  policy: string;
  mode: Mode;
  change: Change;
  ops: readonly Op[];
}
export interface Seen {
  order: string;
  tool: Op;
  got: 'ran' | 'asked' | 'blocked' | 'stuck';
  /** Whether the server means the tool to be asked about at the moment that Vantgate decides. */
  risky: boolean;
  /** Whether Vantgate was told of the change by then. */
  told: boolean;
  text: string;
}

// The time limit of within.ts starts a watchdog for every check: nothing here is slow, and without it the runs take a fifth of the time.
Script.prototype.runInThisContext = () => (globalThis as any)[Symbol.for('vantgate.within')]();

const j = JSON.stringify;
const NAMES = { tidy: 'tidy_items', save: 'save_item', get: 'get_item', zap: 'zap_items' } as const;
let dir: string | undefined;
let files = 0;

/** One run. `pick` chooses among what can happen next. */
function run({ policy: yaml, mode, change, ops }: World, pick: (n: number) => number): Seen[] {
  const policy = parsePolicy(yaml);
  const file = join((dir ??= mkdtempSync(join(tmpdir(), 'vantgate-'))), `pins-${files++}.json`);
  const restarts = ops.some((o) => o === 'restart' || o === 'new');
  let gate!: ReturnType<typeof createGate>;
  let toServer: any[] = [];
  let toProxy: any[] = [];
  let version = '1';
  let changed = false;
  let told = false;
  let reading: { page: number; call: Op } | undefined; // like readList there
  let paged = false; // the app got a first page
  let id = 0;
  const order: string[] = [];
  const seen: Seen[] = [];
  const waits = new Map<number, Seen>();

  const tools = (): object[] => {
    const make = (name: string, annotations?: object) => ({ name, description: `Works on ${name}.`, inputSchema: { type: 'object' }, ...(annotations && { annotations }) });
    if (mode === 'empty' || (mode === 'empty first' && !changed)) return [];
    const risky = change !== 'mark' || changed || version === '2';
    return [make(NAMES.save), make(NAMES.get, { readOnlyHint: true }), make(NAMES.tidy, risky ? { destructiveHint: true } : { readOnlyHint: true }), ...(change === 'add' && changed ? [make(NAMES.zap, { destructiveHint: true })] : [])];
  };
  const start = () => {
    toServer = [];
    toProxy = [];
    reading = undefined;
    paged = false;
    told = changed || version === '2'; // it has to look again after a restart
    for (const [n, s] of waits) if (s.got === 'stuck') waits.delete(n), seen.splice(seen.indexOf(s), 1); // the program is gone, and the call with it
    gate = createGate({ policy, pins: openPins(file, 's', { readOnly: !restarts }), audit: () => {} });
    gate.fromClient(j({ jsonrpc: '2.0', id: 'i', method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: { elicitation: {} }, clientInfo: { name: 'x', version: '1' } } }));
    gate.fromServer(j({ jsonrpc: '2.0', id: 'i', result: { protocolVersion: '2025-11-25', capabilities: { tools: { listChanged: true } }, serverInfo: { name: 's', version } } }));
  };
  const send = (line: string | undefined) => void (line !== undefined && toServer.push(JSON.parse(line)));
  const readPage = (page: number, cursor?: string) => send(gate.fromClient(j({ jsonrpc: '2.0', id: `ours-${page}`, method: 'tools/list', params: { cursor } })).toServer);
  const decide = (op: Op) => {
    const n = ++id;
    const isRisky = op === 'zap' || (op === 'tidy' && (change !== 'mark' || changed || version === '2'));
    const s: Seen = { order: '', tool: op, got: 'stuck', risky: isRisky, told, text: '' };
    seen.push(s);
    const out = gate.fromClient(j({ jsonrpc: '2.0', id: n, method: 'tools/call', params: { name: NAMES[op as keyof typeof NAMES], arguments: {} } }));
    if (out.toServer) {
      waits.set(n, s);
      return send(out.toServer);
    }
    s.text = out.toClient ?? '';
    s.got = JSON.parse(s.text).method === 'elicitation/create' ? 'asked' : 'blocked';
  };
  const app = (op: Op) => {
    if (op === 'restart' || op === 'new') {
      if (op === 'new') version = '2';
      return start();
    }
    if (op === 'next' && !paged) return; // there is no next page yet
    if (op === 'list' || op === 'next') return send(gate.fromClient(j({ jsonrpc: '2.0', id: ++id, method: 'tools/list', params: op === 'next' ? { cursor: '2' } : {} })).toServer);
    if (gate.unlisted(NAMES[op as keyof typeof NAMES])) {
      reading = { page: 0, call: op };
      gate.askedList();
      return readPage(0);
    }
    decide(op);
  };
  const endRead = () => {
    const { call } = reading!;
    reading = undefined;
    decide(call);
  };
  const server = () => {
    const m = toServer.shift()!;
    if (m.id === undefined) return;
    const answer = (o: object) => void toProxy.push({ jsonrpc: '2.0', id: m.id, ...o });
    if (m.method !== 'tools/list') return answer({ result: { content: [{ type: 'text', text: 'done' }] } });
    if (mode === 'silent') return;
    if (mode === 'error') return answer({ error: { code: -32601, message: 'no list' } });
    const all = tools();
    if (mode !== 'paged') return answer({ result: { tools: all } });
    answer({ result: m.params?.cursor ? { tools: all.slice(2) } : { tools: all.slice(0, 2), nextCursor: '2' } });
  };
  const deliver = () => {
    const m = toProxy.shift()!;
    if (m.method) told = true;
    const out = gate.fromServer(j(m));
    if (out.toClient === undefined) return;
    const got = JSON.parse(out.toClient);
    if (typeof got.id === 'string' && got.id.startsWith('ours-')) {
      if (!reading || got.id !== `ours-${reading.page}`) return; // too late
      const cursor = got.result?.nextCursor;
      if (cursor === undefined) return endRead();
      return readPage(++reading.page, cursor);
    }
    if (got.result?.nextCursor !== undefined) paged = true;
    const s = waits.get(got.id);
    if (s) s.got = 'ran';
  };

  start();
  let next = 0;
  for (;;) {
    const can: [string, () => void][] = [];
    // Everything the app sends after a call that waits for the list stands behind it, except that the whole program can be stopped.
    if (next < ops.length && (!reading || ops[next] === 'restart' || ops[next] === 'new')) can.push([ops[next]!, () => app(ops[next++]!)]);
    if (toServer.length) can.push(['server', server]);
    if (toProxy.length) can.push(['answer', deliver]);
    if (change !== 'none' && !changed) can.push([change, () => ((changed = true), void toProxy.push({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' }))]);
    if (reading && !toServer.length && !toProxy.length) can.push(['15 seconds', endRead]);
    if (!can.length) break;
    const [name, act] = can[can.length === 1 ? 0 : pick(can.length)]!;
    order.push(name);
    act();
  }
  for (const s of seen) s.order = order.join(', ');
  return seen;
}

/** Every order, one after the other. Returns how many there were. */
export function everyOrder(world: World, each: (seen: Seen[]) => void): number {
  let path: [chosen: number, of: number][] = [];
  for (let runs = 1; ; runs++) {
    let at = 0;
    each(run(world, (of) => (at === path.length && path.push([0, of]), path[at++]![0])));
    while (path.length && path.at(-1)![0] === path.at(-1)![1] - 1) path.pop();
    if (!path.length) return runs;
    path.at(-1)![0]++;
  }
}

/** Every list of `ops`, up to `most` long, that has a call in it. */
export function* scripts(ops: readonly Op[], most: number): Generator<Op[]> {
  let all: Op[][] = [[]];
  for (let n = 1; n <= most; n++) {
    all = all.flatMap((s) => ops.map((o) => [...s, o]));
    yield* all.filter((s) => s.some((o) => o in NAMES));
  }
}
