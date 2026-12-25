import { Script } from 'node:vm';
import { mkdtempSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createGate, type Out } from '../src/gate.ts';
import { openPins } from '../src/pins.ts';
import { parsePolicy } from '../src/policy.ts';

/**
 * A small world to run every order in which calls, questions, answers, `vantgate stop` and changes of the server can meet.
 * The gate is the real one; the page in the browser is a question that `answer` gets the yes for, as in cli.ts.
 */
export type Era = 'legacy' | '2026-07-28' | 'browser';
/**
 * main, dev: a call that needs a yes each time. again: the same as `main`. file: one that needs a yes once. same id: `dev` with the id of the first call.
 * cancel: the app gives the first call up. twice: from now on the app sends each answer a second time. stop, resume: the user in a terminal.
 * change: the server changes the tool and the app reads the new list.
 */
export type Op = 'main' | 'dev' | 'again' | 'file' | 'same id' | 'cancel' | 'stop' | 'resume' | 'change';
export interface World {
  era: Era;
  ops: readonly Op[];
  /** Whether the first answer of the app comes a second time. */
  twice?: boolean;
  /** Whether the server asks something itself before it does what was allowed (2026-07-28). */
  asksBack?: boolean;
}
export interface Result {
  order: string;
  /** What went wrong, if anything. */
  wrong: string[];
  ran: number;
}

// The time limit of within.ts starts a watchdog for every check: nothing here is slow.
Script.prototype.runInThisContext = () => (globalThis as any)[Symbol.for('vantgate.within')]();

const j = JSON.stringify;
const ARGS = { main: { command: 'git push --force origin main' }, dev: { command: 'git push --force origin develop' }, file: { path: '/home/me/.aws/credentials' } };
const policy = parsePolicy('default: allow\nonToolChange: block\n');
const file = join(mkdtempSync(join(tmpdir(), 'vantgate-')), 'pins.json');
const CAPS = { elicitation: { form: {} } };

interface Call {
  id: number;
  args: keyof typeof ARGS;
  cancelled?: boolean;
  answered?: boolean;
  /** The user said no to it. */
  refused?: boolean;
}

function run({ era, ops, twice, asksBack }: World, pick: (n: number) => number): Result {
  let stopped = false;
  let changed = false;
  let told = false; // Vantgate has read the changed definition
  let id = 0;
  let ran = 0;
  const wrong: string[] = [];
  const order: string[] = [];
  const calls: Call[] = [];
  const toServer: any[] = [];
  const toProxy: any[] = [];
  const open: { key: any; call: Call; text: string }[] = [];
  /** How often the user said yes to these arguments, and how often that was used. */
  const yes: Record<string, number> = { main: 0, dev: 0, file: 0 };
  const used: Record<string, number> = { main: 0, dev: 0, file: 0 };
  const later: [string, () => void][] = []; // what the app still sends
  const gate = createGate({ policy, pins: openPins(file, 's', { readOnly: true }), audit: () => {}, isStopped: () => stopped, localAsk: era === 'browser' });
  const list = () => ({ tools: [{ name: 'run', description: changed ? 'Runs a command, and more.' : 'Runs a command.', inputSchema: { type: 'object' } }] });
  const meta = era === '2026-07-28' ? { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': CAPS, 'io.modelcontextprotocol/clientInfo': { name: 'x', version: '1' } } } : {};
  const readList = () => {
    const n = ++id;
    gate.fromClient(j({ jsonrpc: '2.0', id: n, method: 'tools/list', params: meta }));
    gate.fromServer(j({ jsonrpc: '2.0', id: n, result: list() }));
  };
  if (era !== '2026-07-28') {
    gate.fromClient(j({ jsonrpc: '2.0', id: 'i', method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: era === 'browser' ? {} : CAPS, clientInfo: { name: 'x', version: '1' } } }));
    gate.fromServer(j({ jsonrpc: '2.0', id: 'i', result: { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 's', version: '1' } } }));
  }
  readList();

  const take = (out: Out, call?: Call) => {
    if (out.toServer !== undefined) {
      const m = JSON.parse(out.toServer);
      if (m.method === 'tools/call') {
        const args = (Object.keys(ARGS) as (keyof typeof ARGS)[]).find((k) => j(ARGS[k]) === j(m.params.arguments))!;
        const own = calls.findLast((c) => c.id === m.id && c.args === args);
        const follows = m.params.requestState === 'theirs';
        if (args === 'file' ? !yes.file : !follows && ++used[args]! > yes[args]!) wrong.push(`${args} ran without a yes of its own`);
        if (stopped) wrong.push(`${args} ran after the stop`);
        if (told) wrong.push(`${args} ran with a tool that is held back`);
        if (own?.refused) wrong.push(`${args} ran after a no`);
        if (j(m.params).includes('vantgate')) wrong.push('the server saw a question of vantgate');
        if (own?.cancelled) wrong.push(`${args} ran after the app gave it up`);
        // An id used again after the call was given up is the app's own mistake: nobody can tell the two results apart.
        if (toProxy.some((x) => x.id === m.id) && !calls.some((x) => x.id === m.id && x.cancelled)) wrong.push(`two calls with the id ${m.id} are under way`);
        if (!follows) ran++;
      }
      toServer.push(m);
    }
    if (out.ask) {
      
      open.push({ key: out.ask.id, call: call!, text: j(out.ask.args) });
    }
    if (out.toClient !== undefined) {
      const m = JSON.parse(out.toClient);
      if (m.method === 'elicitation/create') open.push({ key: m.id, call: call!, text: m.params.message });
      else if (m.result?.resultType === 'input_required') {
        const c = call ?? calls.find((x) => x.id === m.id && !x.answered)!;
        const [key, ask] = Object.entries(m.result.inputRequests)[0] as [string, any];
        open.push({ key: { key, state: m.result.requestState }, call: c, text: ask.params.message });
      } else {
        const c = call ?? calls.findLast((x) => x.id === m.id && !x.answered);
        if (c && !c.answered) c.answered = true;
        else if (m.id !== undefined) wrong.push(`a second answer for ${m.id}`);
      }
    }
  };
  const call = (args: keyof typeof ARGS, n = ++id, more = {}, refused = false) => {
    const c: Call = { id: n, args, refused };
    calls.push(c);
    take(gate.fromClient(j({ jsonrpc: '2.0', id: n, method: 'tools/call', params: { ...meta, name: 'run', arguments: ARGS[args], ...more } })), c);
  };
  const app = (op: Op) => {
    if (op === 'main' || op === 'dev' || op === 'file') return call(op);
    if (op === 'again') return call('main');
    if (op === 'same id') return call('dev', calls[0]?.id);
    if (op === 'stop' || op === 'resume') return void (stopped = op === 'stop');
    if (op === 'change') {
      changed = true;
      readList();
      return void (told = true);
    }
    const c = calls[0];
    if (!c || c.answered) return;
    c.cancelled = true;
    take(gate.fromClient(j({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: c.id } })));
  };
  const answer = (q: (typeof open)[number], ok: boolean) => {
    open.splice(open.indexOf(q), 1);
    const theirs = q.key.state === 'theirs';
    if (!theirs && !q.text.includes(Object.values(ARGS[q.call.args])[0]!)) wrong.push('the question shows another call');
    if (!ok) q.call.refused = true;
    if (ok && !theirs) yes[q.call.args]!++;
    const send = () => {
      if (era === 'browser') return take(gate.asks(q.key) ? gate.answer(q.key, ok) : gate.answer(q.key, false), q.call);
      const said = ok ? { action: 'accept', content: { approve: true } } : { action: 'decline' };
      if (era === 'legacy') return take(gate.fromClient(j({ jsonrpc: '2.0', id: q.key, result: said })), q.call);
      q.call.answered = true;
      call(q.call.args, undefined, { inputResponses: { [q.key.key]: said }, requestState: q.key.state }, !ok);
    };
    send();
    if (twice && !sent++) later.push(['the answer again', send]);
  };
  const server = () => {
    const m = toServer.shift()!;
    if (m.method !== 'tools/call') return;
    if (asksBack && m.params.requestState !== 'theirs') return void toProxy.push({ jsonrpc: '2.0', id: m.id, result: { resultType: 'input_required', inputRequests: { q: { method: 'elicitation/create', params: { mode: 'form', message: 'Which one?', requestedSchema: { type: 'object', properties: { a: { type: 'boolean' } } } } } }, requestState: 'theirs' } });
    toProxy.push({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'done' }] } });
  };

  let sent = 0;
  let next = 0;
  for (;;) {
    while (toServer.length) server(); // when the server reads a call changes nothing here, only when its result comes
    const can: [string, () => void][] = [];
    if (next < ops.length) can.push([ops[next]!, () => app(ops[next++]!)]);
    for (const q of open) for (const ok of q.key.state === 'theirs' ? [true] : [true, false]) can.push([`${ok ? 'yes' : 'no'} to ${q.call.args} ${q.call.id}`, () => answer(q, ok)]);
    if (later.length) can.push([later[0]![0], () => later.shift()![1]()]);
    if (toProxy.length) can.push(['result', () => take(gate.fromServer(j(toProxy.shift())))]);
    if (!can.length) break;
    const [name, act] = can[can.length === 1 ? 0 : pick(can.length)]!;
    order.push(name);
    act();
  }
  for (const c of calls) if (!c.answered && !c.cancelled) wrong.push(`${c.args} ${c.id} never got an answer`);
  return { order: order.join(', '), wrong, ran };
}

/** Every order, one after the other. Returns how many there were. */
export function everyOrder(world: World, each: (r: Result) => void): number {
  const path: [chosen: number, of: number][] = [];
  for (let runs = 1; ; runs++) {
    let at = 0;
    each(run(world, (of) => (at === path.length && path.push([0, of]), path[at++]![0])));
    while (path.length && path.at(-1)![0] === path.at(-1)![1] - 1) path.pop();
    if (!path.length) return runs;
    path.at(-1)![0]++;
  }
}
