// `vantgate ui`: a local page to switch protections on and off. It edits policy.yaml, keeping its
// comments, and only ever writes a file that parsePolicy accepts. It listens on 127.0.0.1 only,
// every request needs a per-run token, and every change is written to the audit log.

import { spawn } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { isMap, isSeq, parseDocument, type Document } from 'yaml';
import { openAudit, readAudit } from './audit.ts';
import { nameList, summarize } from './activity.ts';
import { parsePolicy, type Policy } from './policy.ts';
import type { PersonalKind } from './privacy.ts';
import { type Setup, setStopped } from './setup.ts';

export interface Switch {
  id: string;
  group: 'general' | 'masking' | 'tools';
  label: string;
  help: string;
  /** true means the protection is on. */
  on: boolean;
}

interface Def {
  id: string;
  group: Switch['group'];
  label: string;
  help: string;
  get: (p: Policy) => boolean;
  set: (doc: Document, p: Policy, on: boolean) => void;
}

const MASKS: [PersonalKind, string, string][] = [
  ['credentials', 'Mask API keys and tokens', 'AWS, GitHub, Slack, Stripe, OpenAI and Anthropic keys, JWTs, private keys and passwords in URLs are hidden from the model.'],
  ['email', 'Mask email addresses', 'Email addresses in server output are hidden from the model.'],
  ['phone', 'Mask phone numbers', 'Phone numbers in server output are hidden from the model.'],
  ['card', 'Mask card numbers', 'Card numbers that pass the Luhn check are hidden from the model.'],
  ['kr-rrn', 'Mask Korean resident registration numbers', 'Resident registration numbers in server output are hidden from the model.'],
];

const GENERAL: Def[] = [
  {
    id: 'default-deny',
    group: 'general',
    label: 'Block tools the policy does not list',
    help: 'Off lets the model call any tool the server offers, not only the ones named below.',
    get: (p) => p.default === 'deny',
    set: (d, _p, on) => d.set('default', on ? 'deny' : 'allow'),
  },
  {
    id: 'injection',
    group: 'general',
    label: 'Block hidden instructions',
    help: 'Tool descriptions and results that look like instructions to the model are blocked. Off only records them in the audit log.',
    get: (p) => p.onInjection === 'block',
    set: (d, _p, on) => d.set('onInjection', on ? 'block' : 'warn'),
  },
  {
    id: 'tool-change',
    group: 'general',
    label: 'Block tools that change or appear later',
    help: 'A tool whose definition changes after you first approved it, or a new tool, is blocked. Off only records it.',
    get: (p) => p.onToolChange === 'block',
    set: (d, _p, on) => d.set('onToolChange', on ? 'block' : 'warn'),
  },
  {
    id: 'risky-call',
    group: 'general',
    label: 'Ask before a call that handles keys or hides what it runs',
    help: 'You are asked before a tool gets a key or password, opens a file where keys are kept (.env, .ssh, .aws and the like), or runs a command written to hide what it does. Off only records it.',
    get: (p) => p.onRiskyCall !== 'warn',
    set: (d, _p, on) => (on ? d.delete('onRiskyCall') : d.set('onRiskyCall', 'warn')),
  },
  {
    id: 'ask-changes',
    group: 'general',
    label: 'Ask before tools that can change things',
    help: 'For tools your policy does not list: you are asked unless the server marks the tool as read-only. The mark is the server\'s own word.',
    get: (p) => p.askFor === 'changes',
    set: (d, _p, on) => (on ? d.set('askFor', 'changes') : d.delete('askFor')),
  },
  {
    id: 'private-network',
    group: 'general',
    label: 'Block remote servers on the private network',
    help: 'A remote server URL that resolves to 10.x, 172.16.x, 192.168.x and similar is refused. Cloud metadata addresses stay blocked either way.',
    get: (p) => !p.server.allowPrivateNetwork,
    set: (d, _p, on) => (on ? d.deleteIn(['server', 'allowPrivateNetwork']) : d.setIn(['server', 'allowPrivateNetwork'], true)),
  },
  {
    id: 'malware-check',
    group: 'general',
    label: 'Refuse known malicious packages',
    help: 'Before a server run with npx, uvx and the like starts, its package and what that depends on are looked up in the public malware list. Only names and versions are sent.',
    get: (p) => p.server.malwareCheck,
    set: (d, _p, on) => (on ? d.deleteIn(['server', 'malwareCheck']) : d.setIn(['server', 'malwareCheck'], false)),
  },
  {
    id: 'require-pinned',
    group: 'general',
    label: 'Start only servers with a fixed version',
    help: 'A server package without one exact version is refused, so a new or hijacked release cannot slip in. Off only warns.',
    get: (p) => p.server.requirePinned,
    set: (d, _p, on) => (on ? d.setIn(['server', 'requirePinned'], true) : d.deleteIn(['server', 'requirePinned'])),
  },
  ...MASKS.map(([kind, label, help]): Def => ({
    id: `mask-${kind}`,
    group: 'masking',
    label,
    help,
    get: (p) => p.redact.includes(kind),
    set: (d, p, on) => {
      const next = on ? [...new Set([...p.redact, kind])] : p.redact.filter((k) => k !== kind);
      d.set('redact', d.createNode(next, { flow: true }));
    },
  })),
];

const MARKS: ['private' | 'source' | 'sink', string, string][] = [
  ['private', 'reads my own data', 'When a tool that sends data out would send a piece of it, you are asked first.'],
  ['source', 'reads content from strangers', 'After it ran, tools that send data out are blocked for the rest of the session.'],
  ['sink', 'sends data out', 'Blocked after content from strangers was read; asks first when it carries your own data.'],
];

function toolDefs(p: Policy): Def[] {
  const defs: Def[] = [];
  for (const name of p.tools.keys()) {
    const at = (key: string) => ['tools', name, key];
    // `name: {}` or `name:` has no map to set a key in yet.
    const ensure = (d: Document) => {
      if (!isMap(d.getIn(['tools', name]))) d.setIn(['tools', name], d.createNode({}));
    };
    const unset = (d: Document, key: string) => {
      if (isMap(d.getIn(['tools', name]))) d.deleteIn(at(key));
    };
    defs.push(
      {
        id: `tool-deny:${name}`,
        group: 'tools',
        label: `Block ${name}`,
        help: 'The tool is blocked and left out of the tool list the model sees.',
        get: (q) => q.tools.get(name)!.action === 'deny',
        set: (d, _q, on) => (on ? (ensure(d), d.setIn(at('action'), 'deny')) : unset(d, 'action')),
      },
      {
        id: `tool-confirm:${name}`,
        group: 'tools',
        label: `Ask me before ${name} runs`,
        help: 'You see the arguments and approve each call. Clients that cannot ask get a refusal.',
        get: (q) => q.tools.get(name)!.confirm,
        set: (d, _q, on) => (on ? (ensure(d), d.setIn(at('confirm'), true)) : unset(d, 'confirm')),
      },
      ...MARKS.map(([key, label, help]): Def => ({
        id: `tool-${key}:${name}`,
        group: 'tools',
        label: `${name} ${label}`,
        help,
        get: (q) => q.tools.get(name)![key],
        set: (d, _q, on) => (on ? (ensure(d), d.setIn(at(key), true)) : unset(d, key)),
      })),
    );
  }
  return defs;
}

const defsFor = (p: Policy) => [...GENERAL, ...toolDefs(p)];

export function switches(text: string): Switch[] {
  const p = parsePolicy(text);
  return defsFor(p).map(({ id, group, label, help, get }) => ({ id, group, label, help, on: get(p) }));
}

/** The policy text with one switch changed; throws if the switch is unknown or the result is not a valid policy. */
export function applySwitch(text: string, id: string, on: boolean): string {
  const p = parsePolicy(text);
  const def = defsFor(p).find((d) => d.id === id);
  if (!def) throw new Error('unknown switch');
  const doc = parseDocument(text);
  if (doc.errors.length) throw new Error('the policy file cannot be parsed');
  if (doc.contents === null || (!isMap(doc.contents) && !isSeq(doc.contents))) doc.contents = doc.createNode({}) as never;
  def.set(doc, p, on);
  const next = doc.toString();
  if (def.get(parsePolicy(next)) !== on) throw new Error('the change did not take effect');
  return next;
}

const ACTIVITY_DAYS = 7;

const PAGE = (nonce: string) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vantgate settings</title>
<style>
body{font:15px/1.5 system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;color:#1d1d1f;background:#fafafa}
h1{font-size:1.4rem;margin:0 0 .25rem}#file{overflow-wrap:anywhere}h2{font-size:1rem;margin:2rem 0 .5rem;color:#555}
.note{color:#555;margin:0 0 1rem}.row{display:flex;gap:1rem;align-items:flex-start;padding:.75rem 1rem;background:#fff;border:1px solid #e3e3e3;border-radius:8px;margin:.4rem 0}
.row div{flex:1}.row b{display:block;font-weight:600}.row small{color:#666}
.off{border-color:#e0a800;background:#fffbea}
input[type=checkbox]{width:2.6rem;height:1.4rem;margin-top:.15rem;accent-color:#1a7f37;cursor:pointer}
button{font:inherit;padding:.4rem 1rem;border-radius:6px;border:1px solid #888;background:#fff;cursor:pointer}button.danger{background:#b3261e;border-color:#b3261e;color:#fff}
#status{position:sticky;top:0;padding:.5rem 1rem;border-radius:6px;display:none}
#status.ok{display:block;background:#e6f4ea}#status.err{display:block;background:#fde7e9}
</style></head><body>
<h1>Vantgate settings</h1>
<p class="note" id="file"></p>
<p class="note">Changes are saved to the policy file and recorded in the audit log. Restart your MCP client so running proxies pick them up. Message size limits, strict message checks, path checks, cloud metadata blocking and the audit log are always on.</p>
<div id="status"></div><p id="stopline"><button id="stop"></button> <span id="stopnote"></span></p><section id="activity"></section><div id="list"></div>
<script nonce="${nonce}">
const token = new URLSearchParams(location.hash.slice(1)).get('t');
const titles = { general: 'Protections', masking: 'Hide data from the model', tools: 'Tools in your policy' };
const status = (cls, text) => { const s = document.getElementById('status'); s.className = cls; s.textContent = text; };
async function call(method, body, path = '/api/switches') {
  const res = await fetch(path, { method, headers: { 'content-type': 'application/json', 'x-vantgate-token': token }, body: body && JSON.stringify(body) });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error);
  return data;
}
function add(parent, tag, text, cls) { const n = document.createElement(tag); if (text) n.textContent = text; if (cls) n.className = cls; parent.append(n); return n; }
function showActivity({ days, activity: a }) {
  const box = document.getElementById('activity');
  add(box, 'h2', 'Last ' + days + ' days');
  add(box, 'p', a.calls + ' tool calls, ' + a.masked + ' secrets or personal details masked.' + (a.asked.allowed + a.asked.denied ? ' You allowed ' + a.asked.allowed + ' and refused ' + a.asked.denied + ' of the calls you were asked about.' : '') + (a.hidden ? ' Your policy hides ' + a.hidden + ' tools from the AI.' : ''), 'note');
  if (!a.groups.length) add(box, 'p', 'Nothing was stopped.', 'note');
  for (const g of a.groups) {
    const text = add(add(box, 'div', '', 'row' + (g.stopped ? '' : ' off')), 'div');
    add(text, 'b', g.what + ': ' + g.count + (g.stopped ? ' stopped' : ' warned about'));
    if (g.list) add(text, 'div', g.list);
    add(text, 'small', 'Last ' + new Date(g.last).toLocaleString() + '. ' + g.advice);
  }
}
function render({ file, switches, stopped }) {
  const button = document.getElementById('stop');
  button.textContent = stopped ? 'Resume tool calls' : 'Stop everything';
  button.className = stopped ? '' : 'danger';
  document.getElementById('stopnote').textContent = stopped ? 'Stopped: every tool call is blocked.' : 'Blocks every tool call of every server at once, until you resume.';
  button.onclick = async () => {
    try { render(await call('POST', { on: !stopped }, '/api/stop')); status('ok', stopped ? 'Tool calls work again.' : 'Stopped. This works at once, without a restart.'); }
    catch (e) { status('err', 'Not done: ' + e.message); }
  };
  document.getElementById('file').textContent = 'Policy file: ' + file;
  const list = document.getElementById('list');
  list.replaceChildren();
  for (const group of ['general', 'masking', 'tools']) {
    const items = switches.filter((s) => s.group === group);
    if (!items.length) continue;
    const h = document.createElement('h2'); h.textContent = titles[group]; list.append(h);
    for (const s of items) {
      const row = document.createElement('label'); row.className = 'row' + (s.on || group === 'tools' ? '' : ' off');
      const box = document.createElement('input'); box.type = 'checkbox'; box.checked = s.on; box.setAttribute('aria-label', s.label);
      const text = document.createElement('div');
      const b = document.createElement('b'); b.textContent = s.label;
      const small = document.createElement('small'); small.textContent = s.help;
      text.append(b, small); row.append(box, text); list.append(row);
      box.addEventListener('change', async () => {
        if (!box.checked && group !== 'tools' && !confirm('Turn off "' + s.label + '"? This lowers your protection.')) { box.checked = true; return; }
        try { render(await call('POST', { id: s.id, on: box.checked })); status('ok', 'Saved. Restart your MCP client to apply.'); }
        catch (e) { box.checked = !box.checked; status('err', 'Not saved: ' + e.message); }
      });
    }
  }
}
call('GET').then(render, (e) => status('err', e.message));
call('GET', undefined, '/api/activity').then(showActivity, () => {});
</script></body></html>`;

/** Starts the settings page and resolves with its address once it listens. */
export async function startUi(setup: Setup, opts: { port?: number; open?: boolean } = {}): Promise<{ url: string; close: () => void }> {
  const token = randomBytes(24).toString('hex');
  const audit = openAudit(setup.auditFile);
  let host = '';
  const json = (res: ServerResponse, code: number, body: unknown) => res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store' }).end(JSON.stringify(body));
  const state = () => ({ file: setup.policyFile, stopped: existsSync(setup.stopFile), switches: switches(readFileSync(setup.policyFile, 'utf8')) });
  const tokenOk = (req: IncomingMessage) => {
    const got = Buffer.from(String(req.headers['x-vantgate-token'] ?? ''));
    return got.length === token.length && timingSafeEqual(got, Buffer.from(token));
  };

  const server = createServer(async (req, res) => {
    // A page on another site that points a name at 127.0.0.1 (DNS rebinding) sends its own Host.
    if (req.headers.host !== host) return json(res, 421, { error: 'wrong host' });
    const path = new URL(req.url ?? '/', 'http://x').pathname;
    if (req.method === 'GET' && path === '/') {
      const nonce = randomBytes(16).toString('base64');
      return res
        .writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'`,
          'cache-control': 'no-store',
        })
        .end(PAGE(nonce));
    }
    if (path !== '/api/switches' && path !== '/api/activity' && path !== '/api/stop') return json(res, 404, { error: 'not found' });
    if (!tokenOk(req)) return json(res, 403, { error: 'this page is out of date; open the address vantgate ui printed' });
    if (path === '/api/activity') {
      if (req.method !== 'GET') return json(res, 405, { error: 'method not allowed' });
      const since = Date.now() - ACTIVITY_DAYS * 864e5;
      const activity = summarize(readAudit(setup.auditFile, since), since);
      return json(res, 200, { days: ACTIVITY_DAYS, activity: { ...activity, groups: activity.groups.map((g) => ({ ...g, names: undefined, list: [nameList(g.names), g.programs.length ? `on ${g.programs.join(', ')}` : ''].filter(Boolean).join(' ') })) } });
    }
    if (!existsSync(setup.policyFile)) return json(res, 409, { error: `no policy file at ${setup.policyFile}; run "vantgate init" first` });
    try {
      if (req.method === 'GET') return json(res, 200, state());
      if (req.method !== 'POST' || !String(req.headers['content-type']).startsWith('application/json')) return json(res, 405, { error: 'method not allowed' });
      let body = '';
      for await (const chunk of req) {
        body += chunk;
        if (body.length > 4096) return json(res, 413, { error: 'request too large' });
      }
      const { id, on } = JSON.parse(body) as { id: unknown; on: unknown };
      if (path === '/api/stop') {
        if (typeof on !== 'boolean') return json(res, 400, { error: 'bad request' });
        setStopped(setup, on, 'ui');
        return json(res, 200, state());
      }
      if (typeof id !== 'string' || typeof on !== 'boolean') return json(res, 400, { error: 'bad request' });
      const next = applySwitch(readFileSync(setup.policyFile, 'utf8'), id, on);
      const tmp = `${setup.policyFile}.${process.pid}.tmp`;
      writeFileSync(tmp, next, { mode: 0o600 });
      renameSync(tmp, setup.policyFile);
      audit({ event: 'policy-change', via: 'ui', switch: id, on });
      return json(res, 200, state());
    } catch (e) {
      return json(res, 400, { error: (e as Error).message.replace(/^policy: /, 'the policy would be invalid: ') });
    }
  });

  await new Promise<void>((ok) => server.listen(opts.port ?? 0, '127.0.0.1', ok));
  const port = (server.address() as { port: number }).port;
  host = `127.0.0.1:${port}`;
  // The token rides in the fragment, which the browser never sends to the server or in a Referer.
  const url = `http://${host}/#t=${token}`;
  if (opts.open) {
    const [cmd, args] = process.platform === 'win32' ? ['cmd', ['/c', 'start', '""', `"${url}"`]] : [process.platform === 'darwin' ? 'open' : 'xdg-open', [url]];
    try {
      spawn(cmd, args as string[], { stdio: 'ignore', detached: true, windowsVerbatimArguments: true }).on('error', () => {}).unref();
    } catch {
      // No browser to open: the address is printed anyway.
    }
  }
  return { url, close: () => server.close() };
}
