// `vantgate ui`: a local page to switch protections on and off. It edits policy.yaml, keeping its
// comments, and only ever writes a file that parsePolicy accepts. It listens on 127.0.0.1 only,
// every request needs a per-run token, and every change is written to the audit log.

import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { isMap, isSeq, parseDocument, type Document } from 'yaml';
import { openAudit, readAudit } from './audit.ts';
import { openInBrowser } from './approve.ts';
import { nameList, summarize } from './activity.ts';
import { actText } from './acttext.ts';
import { json, OTHER_USER, sameUser, tokenOk } from './peer.ts';
import { replaceFile } from './lock.ts';
import { noPolicy, parsePolicy, type Policy } from './policy.ts';
import type { PersonalKind } from './privacy.ts';
import { type Setup, setStopped } from './setup.ts';
import { matchLang, UI_LANGS, UI_SCRIPT, UI_STYLE } from './uitext.ts';
import { join } from 'node:path';

export interface Switch {
  id: string;
  group: 'general' | 'masking' | 'tools';
  label: string;
  help: string;
  /** The policy key the switch writes, as shown beside it. */
  key: string;
  /** true means the protection is on. */
  on: boolean;
}

interface Def {
  id: string;
  group: Switch['group'];
  label: string;
  help: string;
  key: string;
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
    key: 'default',
    label: 'Block tools the policy does not list',
    help: 'Off lets the model call any tool the server offers, not only the ones named below.',
    get: (p) => p.default === 'deny',
    set: (d, _p, on) => d.set('default', on ? 'deny' : 'allow'),
  },
  {
    id: 'injection',
    group: 'general',
    key: 'onInjection',
    label: 'Block hidden instructions',
    help: 'Tool descriptions and results that look like instructions to the model are blocked. Off only records them in the audit log.',
    get: (p) => p.onInjection === 'block',
    set: (d, _p, on) => d.set('onInjection', on ? 'block' : 'warn'),
  },
  {
    id: 'tool-change',
    group: 'general',
    key: 'onToolChange',
    label: 'Block tools that change or appear later',
    help: 'A tool whose definition changes after you first approved it, or a new tool, is blocked. Off only records it.',
    get: (p) => p.onToolChange === 'block',
    set: (d, _p, on) => d.set('onToolChange', on ? 'block' : 'warn'),
  },
  {
    id: 'risky-call',
    group: 'general',
    key: 'onRiskyCall',
    label: 'Ask before a risky call',
    help: 'You are asked before a tool gets a key or opens a file where keys are kept (.env, .ssh, .aws and the like), sends your files out, runs a download or a hidden command, changes a file that later runs by itself, changes a database, moves money, changes a login, overwrites a main branch, publishes a gist or makes a repository public, throws away work that was not committed, or reaches a system folder or an address in your own network. Off only records these and similar calls.',
    get: (p) => p.onRiskyCall !== 'warn',
    set: (d, _p, on) => (on ? d.delete('onRiskyCall') : d.set('onRiskyCall', 'warn')),
  },
  {
    id: 'ask-changes',
    group: 'general',
    key: 'askFor',
    label: 'Ask before tools that can change things',
    help: 'For tools your policy does not list: you are asked unless the server marks the tool as read-only. The mark is the server\'s own word. Off still asks before tools that are marked as destructive or named after deleting, unless the policy says askFor: off.',
    get: (p) => p.askFor === 'changes',
    set: (d, _p, on) => (on ? d.set('askFor', 'changes') : d.delete('askFor')),
  },
  {
    id: 'private-network',
    group: 'general',
    key: 'server.allowPrivateNetwork',
    label: 'Block remote servers on the private network',
    help: 'A remote server URL that resolves to 10.x, 172.16.x, 192.168.x and similar is refused. Cloud metadata addresses stay blocked either way.',
    get: (p) => !p.server.allowPrivateNetwork,
    set: (d, _p, on) => (on ? d.deleteIn(['server', 'allowPrivateNetwork']) : d.setIn(['server', 'allowPrivateNetwork'], true)),
  },
  {
    id: 'malware-check',
    group: 'general',
    key: 'server.malwareCheck',
    label: 'Refuse known malicious packages',
    help: 'Before a server run with npx, uvx and the like starts, its package and what that depends on are looked up in the public malware list. Only names and versions are sent. A server that runs from a folder on this computer has its code read for signs of a malware loader.',
    get: (p) => p.server.malwareCheck,
    set: (d, _p, on) => (on ? d.deleteIn(['server', 'malwareCheck']) : d.setIn(['server', 'malwareCheck'], false)),
  },
  {
    id: 'require-pinned',
    group: 'general',
    key: 'server.requirePinned',
    label: 'Start only servers with a fixed version',
    help: 'A server package without one exact version is refused, so a new or hijacked release cannot slip in. Off only warns.',
    get: (p) => p.server.requirePinned,
    set: (d, _p, on) => (on ? d.setIn(['server', 'requirePinned'], true) : d.deleteIn(['server', 'requirePinned'])),
  },
  ...MASKS.map(([kind, label, help]): Def => ({
    id: `mask-${kind}`,
    group: 'masking',
    key: `redact: ${kind}`,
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
        key: 'action: deny',
        label: `Block ${name}`,
        help: 'The tool is blocked and left out of the tool list the model sees.',
        get: (q) => q.tools.get(name)!.action === 'deny',
        set: (d, _q, on) => (on ? (ensure(d), d.setIn(at('action'), 'deny')) : unset(d, 'action')),
      },
      {
        id: `tool-confirm:${name}`,
        group: 'tools',
        key: 'confirm',
        label: `Ask me before ${name} runs`,
        help: 'You see the arguments and allow or deny each call. Where nobody can be asked, the call is blocked.',
        get: (q) => q.tools.get(name)!.confirm !== false,
        set: (d, _q, on) => (on ? (ensure(d), d.setIn(at('confirm'), true)) : unset(d, 'confirm')),
      },
      ...MARKS.map(([key, label, help]): Def => ({
        id: `tool-${key}:${name}`,
        group: 'tools',
        key,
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
  return defsFor(p).map(({ id, group, label, help, key, get }) => ({ id, group, label, help, key, on: get(p) }));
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
<style>${UI_STYLE}
.top{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:1rem}
h1{display:flex;align-items:center;gap:.5rem}h1 svg{width:20px;height:20px}
#file{margin:.25rem 0 0}
.bar{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem 1rem;padding:.7rem 1rem;border:1px solid var(--line);border-radius:8px;background:var(--soft);margin:1rem 0}
.bar button{max-width:100%}.bar span{flex:1;min-width:12rem}.bar.stopped{border-color:var(--bad)}
.rows{border:1px solid var(--line);border-radius:8px}.wide{overflow-x:auto;scroll-padding-left:11rem}
.row{display:grid;grid-template-columns:auto 1fr auto;gap:.1rem 1rem;align-items:start;padding:.65rem 1rem;border-top:1px solid var(--line);cursor:pointer}
.row:first-child{border-top:0}.row>div{min-width:0}.row b{font-weight:600;display:block}.row small,.legend{color:var(--dim);font-size:.9em}
.row .mono{color:var(--dim)}.row>.mono{white-space:nowrap}
.row.off{background:var(--warnbg)}.pill{font:600 .75em var(--mono);color:var(--warn);border:1px solid var(--warn);border-radius:4px;padding:0 .35rem;margin-left:.5rem;text-transform:uppercase}
.sw{appearance:none;width:34px;height:20px;border-radius:10px;background:var(--line);border:1px solid var(--dim);forced-color-adjust:none;position:relative;margin:.15rem 0 0;cursor:pointer;flex:none}
.sw::after{content:"";box-sizing:border-box;position:absolute;top:1px;left:1px;width:16px;height:16px;border-radius:50%;background:var(--bg);border:1px solid var(--dim)}
.sw:checked{background:var(--accent);border-color:var(--accent)}.sw:checked::after{left:15px;border-color:var(--bg)}
table{width:100%;min-width:36rem;border-collapse:collapse}td.mono{white-space:nowrap}th,td{padding:.55rem .75rem;border-top:1px solid var(--line);text-align:center;vertical-align:top}
tr:first-child th{border-top:0;background:var(--soft);font-weight:600}th:first-child,td:first-child{text-align:left}
tr>th:first-child{position:sticky;left:0;z-index:1;min-width:8rem;white-space:normal;overflow-wrap:anywhere}
tr+tr>th:first-child{background-color:var(--bg);box-shadow:inset 0 1px var(--line)}
th.mono{font-weight:400;white-space:nowrap}th .mono{display:block;white-space:nowrap;font-weight:400;color:var(--dim)}td input{width:1.1rem;height:1.1rem;accent-color:var(--accent);cursor:pointer}
.legend{margin:.6rem 0 0;padding:0;list-style:none}.legend b{color:var(--text)}
.stats{display:flex;flex-wrap:wrap;gap:.25rem 1.5rem;margin:0 0 .6rem}.stats b{font:600 1.15em var(--mono)}
.act{cursor:default;grid-template-columns:3.5rem 1fr auto}.act .n{font:600 1em var(--mono);text-align:right;color:var(--bad)}.act.off .n{color:var(--warn)}
#filter{width:100%;margin-top:2rem}
#status{position:sticky;top:.5rem;padding:.5rem 1rem;border-radius:6px;display:none;border:1px solid var(--line);margin-top:.75rem;background:var(--soft)}
#status.ok{display:block;border-color:var(--accent)}#status.err{display:block;border-color:var(--bad);color:var(--bad)}
.foot{margin:1.5rem 0 0}.foot p{margin:.25rem 0}[hidden]{display:none!important}
@media (max-width:600px){.row{grid-template-columns:auto 1fr}.row>.mono{grid-column:2;white-space:normal}}
</style></head><body><main>
<div class="top"><h1><svg viewBox="0 0 64 64" aria-hidden="true"><g fill="none" stroke="currentColor" stroke-width="7" stroke-linecap="round"><path d="M10 9 24 41M54 9 40 41"/></g><circle cx="32" cy="53" r="5.5" fill="var(--accent)"/></svg><span id="title"></span></h1><select id="lang"></select></div>
<p class="mono dim" id="file"></p>
<div id="status" role="status"></div>
<div class="bar" id="bar"><strong id="summary"></strong><span class="dim" id="stopnote"></span><button id="stop"></button></div>
<section id="activity"></section>
<input type="search" id="filter">
<div id="list"></div>
<div class="foot dim"><p id="note"></p><p id="always"></p></div></main>
<script nonce="${nonce}">
${UI_SCRIPT}
const token = new URLSearchParams(location.hash.slice(1)).get('t');
const $ = (id) => document.getElementById(id);
const status = (cls, text) => { $('status').className = cls; $('status').textContent = text; };
async function call(method, body, path = '/api/switches') {
  const res = await fetch(path, { method, headers: { 'content-type': 'application/json', 'x-vantgate-token': token }, body: body && JSON.stringify(body) });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error);
  return data;
}
function add(parent, tag, text, cls) { const n = document.createElement(tag); if (text !== undefined && text !== '') n.textContent = text; if (cls) n.className = cls; parent.append(n); return n; }
const words = (s, part) => (T[lang] && T[lang][s.id.split(':')[0] + '.' + part]) || T.en[s.id.split(':')[0] + '.' + part] || s[part];
let data, act;
function save(s, box) {
  return async () => {
    if (!box.checked && s.group !== 'tools' && !confirm(t('confirmOff', { label: words(s, 'label') }))) { box.checked = true; return; }
    try { data = await call('POST', { id: s.id, on: box.checked }); render(); status('ok', t('saved')); }
    catch (e) { box.checked = !box.checked; status('err', t('notSaved', { error: e.message })); }
  };
}
function showActivity() {
  const box = $('activity');
  box.replaceChildren();
  if (!act) return;
  const a = act.activity;
  const sum = (stopped) => a.groups.filter((g) => g.stopped === stopped).reduce((n, g) => n + g.count, 0);
  add(box, 'h2', t('activity', { days: act.days }));
  const stats = add(box, 'p', '', 'stats');
  for (const [n, key] of [[a.calls, 'a.calls'], [sum(true), 'a.stopped'], [sum(false), 'a.warned'], [a.masked, 'a.masked']]) { const s = add(stats, 'span'); add(s, 'b', String(n)); s.append(' ' + t(key, { n })); }
  if (!a.groups.length) { add(box, 'p', t('a.none'), 'dim'); return; }
  const rows = add(box, 'div', '', 'rows');
  for (const g of a.groups) {
    const row = add(rows, 'div', '', 'row act' + (g.stopped ? '' : ' off'));
    add(row, 'span', String(g.count), 'n');
    const text = add(row, 'div');
    add(text, 'b', g.what);
    if (g.list) add(text, 'div', g.list, 'mono');
    add(text, 'small', g.advice);
    add(row, 'span', t('a.last', { when: new Date(g.last).toLocaleString(lang) }), 'mono');
  }
}
function render() {
  const at = document.activeElement.id; // the rows are made anew: a keyboard user stays on the switch just used
  document.documentElement.lang = lang;
  document.title = t('title');
  $('title').textContent = t('title');
  $('lang').setAttribute('aria-label', t('lang'));
  $('filter').placeholder = t('filter');
  $('filter').setAttribute('aria-label', t('filter'));
  $('note').textContent = t('note');
  $('always').textContent = t('always');
  showActivity();
  if (!data) return;
  const { file, switches, stopped } = data;
  const guards = switches.filter((s) => s.group !== 'tools');
  $('summary').textContent = t('summary', { on: guards.filter((s) => s.on).length, all: guards.length });
  $('bar').className = 'bar' + (stopped ? ' stopped' : '');
  const button = $('stop');
  button.textContent = t(stopped ? 'resume' : 'stop');
  button.className = stopped ? 'primary' : 'danger';
  $('stopnote').textContent = t(stopped ? 'stoppedNote' : 'stopNote');
  button.onclick = async () => {
    try { data = await call('POST', { on: !stopped }, '/api/stop'); render(); status('ok', t(stopped ? 'resumeDone' : 'stopDone')); }
    catch (e) { status('err', t('notDone', { error: e.message })); }
  };
  $('file').textContent = t('file') + ': ' + file;
  const list = $('list');
  list.replaceChildren();
  for (const group of ['general', 'masking']) {
    const section = add(list, 'section');
    add(section, 'h2', t('g.' + group));
    const rows = add(section, 'div', '', 'rows');
    for (const s of guards.filter((x) => x.group === group)) {
      const row = add(rows, 'label', '', 'row' + (s.on ? '' : ' off'));
      const box = add(row, 'input', '', 'sw'); box.type = 'checkbox'; box.checked = s.on; box.id = 'sw-' + s.id; box.setAttribute('aria-label', words(s, 'label')); box.setAttribute('aria-describedby', 'help-' + s.id);
      const text = add(row, 'div');
      const b = add(text, 'b', words(s, 'label'));
      if (!s.on) add(b, 'span', t('off'), 'pill');
      add(text, 'small', words(s, 'help')).id = 'help-' + s.id;
      add(row, 'span', s.key, 'mono');
      row.dataset.find = (words(s, 'label') + ' ' + words(s, 'help') + ' ' + s.key + ' ' + s.label).toLowerCase();
      box.addEventListener('change', save(s, box));
    }
  }
  const tools = switches.filter((s) => s.group === 'tools');
  if (tools.length) {
    const section = add(list, 'section');
    add(section, 'h2', t('g.tools'));
    const table = add(add(section, 'div', '', 'rows wide'), 'table');
    const kinds = [...new Set(tools.map((s) => s.id.split(':')[0]))];
    const head = add(table, 'tr');
    add(head, 'th', t('tool')).scope = 'col';
    for (const kind of kinds) { const s = tools.find((x) => x.id.startsWith(kind + ':')); const th = add(head, 'th', words(s, 'label')); th.scope = 'col'; add(th, 'span', s.key, 'mono'); }
    for (const name of new Set(tools.map((s) => s.id.slice(s.id.indexOf(':') + 1)))) {
      const tr = add(table, 'tr', '', 'find');
      add(tr, 'th', name, 'mono').scope = 'row';
      tr.dataset.find = name.toLowerCase();
      for (const kind of kinds) {
        const s = tools.find((x) => x.id === kind + ':' + name);
        const box = add(add(tr, 'td'), 'input'); box.type = 'checkbox'; box.checked = s.on; box.id = 'sw-' + s.id; box.setAttribute('aria-label', name + ': ' + words(s, 'label'));
        box.addEventListener('change', save(s, box));
      }
    }
    const legend = add(section, 'ul', '', 'legend');
    for (const kind of kinds) { const s = tools.find((x) => x.id.startsWith(kind + ':')); const li = add(legend, 'li'); add(li, 'b', words(s, 'label')); li.append(' ' + words(s, 'help')); }
  }
  const none = add(list, 'p', t('noMatch'), 'dim'); none.id = 'nomatch'; none.setAttribute('role', 'status');
  filter();
  if (at.startsWith('sw-') && $(at)) $(at).focus();
}
function filter() {
  const q = $('filter').value.trim().toLowerCase();
  let shown = 0;
  for (const section of $('list').querySelectorAll('section')) {
    let some = 0;
    for (const row of section.querySelectorAll('[data-find]')) { row.hidden = !row.dataset.find.includes(q); if (!row.hidden) some++; }
    section.hidden = !some;
    shown += some;
  }
  if ($('nomatch')) $('nomatch').hidden = shown > 0;
}
for (const code of Object.keys(LANGS)) { const o = add($('lang'), 'option', LANGS[code]); o.value = code; }
$('lang').addEventListener('change', () => { lang = $('lang').value; render(); loadActivity(); call('POST', { lang }, '/api/lang').catch(() => {}); });
$('filter').addEventListener('input', filter);
addEventListener('keydown', (e) => { if (e.key === '/' && document.activeElement !== $('filter')) { e.preventDefault(); $('filter').focus(); } });
lang = pickLang(navigator.languages || [navigator.language]);
render();
const loadActivity = () => call('GET', undefined, '/api/activity?lang=' + lang).then((a) => { act = a; showActivity(); }, () => {});
call('GET').then((d) => { data = d; lang = d.lang || lang; $('lang').value = lang; render(); }, (e) => status('err', e.message)).then(loadActivity);
</script></body></html>`;

/** Starts the settings page and resolves with its address once it listens. `slow` is called once if no browser asked for the page within slowMs of opening it. */
export async function startUi(setup: Setup, opts: { port?: number; open?: boolean; slow?: () => void; slowMs?: number } = {}): Promise<{ url: string; close: () => void }> {
  const token = randomBytes(24).toString('hex');
  const audit = openAudit(setup.auditFile);
  let host = '';
  let waiting: NodeJS.Timeout | undefined;
  const langFile = join(setup.dir, 'lang');
  // The language picked on this page; `vantgate ui` gets a new port, so the browser cannot remember it.
  const savedLang = () => (existsSync(langFile) ? matchLang(readFileSync(langFile, 'utf8').trim()) : undefined) ?? null;
  const state = () => ({ file: setup.policyFile, lang: savedLang(), stopped: existsSync(setup.stopFile), switches: switches(readFileSync(setup.policyFile, 'utf8')) });

  const handle = async (req: IncomingMessage, res: ServerResponse) => {
    // A page on another site that points a name at 127.0.0.1 (DNS rebinding) sends its own Host.
    if (req.headers.host !== host) return json(res, 421, { error: 'wrong host' });
    if (!sameUser(req.socket)) return json(res, 403, { error: OTHER_USER });
    const asked = new URL(`http://x/${(req.url ?? '').slice(1)}`);
    const path = asked.pathname;
    if (req.method === 'GET' && path === '/') {
      clearTimeout(waiting);
      const nonce = randomBytes(16).toString('base64');
      return res
        .writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'`,
          'cache-control': 'no-store',
        })
        .end(PAGE(nonce));
    }
    if (path !== '/api/switches' && path !== '/api/activity' && path !== '/api/stop' && path !== '/api/lang') return json(res, 404, { error: 'not found' });
    if (!tokenOk(req, token)) return json(res, 403, { error: 'this page is out of date; open the address vantgate ui printed' });
    if (path === '/api/activity') {
      if (req.method !== 'GET') return json(res, 405, { error: 'method not allowed' });
      const lang = matchLang(asked.searchParams.get('lang') ?? undefined) ?? 'en';
      const since = Date.now() - ACTIVITY_DAYS * 864e5;
      const activity = summarize(readAudit(setup.auditFile, since), since);
      return json(res, 200, { days: ACTIVITY_DAYS, activity: { ...activity, groups: activity.groups.map((g) => ({ ...g, what: actText(lang, g.what), advice: actText(lang, g.advice), names: undefined, list: [nameList(g.names, (n) => ` +${n}`), g.programs.length ? `[${g.programs.join(', ')}]` : ''].filter(Boolean).join('  ') })) } });
    }
    if (!existsSync(setup.policyFile)) return json(res, 409, { error: noPolicy(setup.policyFile) });
    try {
      if (req.method === 'GET') return json(res, 200, state());
      if (req.method !== 'POST' || !String(req.headers['content-type']).startsWith('application/json')) return json(res, 405, { error: 'method not allowed' });
      let body = '';
      for await (const chunk of req) {
        body += chunk;
        if (body.length > 4096) return json(res, 413, { error: 'request too large' });
      }
      const { id, on, lang } = JSON.parse(body) as { id: unknown; on: unknown; lang: unknown };
      if (path === '/api/lang') {
        if (typeof lang !== 'string' || !Object.hasOwn(UI_LANGS, lang)) return json(res, 400, { error: 'unknown language' });
        writeFileSync(langFile, `${lang}\n`, { mode: 0o600 });
        return json(res, 200, state());
      }
      if (path === '/api/stop') {
        if (typeof on !== 'boolean') return json(res, 400, { error: 'bad request' });
        setStopped(setup, on, 'ui');
        return json(res, 200, state());
      }
      if (typeof id !== 'string' || typeof on !== 'boolean') return json(res, 400, { error: 'bad request' });
      const next = applySwitch(readFileSync(setup.policyFile, 'utf8'), id, on);
      replaceFile(realpathSync(setup.policyFile), next); // it may be a link into a folder with the user's other settings
      audit({ event: 'policy-change', via: 'ui', switch: id, on });
      return json(res, 200, state());
    } catch (e) {
      return json(res, 400, { error: (e as Error).message.replace(/^policy: /, 'the policy would be invalid: ') });
    }
  };
  // A log that cannot be read must not end the page, which also holds the stop button.
  const server = createServer((req, res) => void handle(req, res).catch((e) => json(res, 500, { error: (e as Error).message })));

  await new Promise<void>((ok) => server.listen(opts.port ?? 0, '127.0.0.1', ok));
  const port = (server.address() as { port: number }).port;
  host = `127.0.0.1:${port}`;
  // The token rides in the fragment, which the browser never sends to the server or in a Referer.
  const url = `http://${host}/#t=${token}`;
  if (opts.open) {
    openInBrowser(url, () => {}); // no browser to open: the address is printed anyway
    if (opts.slow) waiting = setTimeout(opts.slow, opts.slowMs ?? 5000);
  }
  return { url, close: () => (clearTimeout(waiting), server.close()) };
}
