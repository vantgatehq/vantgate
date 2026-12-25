// Asks the user to approve a tool call on a page in the local browser, for clients that cannot ask
// themselves (no elicitation). The page shows the tool and its arguments exactly, with invisible
// characters spelled out, and answers yes or no. Only this machine can reach it, only through the
// address vantgate opened (Host is checked against DNS rebinding), and every request needs a per-run
// token sent in a custom header, which another web page cannot add without a CORS preflight that
// this server never grants. No answer in time counts as no.

import { CMD } from './setup.ts';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { visible } from './detect.ts';
import { json, OTHER_USER, sameUser, tokenOk } from './peer.ts';
import { noteText } from './acttext.ts';
import { matchLang, UI_SCRIPT, UI_STYLE } from './uitext.ts';

export interface Approvals {
  /** `note` is vantgate's own sentence on why it asks, never text from a server. */
  ask(tool: string, args: unknown, note?: string, project?: string, /** false once nobody waits for the call anymore */ wanted?: () => boolean, /** `args` is a question of the server, and these are its answers; none for a plain yes */ labels?: string[]): Promise<boolean | 'project' | number>;
  close(): void;
}

// Characters that hide or reorder text: shown as \u{...} so what the user reads is what the server gets.
export const showValue = (args: unknown) => visible(JSON.stringify(args ?? {}, null, 2));

// The AI picks the order: a long text put first would push the path below the part of the box that is seen.
const shortestFirst = (args: unknown) =>
  typeof args === 'object' && args !== null && !Array.isArray(args) ? Object.fromEntries(Object.entries(args).map(([k, v]) => [JSON.stringify(v)?.length ?? 0, [k, v]] as const).sort(([a], [b]) => a - b).map(([, e]) => e)) : args;

const PAGE = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>vantgate: approve a tool call?</title>
<meta name="viewport" content="width=device-width, initial-scale=1"><style>${UI_STYLE}
body{max-width:52rem}h1{margin:0 0 .5rem}dl{display:grid;grid-template-columns:auto 1fr;gap:.5rem 1rem;margin:1rem 0}dt{color:var(--dim)}dd{margin:0;min-width:0}
#tool{font-weight:600}#note{color:var(--warn);font-weight:600;white-space:pre-line}#note:empty{display:none}
pre{font-family:var(--mono);background:var(--soft);border:1px solid var(--line);border-radius:8px;padding:1rem;margin:0;white-space:pre-wrap;word-break:break-all;max-height:60vh;overflow:auto}
.buttons{display:flex;gap:.75rem;flex-wrap:wrap}.buttons button{min-height:2.75rem;padding:.4rem 1.5rem}
#more{margin:.4rem 0 0;color:var(--warn)}#wider{margin-top:2rem;padding-top:.5rem;border-top:1px solid var(--line)}[hidden]{display:none!important}
</style></head><body><main>
<h1 id="title"></h1><p id="lead"></p><p id="note"></p>
<dl><dt id="ltool"></dt><dd class="mono" id="tool"></dd><dt id="largs"></dt><dd><pre id="args" tabindex="0" aria-labelledby="largs">…</pre><p id="more" hidden></p></dd></dl>
<p class="buttons" id="answers"><button id="no" class="primary"></button><button id="yes" disabled></button></p><p id="done" role="status"></p>
<div id="wider" hidden><p class="buttons"><button id="project" disabled></button></p><p id="folder"><span class="mono"></span> <span></span></p></div></main>
<script>
${UI_SCRIPT}
const p = new URLSearchParams(location.hash.slice(1)), token = p.get('t'), id = p.get('id');
lang = pickLang([p.get('lang'), ...(navigator.languages || [navigator.language])]);
document.documentElement.lang = lang;
for (const [id, key] of [['title', 'ap.title'], ['lead', 'ap.lead'], ['ltool', 'ap.tool'], ['largs', 'ap.args'], ['yes', 'ap.allow'], ['no', 'ap.deny'], ['project', 'ap.project'], ['more', 'ap.more']]) document.getElementById(id).textContent = t(key);
const call = (path, body) => fetch(path, { method: body ? 'POST' : 'GET', headers: { 'x-vantgate-token': token, 'content-type': 'application/json' }, body: body && JSON.stringify(body) }).then((r) => r.json());
document.title = 'Vantgate: ' + t('ap.title');
const end = (text) => { document.getElementById('done').textContent = text; document.querySelectorAll('button').forEach((b) => (b.disabled = true)); };
// No answer from vantgate: it ended, and the call with it.
const gone = () => end(t('ap.gone'));
let theirs = false;
const say = (yes, key) => call('/answer', { id, yes }).then((r) => (r.gone ? gone() : end(r.error ?? t(key))), gone);
const more = () => { const box = document.getElementById('args'); document.getElementById('more').hidden = box.scrollHeight <= box.clientHeight + 1; };
call('/request?lang=' + lang + '&id=' + encodeURIComponent(id)).then((r) => {
  if (r.error) return r.gone ? gone() : end(r.error);
  document.getElementById('tool').textContent = r.tool;
  document.getElementById('note').textContent = r.note ?? '';
  document.getElementById('args').textContent = r.args;
  if (r.labels) {
    for (const [id, key] of [['title', 'ap.asks'], ['lead', 'ap.asksLead'], ['largs', 'ap.question'], ['yes', 'ap.yes'], ['no', 'ap.no']]) document.getElementById(id).textContent = t(key);
    document.title = 'Vantgate: ' + t('ap.asks');
    if (r.labels.length) document.getElementById('yes').remove();
    // In quotes: these words are the server's, too.
    r.labels.forEach((label, n) => { const b = document.createElement('button'); b.className = 'yes'; b.disabled = true; b.textContent = '\u201c' + label + '\u201d'; b.onclick = () => say(n, 'ap.answered'); document.getElementById('answers').append(b); });
    theirs = true;
  }
  if (r.project) {
    const [where, but] = document.querySelectorAll('#folder span');
    where.textContent = r.project;
    but.textContent = t('ap.but');
    document.getElementById('wider').hidden = false;
  }
  more();
  addEventListener('resize', more);
  // Only now is there something to say yes to, and only once it has been in view for a second: a page that opens over another one
  // would take the click that was meant for the one below.
  let timer;
  const arm = () => { clearTimeout(timer); const off = (v) => { document.querySelectorAll('#yes,#project,.yes').forEach((b) => (b.disabled = v)); }; off(true); if (!document.hidden) timer = setTimeout(off, 1000, false); };
  document.addEventListener('visibilitychange', arm);
  arm();
}, gone);
for (const [b, yes] of [['yes', true], ['no', false], ['project', 'project']]) document.getElementById(b).onclick = () => say(yes, theirs ? 'ap.answered' : yes === 'project' ? 'ap.allowedProject' : yes ? 'ap.allowed' : 'ap.denied');
</script></body></html>`;

/**
 * The program that opens an address. It holds a token, and other accounts can read command lines on Linux and macOS.
 * macOS takes it on standard input, and the system hands it to the browser without a command line. Linux has no such
 * way, so there the page asks who is calling (peer.ts). On Windows a process can be read by its own account only.
 */
export function opener(url: string, platform = process.platform): { cmd: string; args: string[]; input?: string } {
  if (platform === 'win32') return { cmd: CMD(), args: ['/c', 'start', '""', `"${url}"`] };
  if (platform === 'darwin') return { cmd: '/usr/bin/osascript', args: ['-'], input: `open location ${JSON.stringify(url)}\n` };
  return { cmd: 'xdg-open', args: [url] };
}

/** Opens one of vantgate's own local addresses. Never pass a URL that came from a server: it reaches a command line. */
export function openInBrowser(url: string, failed: () => void) {
  // Under Node's test runner no window is opened on the developer's screen: the question counts as not asked, which is a no.
  if (process.env.NODE_TEST_CONTEXT) return failed();
  const { cmd, args, input } = opener(url);
  try {
    const child = spawn(cmd, args, { stdio: [input ? 'pipe' : 'ignore', 'ignore', 'ignore'], detached: true, windowsVerbatimArguments: true }).on('error', failed);
    if (input) child.on('exit', (code) => code && failed()).stdin!.on('error', () => {}).end(input);
    child.unref();
  } catch {
    failed();
  }
}

/**
 * A Chrome or Edge that was not running holds back every address, 127.0.0.1 too, while it looks for proxy settings:
 * up to 30 seconds.
 */
const OPENING_MS = 35_000;

/**
 * The user has timeoutMs from when the page first shows the call. What opening took is added, up to openingMs, so no
 * question stays open longer than the two together. A page that never shows the call is a no.
 * lang: the language the user picked for vantgate, if any; the browser's otherwise.
 * open: false prints nothing and opens nothing (tests pass a function to receive the page address).
 */
export function createApprovals({ open = true, timeoutMs, openingMs = OPENING_MS, lang }: { open?: boolean | ((url: string) => void); timeoutMs: number; openingMs?: number; lang?: () => string | undefined }): Approvals {
  const token = randomBytes(24).toString('hex');
  const waiting = new Map<string, { tool: string; args: string; note: string | undefined; project: string | undefined; labels: string[] | undefined; seen: () => void; wanted: () => boolean; done: (yes: boolean | 'project' | number) => void }>();
  let seq = 0;
  let host = '';
  let ready: Promise<void> | undefined;

  const stillOpen = (id: string | null) => {
    const w = id === null ? undefined : waiting.get(id);
    if (!w || w.wanted()) return w;
    w.done(false);
  };
  const server = createServer(async (req, res) => {
    if (req.headers.host !== host) return json(res, 421, { error: 'wrong host' });
    if (!sameUser(req.socket)) return json(res, 403, { error: OTHER_USER });
    const url = new URL(`http://x/${(req.url ?? '').slice(1)}`);
    // Never inside a frame: another site could lay its own picture over the page and take the click on Allow.
    if (req.method === 'GET' && url.pathname === '/') return res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'", 'x-frame-options': 'DENY' }).end(PAGE);
    if (!tokenOk(req, token)) return json(res, 403, { error: 'missing or wrong token' });
    if (req.method === 'GET' && url.pathname === '/request') {
      const w = stillOpen(url.searchParams.get('id'));
      w?.seen();
      return w ? json(res, 200, { tool: visible(w.tool), args: w.args, project: w.project, labels: w.labels?.map((l) => visible(l)), note: w.note && noteText(matchLang(url.searchParams.get('lang') ?? undefined) ?? 'en', w.note) }) : json(res, 404, { gone: true, error: 'This call was already answered or timed out.' });
    }
    if (req.method === 'POST' && url.pathname === '/answer') {
      let body = '';
      let a: { id?: unknown; yes?: unknown };
      try {
        for await (const c of req) if ((body += c).length > 1000) return json(res, 413, { error: 'too large' });
        a = JSON.parse(body) ?? {};
      } catch {
        return json(res, 400, { error: 'bad request' });
      }
      const w = stillOpen(typeof a.id === 'string' ? a.id : null);
      if (!w) return json(res, 404, { gone: true, error: 'This call was already answered or timed out.' });
      w.done(a.yes === 'project' && w.project !== undefined ? 'project' : typeof a.yes === 'number' && w.labels?.[a.yes] !== undefined ? a.yes : a.yes === true && !w.labels?.length);
      return json(res, 200, { ok: true });
    }
    json(res, 404, { error: 'not found' });
  });
  server.unref();

  return {
    async ask(tool, args, note, project, wanted = () => true, labels) {
      ready ??= new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok)).then(() => void (host = `127.0.0.1:${(server.address() as { port: number }).port}`));
      await ready;
      const id = String(++seq);
      return new Promise<boolean | 'project' | number>((resolve) => {
        const asked = performance.now();
        let timer = setTimeout(() => finish(false), Math.max(timeoutMs, openingMs));
        let first = true;
        const seen = () => {
          if (!first) return; // loading the page again gives no more time
          first = false;
          clearTimeout(timer);
          timer = setTimeout(() => finish(false), Math.min(timeoutMs, timeoutMs + openingMs - (performance.now() - asked)));
        };
        const finish = (yes: boolean | 'project' | number) => {
          clearTimeout(timer);
          waiting.delete(id);
          resolve(yes);
        };
        waiting.set(id, { tool, args: labels ? visible(String(args)) : showValue(shortestFirst(args)), note, project, labels, seen, wanted, done: finish });
        // The token rides in the fragment, which the browser never sends to a server or in a Referer.
        const picked = lang?.();
        const url = `http://${host}/#t=${token}&id=${id}${picked ? `&lang=${picked}` : ''}`;
        if (typeof open === 'function') return open(url);
        if (!open) return;
        openInBrowser(url, () => finish(false));
      });
    },
    close() {
      for (const w of waiting.values()) w.done(false);
      server.close();
    },
  };
}
