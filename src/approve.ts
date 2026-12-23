// Asks the user to approve a tool call on a page in the local browser, for clients that cannot ask
// themselves (no elicitation). The page shows the tool and its arguments exactly, with invisible
// characters spelled out, and answers yes or no. Only this machine can reach it, only through the
// address vantgate opened (Host is checked against DNS rebinding), and every request needs a per-run
// token sent in a custom header, which another web page cannot add without a CORS preflight that
// this server never grants. No answer in time counts as no.

import { CMD } from './setup.ts';
import { spawn } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { visible } from './detect.ts';
import { OTHER_USER, sameUser } from './peer.ts';
import { noteText } from './acttext.ts';
import { matchLang, UI_SCRIPT, UI_STYLE } from './uitext.ts';

export interface Approvals {
  /** `note` is vantgate's own sentence on why it asks, never text from a server. */
  ask(tool: string, args: unknown, note?: string): Promise<boolean>;
  close(): void;
}

// Characters that hide or reorder text: shown as \u{...} so what the user reads is what the server gets.
export const showValue = (args: unknown) => visible(JSON.stringify(args ?? {}, null, 2));

const PAGE = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>vantgate: approve a tool call?</title>
<meta name="viewport" content="width=device-width, initial-scale=1"><style>${UI_STYLE}
body{max-width:52rem}h1{margin:0 0 .5rem}dl{display:grid;grid-template-columns:auto 1fr;gap:.5rem 1rem;margin:1rem 0}dt{color:var(--dim)}dd{margin:0;min-width:0}
#tool{font-weight:600}#note{color:var(--warn);font-weight:600}#note:empty{display:none}
pre{font-family:var(--mono);background:var(--soft);border:1px solid var(--line);border-radius:8px;padding:1rem;margin:0;white-space:pre-wrap;word-break:break-all;max-height:60vh;overflow:auto}
.buttons{display:flex;gap:.75rem;flex-wrap:wrap}.buttons button{min-height:2.75rem;padding:.4rem 1.5rem}
</style></head><body><main>
<h1 id="title"></h1><p id="lead"></p><p id="note"></p>
<dl><dt id="ltool"></dt><dd class="mono" id="tool"></dd><dt id="largs"></dt><dd><pre id="args" tabindex="0" aria-labelledby="largs">…</pre></dd></dl>
<p class="buttons"><button id="no" class="primary"></button><button id="yes"></button></p><p id="done" role="status"></p></main>
<script>
${UI_SCRIPT}
lang = pickLang(navigator.languages || [navigator.language]);
document.documentElement.lang = lang;
for (const [id, key] of [['title', 'ap.title'], ['lead', 'ap.lead'], ['ltool', 'ap.tool'], ['largs', 'ap.args'], ['yes', 'ap.allow'], ['no', 'ap.deny']]) document.getElementById(id).textContent = t(key);
const p = new URLSearchParams(location.hash.slice(1)), token = p.get('t'), id = p.get('id');
const call = (path, body) => fetch(path, { method: body ? 'POST' : 'GET', headers: { 'x-vantgate-token': token, 'content-type': 'application/json' }, body: body && JSON.stringify(body) }).then((r) => r.json());
document.title = 'Vantgate: ' + t('ap.title');
const end = (text) => { document.getElementById('done').textContent = text; document.querySelectorAll('button').forEach((b) => (b.disabled = true)); };
// No answer from vantgate: it ended, and the call with it.
const gone = () => end(t('ap.gone'));
call('/request?lang=' + lang + '&id=' + encodeURIComponent(id)).then((r) => {
  if (r.error) return r.gone ? gone() : end(r.error);
  document.getElementById('tool').textContent = r.tool;
  document.getElementById('note').textContent = r.note ?? '';
  document.getElementById('args').textContent = r.args;
}, gone);
for (const yes of [true, false]) document.getElementById(yes ? 'yes' : 'no').onclick = () => call('/answer', { id, yes }).then((r) => (r.gone ? gone() : end(r.error ?? t(yes ? 'ap.allowed' : 'ap.denied'))), gone);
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

/** open: false prints nothing and opens nothing (tests pass a function to receive the page address). */
export function createApprovals({ open = true, timeoutMs }: { open?: boolean | ((url: string) => void); timeoutMs: number }): Approvals {
  const token = randomBytes(24).toString('hex');
  const waiting = new Map<string, { tool: string; args: string; note: string | undefined; done: (yes: boolean) => void }>();
  let seq = 0;
  let host = '';
  let ready: Promise<void> | undefined;

  const json = (res: ServerResponse, status: number, body: unknown) => res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' }).end(JSON.stringify(body));
  const tokenOk = (req: IncomingMessage) => {
    const got = Buffer.from(String(req.headers['x-vantgate-token'] ?? ''));
    return got.length === token.length && timingSafeEqual(got, Buffer.from(token));
  };
  const server = createServer(async (req, res) => {
    if (req.headers.host !== host) return json(res, 421, { error: 'wrong host' });
    if (!sameUser(req.socket)) return json(res, 403, { error: OTHER_USER });
    const url = new URL(`http://x/${(req.url ?? '').slice(1)}`);
    // Never inside a frame: another site could lay its own picture over the page and take the click on Allow.
    if (req.method === 'GET' && url.pathname === '/') return res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'", 'x-frame-options': 'DENY' }).end(PAGE);
    if (!tokenOk(req)) return json(res, 403, { error: 'missing or wrong token' });
    if (req.method === 'GET' && url.pathname === '/request') {
      const w = waiting.get(url.searchParams.get('id') ?? '');
      return w ? json(res, 200, { tool: w.tool, args: w.args, note: w.note && noteText(matchLang(url.searchParams.get('lang') ?? undefined) ?? 'en', w.note) }) : json(res, 404, { gone: true, error: 'This call was already answered or timed out.' });
    }
    if (req.method === 'POST' && url.pathname === '/answer') {
      let body = '';
      for await (const c of req) if ((body += c).length > 1000) return json(res, 413, { error: 'too large' });
      let a: { id?: unknown; yes?: unknown };
      try {
        a = JSON.parse(body);
      } catch {
        return json(res, 400, { error: 'bad request' });
      }
      const w = typeof a.id === 'string' ? waiting.get(a.id) : undefined;
      if (!w) return json(res, 404, { gone: true, error: 'This call was already answered or timed out.' });
      w.done(a.yes === true);
      return json(res, 200, { ok: true });
    }
    json(res, 404, { error: 'not found' });
  });
  server.unref();

  return {
    async ask(tool, args, note) {
      ready ??= new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok)).then(() => void (host = `127.0.0.1:${(server.address() as { port: number }).port}`));
      await ready;
      const id = String(++seq);
      return new Promise<boolean>((resolve) => {
        const timer = setTimeout(() => finish(false), timeoutMs);
        const finish = (yes: boolean) => {
          clearTimeout(timer);
          waiting.delete(id);
          resolve(yes);
        };
        waiting.set(id, { tool, args: showValue(args), note, done: finish });
        // The token rides in the fragment, which the browser never sends to a server or in a Referer.
        const url = `http://${host}/#t=${token}&id=${id}`;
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
