// Asks the user to approve a tool call on a page in the local browser, for clients that cannot ask
// themselves (no elicitation). The page shows the tool and its arguments exactly, with invisible
// characters spelled out, and answers yes or no. Only this machine can reach it, only through the
// address vantgate opened (Host is checked against DNS rebinding), and every request needs a per-run
// token sent in a custom header, which another web page cannot add without a CORS preflight that
// this server never grants. No answer in time counts as no.

import { spawn } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';

export interface Approvals {
  /** `note` is vantgate's own sentence on why it asks, never text from a server. */
  ask(tool: string, args: unknown, note?: string): Promise<boolean>;
  close(): void;
}

// Characters that hide or reorder text: shown as \u{...} so what the user reads is what the server gets.
const HIDDEN = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u115f\u1160\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/gu;
export const showValue = (args: unknown) => JSON.stringify(args ?? {}, null, 2).replace(HIDDEN, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`);

const PAGE = `<!doctype html><meta charset="utf-8"><title>vantgate: approve a tool call?</title>
<meta name="viewport" content="width=device-width, initial-scale=1"><style>body{font:15px system-ui,sans-serif;max-width:52rem;margin:2rem auto;padding:0 1rem}pre{background:#f4f4f4;padding:1rem;white-space:pre-wrap;word-break:break-all;max-height:60vh;overflow:auto}button{font-size:1rem;padding:.5rem 1.5rem;margin-right:1rem}</style>
<h1>Allow this tool call?</h1><p>An AI tool wants to run <b id="tool"></b> with these arguments. Check every value before you allow it.</p><p><strong id="note"></strong></p>
<pre id="args">loading...</pre><p><button id="yes">Allow once</button><button id="no">Deny</button></p><p id="done"></p>
<script>
const p = new URLSearchParams(location.hash.slice(1)), t = p.get('t'), id = p.get('id');
const call = (path, body) => fetch(path, { method: body ? 'POST' : 'GET', headers: { 'x-vantgate-token': t, 'content-type': 'application/json' }, body: body && JSON.stringify(body) }).then((r) => r.json());
call('/request?id=' + encodeURIComponent(id)).then((r) => {
  if (r.error) { document.getElementById('args').textContent = r.error; return; }
  document.getElementById('tool').textContent = r.tool;
  document.getElementById('note').textContent = r.note ?? '';
  document.getElementById('args').textContent = r.args;
});
for (const yes of [true, false]) document.getElementById(yes ? 'yes' : 'no').onclick = () => call('/answer', { id, yes }).then((r) => {
  document.getElementById('done').textContent = r.error ?? (yes ? 'Allowed. You can close this tab.' : 'Denied. You can close this tab.');
  document.querySelectorAll('button').forEach((b) => (b.disabled = true));
});
</script>`;

/** Opens one of vantgate's own local addresses. Never pass a URL that came from a server: it reaches a command line. */
export function openInBrowser(url: string, failed: () => void) {
  // Under Node's test runner no window is opened on the developer's screen: the question counts as not asked, which is a no.
  if (process.env.NODE_TEST_CONTEXT) return failed();
  const [cmd, a] = process.platform === 'win32' ? ['cmd', ['/c', 'start', '""', `"${url}"`]] : [process.platform === 'darwin' ? 'open' : 'xdg-open', [url]];
  try {
    spawn(cmd, a as string[], { stdio: 'ignore', detached: true, windowsVerbatimArguments: true }).on('error', failed).unref();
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
    const url = new URL(req.url ?? '/', `http://${host}`);
    if (req.method === 'GET' && url.pathname === '/') return res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'" }).end(PAGE);
    if (!tokenOk(req)) return json(res, 403, { error: 'missing or wrong token' });
    if (req.method === 'GET' && url.pathname === '/request') {
      const w = waiting.get(url.searchParams.get('id') ?? '');
      return w ? json(res, 200, { tool: w.tool, args: w.args, note: w.note }) : json(res, 404, { error: 'This call was already answered or timed out.' });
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
      if (!w) return json(res, 404, { error: 'This call was already answered or timed out.' });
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
