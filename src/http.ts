// Streamable HTTP upstream: lets vantgate sit in front of a remote MCP server. The client still
// talks to vantgate over stdio; every message the gate lets through is POSTed to the server, and
// every message the server sends back (a JSON body or the events of an SSE stream) is handed to
// the gate like a line from a child process. Speaks the 2026-07-28 binding (no session, Mcp-Method
// and Mcp-Name headers) and the 2025-11-25 one (Mcp-Session-Id from initialize).

import { lookup as dnsLookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { parseExact } from './json.ts';
import { Bytes } from './lines.ts';
import { proxyFor, request } from './netproxy.ts';
import type { Tokens } from './oauth.ts';
import { isObj } from './paths.ts';
import { argumentText, headerParams } from './xheaders.ts';

export interface HttpUpstream {
  /** Sends one message that the gate let through. */
  send(line: string): void;
  /** Ends the session (DELETE for the old binding) and aborts open streams. */
  close(): Promise<void>;
}

export interface HttpOptions {
  url: string;
  /** Extra request headers, such as Authorization. */
  headers?: Record<string, string>;
  /** Each server message, as raw JSON text, in arrival order per request. */
  onMessage: (text: string) => void;
  /** Waited for after each event of a stream, so a client that reads slowly slows the server down instead of filling memory. */
  ready?: () => Promise<unknown> | undefined;
  /** Largest single message or SSE event accepted, in bytes. */
  maxMessageBytes: number;
  /** A stored login: its token is sent as the bearer token, and renewed once when the server refuses it. */
  tokens?: Tokens;
  fetch?: typeof fetch;
  /** Let the server resolve to a private network address (policy server.allowPrivateNetwork). */
  allowPrivateNetwork?: boolean;
  lookup?: Lookup;
}

type Lookup = (host: string) => Promise<{ address: string; family: number }[]>;
const systemLookup: Lookup = (host) => dnsLookup(host, { all: true, verbatim: true });

const range = (list: [string, number][]) => {
  const b = new BlockList();
  for (const [net, bits] of list) b.addSubnet(net, bits, isIP(net) === 6 ? 'ipv6' : 'ipv4');
  return b;
};
// Cloud metadata endpoints hand out the machine's credentials: never a valid MCP server.
const METADATA = range([['169.254.0.0', 16], ['100.100.100.200', 32], ['192.0.0.192', 32], ['fd00:ec2::254', 128], ['fe80::', 10]]);
const LOOPBACK = range([['127.0.0.0', 8], ['::1', 128]]);
const PRIVATE = range([['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['100.64.0.0', 10], ['fc00::', 7], ['fec0::', 10], ['64:ff9b:1::', 48]]);
const NOWHERE = range([['0.0.0.0', 8], ['224.0.0.0', 4], ['240.0.0.0', 4], ['::', 128], ['ff00::', 8]]);

/** The IPv4 address an IPv6 one stands for and a gateway would connect to: mapped, NAT64, 6to4 and the old compatible form. */
function innerV4(address: string): string | undefined {
  const [left, right] = new URL(`http://[${address.replace(/%.*/, '')}]`).hostname.slice(1, -1).split('::').map((s) => (s ? s.split(':') : []));
  const g = [...left!, ...(right ? [...Array(8 - left!.length - right.length).fill('0'), ...right] : [])].map((x) => parseInt(x, 16));
  const zero = g.slice(0, 4).every((x) => x === 0);
  const at = g[0] === 0x2002 ? 1 : (g[0] === 0x64 && g[1] === 0xff9b) || (zero && (g[4] === 0xffff || g[5] === 0xffff || (g[4] === 0 && g[5] === 0 && g[6] !== 0))) ? 6 : undefined;
  return at === undefined ? undefined : [g[at]! >> 8, g[at]! & 255, g[at + 1]! >> 8, g[at + 1]! & 255].join('.');
}

/** Whether an IP address is this computer or in its own network, which only a call from here can reach. */
export const insideAddress = (ip: string): boolean =>
  (isIP(ip) === 6 ? [innerV4(ip) ?? ip, ip] : [ip]).some((a) => [LOOPBACK, PRIVATE, NOWHERE, METADATA].some((r) => r.check(a, isIP(a) === 6 ? 'ipv6' : 'ipv4')));

/**
 * Where the URL's host really points. A remote URL must not reach this machine, the local network
 * or a cloud metadata service unless that is what the user wrote (localhost) or allowed (private).
 */
export async function addressProblem(url: string, allowPrivate: boolean, lookup: Lookup = systemLookup): Promise<string | undefined> {
  const host = new URL(url).hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const explicitLocal = host === 'localhost' || host === '::1' || /^127\./.test(host);
  let addrs: { address: string; family: number }[];
  try {
    addrs = isIP(host) ? [{ address: host, family: isIP(host) }] : await lookup(host);
  } catch {
    // Behind some proxies only the proxy can look names up. Where it would connect is then unknown, so that needs the user's word.
    try {
      if (!proxyFor(url)) return `cannot resolve ${host}`;
    } catch (e) {
      return (e as Error).message;
    }
    return allowPrivate ? undefined : `cannot resolve ${host} on this computer, only the network proxy can, so whether it is a private address is unknown; set server.allowPrivateNetwork: true in the policy if you trust this server`;
  }
  if (!addrs.length) return `cannot resolve ${host}`;
  for (const address of addrs.flatMap(({ address: a, family }) => (family === 6 ? [innerV4(a) ?? a, a] : [a]))) {
    const type = isIP(address) === 6 ? 'ipv6' : 'ipv4';
    if (METADATA.check(address, type)) return `${host} points to ${address}, a link-local or cloud metadata address`;
    if (NOWHERE.check(address, type)) return `${host} points to ${address}, which is not a server address`;
    if (LOOPBACK.check(address, type) && !explicitLocal) return `${host} points to this machine (${address}); write localhost if that is intended`;
    if (PRIVATE.check(address, type) && !allowPrivate) return `${host} points to the private network address ${address}; set server.allowPrivateNetwork: true in the policy if that is intended`;
  }
  return undefined;
}

/**
 * fetch for one request, made over node:http(s) with a lookup that checks the addresses it connects to.
 * The name is resolved once, those addresses are checked, and the socket goes to one of them, so a DNS
 * answer that changes between the check and the connection (rebinding) cannot reach a blocked address.
 * Behind a network proxy the proxy resolves the name again; netproxy.ts says what stands in for the pinned address.
 * Redirects are refused, as with fetch's redirect: 'error'.
 */
export function pinnedFetch(allowPrivate: boolean, lookup: Lookup = systemLookup): typeof fetch {
  return (async (input: string | URL, init: RequestInit = {}) => {
    const url = new URL(String(input));
    // node never calls lookup for an address written as an IP, so check that here.
    // Through a network proxy it is never called at all.
    const literal = isIP(url.hostname.replace(/^\[|\]$/g, '')) || proxyFor(url) ? await addressProblem(url.href, allowPrivate, lookup) : undefined;
    if (literal) throw Object.assign(new Error(literal), { name: 'BlockedAddress' });
    const checkedLookup = (host: string, opts: { all?: boolean }, cb: (...a: unknown[]) => void) => {
      lookup(host).then(async (addrs) => {
        const bad = await addressProblem(url.href, allowPrivate, async () => addrs);
        if (bad) return cb(Object.assign(new Error(bad), { name: 'BlockedAddress' }));
        if (opts.all) cb(null, addrs);
        else cb(null, addrs[0]!.address, addrs[0]!.family);
      }, (e) => cb(e));
    };
    const res = await request(url, init, checkedLookup);
    if (res.status >= 300 && res.status < 400) {
      void res.body?.cancel().catch(() => {});
      throw new Error('redirect refused: the server sends this on to another address');
    }
    return res;
  }) as typeof fetch;
}

const PROTOCOL_KEY = 'io.modelcontextprotocol/protocolVersion';
const NAMED = new Set(['tools/call', 'resources/read', 'prompts/get']);
const HEADER_MISMATCH = -32020;
type Json = Record<string, unknown>;

const tryJson = (text: string): unknown => {
  try {
    return parseExact(text);
  } catch {
    return undefined;
  }
};

/** Header-safe value: plain printable ASCII as is, anything else in the spec's base64 sentinel. */
export function headerValue(v: string): string {
  return /^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$/.test(v) && !/^=\?base64\?.*\?=$/.test(v) ? v : `=?base64?${Buffer.from(v, 'utf8').toString('base64')}?=`;
}

/** Only https, or http to this machine; no credentials in the URL. */
export function checkServerUrl(url: string): string | undefined {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return 'not a valid URL';
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(local && u.protocol === 'http:')) return 'a remote server must use https (http is allowed only for localhost)';
  if (u.username || u.password) return 'put credentials in secrets.env and policy server.bearer, not in the URL';
  return undefined;
}

/** The body as text, or undefined once it passes `max` bytes (the rest is never read). */
export async function readLimited(body: ReadableStream<Uint8Array>, max: number): Promise<string | undefined> {
  const bytes = new Bytes();
  for await (const chunk of body as unknown as AsyncIterable<Uint8Array>) {
    if (bytes.size + chunk.length > max) {
      await body.cancel().catch(() => {});
      return undefined;
    }
    bytes.add(chunk);
  }
  return bytes.take();
}

class TooLarge extends Error {}

/** Where a stream of the 2025-11-25 binding can be taken up again: the last event id, and the wait the server asked for. */
interface Place {
  id?: string;
  waitMs: number;
}
const RETRY_MS = 1000;
const MAX_RETRY_MS = 60_000;
/** How often one answer's stream is taken up again before the call counts as failed. */
const MAX_RESUMES = 50;
/** The longest a call waits for the session to start. shortcut: a server slower than this can still lose a question, raise it when one does. */
const START_MS = 2000;
/** How long a stream may stay open after its answer, for a last notice. */
const ANSWERED_MS = 10_000;
/** How long a request without an answer (a notification, our answer to a question) may stay open: the server only has to say 202. */
const TAKEN_MS = 60_000;
/** So many of them may be open at once, the others wait: a server that floods questions would get a connection for each. */
const MAX_UNTAKEN = 20;
/** How long the end of the session may take, and that of an answer without content. */
const CLOSE_MS = 3000;

/** Splits an SSE byte stream into the data of each event, and notes in `place` how to go on after a break. */
async function* sseEvents(body: ReadableStream<Uint8Array>, max: number, place?: Place): AsyncGenerator<string> {
  const decoder = new TextDecoder();
  let rest: string[] = []; // the pieces of a line whose end has not come; only a new piece is searched for one
  let restSize = 0;
  let cr = false; // the last piece ended in \r: a \n right after it belongs to the same line end
  let data: string[] = [];
  let size = 0; // of `data`, a line that is empty too: an event of those only would never reach the limit
  for await (const chunk of body as unknown as AsyncIterable<Uint8Array>) {
    const end = /\r\n|\r|\n/g;
    let buf = decoder.decode(chunk, { stream: true });
    if (!buf) continue;
    if (cr && buf[0] === '\n') buf = buf.slice(1);
    cr = buf.endsWith('\r');
    if (restSize + Buffer.byteLength(buf) + size > max) throw new TooLarge('an SSE event is larger than the message limit');
    let start = 0;
    for (let m = end.exec(buf); m; m = end.exec(buf)) {
      const line = rest.join('') + buf.slice(start, m.index);
      rest = [];
      restSize = 0;
      start = end.lastIndex;
      if (line === '') {
        // An event without data only carries an id to go on from.
        if (data.some(Boolean)) yield data.join('\n');
        data = [];
        size = 0;
      } else if (line.startsWith('data:')) {
        data.push(line.slice(line.startsWith('data: ') ? 6 : 5));
        size += Buffer.byteLength(line);
      } else if (place && /^id: ?[\x21-\x7e]{1,1024}$/.test(line)) {
        place.id = line.replace(/^id: ?/, '');
      } else if (place && /^retry: ?\d{1,9}$/.test(line)) {
        place.waitMs = Math.min(Number(line.replace(/^retry: ?/, '')), MAX_RETRY_MS);
      }
      // event: and comments are ignored.
    }
    if (start < buf.length) rest.push(buf.slice(start));
    restSize += Buffer.byteLength(buf.slice(start));
  }
  if (data.some(Boolean)) yield data.join('\n');
}

export function createHttpUpstream({ url, headers = {}, onMessage, ready, maxMessageBytes, fetch: givenFetch, allowPrivateNetwork = false, lookup = systemLookup, tokens }: HttpOptions): HttpUpstream {
  const doFetch = givenFetch ?? pinnedFetch(allowPrivateNetwork, lookup);
  let session: string | undefined; // 2025-11-25 only
  let hello: string | undefined; // the client's initialize, for when the server forgets the session
  let renewing: Promise<boolean> | undefined;
  let legacyVersion: string | undefined; // protocol version agreed by initialize
  const open = new Map<unknown, AbortController>();
  const running = new Set<AbortController>(); // every POST, those without an id too
  let closed = false;
  let places = MAX_UNTAKEN; // for notifications and answers on their way
  const queue: (() => void)[] = []; // who waits for one, first come first served
  const enter = () => (places > 0 ? void places-- : new Promise<void>((ok) => queue.push(ok)));
  const leave = () => {
    const next = queue.shift();
    if (next) next();
    else places++;
  };
  /** Waited for after each event of a stream: it is not read further while messages wait for a place, nor once it is given up. */
  const settled = async (signal: AbortSignal) => {
    await ready?.();
    if (!places && !signal.aborted)
      await new Promise<void>((ok) => {
        const go = () => ok();
        signal.addEventListener('abort', go, { once: true });
        queue.push(() => (signal.removeEventListener('abort', go), go(), leave()));
      });
    signal.throwIfAborted();
  };
  const mirrored = new Map<string, { header: string; path: string[] }[]>(); // tool -> parameters it wants as headers
  const learn = (answer: unknown) => {
    const tools = isObj(answer) && isObj(answer.result) && Array.isArray(answer.result.tools) ? answer.result.tools : [];
    for (const t of tools) if (isObj(t) && typeof t.name === 'string') mirrored.set(t.name, headerParams(t.inputSchema) ?? []);
  };
  /** The protocol version from the answer to initialize; every later request names it. */
  const agree = (answer: unknown) => {
    if (isObj(answer) && isObj(answer.result) && typeof answer.result.protocolVersion === 'string') legacyVersion = answer.result.protocolVersion;
  };
  const errorFor = (id: unknown, message: string) => {
    if (id !== undefined) onMessage(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32000, message } }));
  };

  /** The answer to a request; refused for its token, before anything ran, it is sent once more with a renewed one. */
  const renewed = async (request: (token?: string) => Promise<Response>, token?: string) => {
    const res = await request(token);
    const newer = res.status === 401 && token ? await tokens!.renew(token) : undefined;
    if (!newer || newer === token) return res;
    void res.body?.cancel().catch(() => {});
    return request(newer);
  };

  /** The GET stream of the 2025-11-25 binding: from the start, or from an event id. Undefined when the server has none. */
  async function getStream(place: Place, signal: AbortSignal): Promise<ReadableStream<Uint8Array> | undefined> {
    if (await addressProblem(url, allowPrivateNetwork, lookup)) return undefined;
    const get = (token?: string) =>
      doFetch(url, {
        headers: {
          ...headers,
          Accept: 'text/event-stream',
          ...(legacyVersion && { 'MCP-Protocol-Version': legacyVersion }),
          ...(session && { 'Mcp-Session-Id': session }),
          ...(place.id !== undefined && { 'Last-Event-ID': place.id }),
          ...(token && { Authorization: `Bearer ${token}` }),
        },
        redirect: 'error',
        signal,
      });
    const token = await tokens?.get();
    const res = await renewed(get, token);
    if (res.ok && res.body && (res.headers.get('content-type') ?? '').toLowerCase().includes('text/event-stream')) return res.body;
    void res.body?.cancel().catch(() => {});
    return undefined;
  }

  // The client's messages come in order over stdio, but every POST is on its own: after "initialized" they wait until the
  // server has it, and calls also until the GET stream is open. A question the server asks before that has nowhere to go and is lost.
  let started: Promise<unknown> | undefined;
  let heard: Promise<unknown> | undefined;

  let listening = new AbortController();
  /** What the server sends on its own (a changed tool list, a question outside a call) comes on a GET stream, open for the whole session. */
  async function listen(tried: () => void): Promise<void> {
    const { signal } = listening;
    const place: Place = { waitMs: RETRY_MS };
    let wait = 0;
    while (!signal.aborted) {
      const began = Date.now();
      try {
        const body = await getStream(place, signal).finally(tried);
        if (!body) return; // most servers have none and answer 405
        for await (const event of sseEvents(body, maxMessageBytes, place)) {
          onMessage(event);
          await settled(signal);
        }
      } catch {
        // broken off: taken up again below
      }
      // A stream that ends at once every time is asked for less and less often.
      wait = Math.min(Math.max(place.waitMs, RETRY_MS, Date.now() - began > MAX_RETRY_MS ? 0 : wait * 2), MAX_RETRY_MS);
      await sleep(wait, undefined, { signal, ref: false }).catch(() => {});
    }
  }

  /** The answer in a response that is for us and not for the client. */
  async function answerIn(res: Response): Promise<unknown> {
    if (!res.body) return undefined;
    if (!(res.headers.get('content-type') ?? '').toLowerCase().includes('text/event-stream')) return tryJson((await readLimited(res.body, maxMessageBytes)) ?? '');
    for await (const event of sseEvents(res.body, maxMessageBytes)) {
      const m = tryJson(event);
      if (isObj(m) && 'result' in m) return m;
    }
    return undefined;
  }

  /** Says hello again after the server forgot the session `old`, as the 2025-11-25 binding asks. Requests that notice together share one new session. */
  async function newSession(old: string, send: (own: Record<string, string>, body: string) => Promise<Response>): Promise<boolean> {
    if (session !== old || !hello) return session !== old;
    const res = await send({ ...headers, Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json', 'Mcp-Method': 'initialize', 'MCP-Protocol-Version': String((JSON.parse(hello) as { params?: Json }).params?.protocolVersion ?? '') }, hello);
    const answer = await answerIn(res);
    if (!res.ok || !isObj(answer) || !isObj(answer.result)) return false;
    session = res.headers.get('mcp-session-id') ?? undefined;
    agree(answer);
    await post(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }));
    return true;
  }

  async function post(line: string, again = false): Promise<void> {
    const msg = parseExact(line) as Json;
    const id = 'method' in msg && 'id' in msg ? msg.id : undefined;
    const method = typeof msg.method === 'string' ? msg.method : undefined;
    const params = isObj(msg.params) ? msg.params : {};
    if (method === 'notifications/cancelled' && 'requestId' in params) {
      // Closing the response stream is the cancellation in 2026-07-28; the old binding also gets the notice.
      open.get(params.requestId)?.abort();
      if (!session && !legacyVersion) return;
    }
    const meta = isObj(params._meta) ? params._meta : {};
    const version = typeof meta[PROTOCOL_KEY] === 'string' ? (meta[PROTOCOL_KEY] as string) : method === 'initialize' ? String(params.protocolVersion ?? '') : legacyVersion;
    const h: Record<string, string> = { ...headers, Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json' };
    if (version) h['MCP-Protocol-Version'] = version;
    if (method) h['Mcp-Method'] = headerValue(method);
    const name = method && NAMED.has(method) ? (params.name ?? params.uri) : undefined;
    if (typeof name === 'string') h['Mcp-Name'] = headerValue(name);
    if (method === 'initialize') hello = line;
    else if (session) h['Mcp-Session-Id'] = session;
    const modern = typeof meta[PROTOCOL_KEY] === 'string';
    const paramHeaders = () => {
      const out: Record<string, string> = {};
      if (modern && method === 'tools/call')
        for (const { header, path } of mirrored.get(String(params.name)) ?? []) {
          const v = argumentText(params.arguments, path);
          if (v !== undefined) out[header] = headerValue(v);
        }
      return out;
    };

    const abort = new AbortController();
    running.add(abort);
    if (id !== undefined) open.set(id, abort);
    const wait = method && NAMED.has(method) ? heard : started;
    let nowStarted = () => {};
    let nowHeard = () => {};
    if (method === 'notifications/initialized' && legacyVersion) {
      const limit = sleep(START_MS, undefined, { ref: false });
      started = Promise.race([limit, new Promise<void>((ok) => (nowStarted = ok))]);
      heard = Promise.race([limit, new Promise<void>((ok) => (nowHeard = ok))]);
    }
    let late: NodeJS.Timeout | undefined;
    if (id === undefined) await enter();
    try {
      if (id === undefined) late = setTimeout(() => abort.abort(), TAKEN_MS).unref();
      await wait;
      // Checked on every request for a clear message; pinnedFetch checks again the addresses it connects to.
      const bad = await addressProblem(url, allowPrivateNetwork, lookup);
      if (bad) return errorFor(id, `blocked: ${bad}`);
      const send = (token?: string, own = { ...h, ...paramHeaders() }, body = line) => doFetch(url, { method: 'POST', headers: token ? { ...own, Authorization: `Bearer ${token}` } : own, body, redirect: 'error', signal: abort.signal });
      let token: string | undefined;
      try {
        token = await tokens?.get();
      } catch (e) {
        return errorFor(id, (e as Error).message); // our own text: the stored login cannot be opened
      }
      const res = await renewed(send, token);
      if (res.status === 401 || (res.status === 403 && /insufficient_scope/i.test(res.headers.get('www-authenticate') ?? ''))) {
        void res.body?.cancel().catch(() => {});
        if (res.status === 403) tokens?.want(res.headers.get('www-authenticate') ?? '');
        return errorFor(id, res.status === 403 ? (tokens ? `the server wants more permissions than this login has; to ask for them, run: vantgate login --url ${url}` : 'the server wants more permissions than the token in server.bearer has') : tokens ? tokens.problem() ?? `the server asks for a login; run: vantgate login --url ${url}` : 'the server refused the token in server.bearer');
      }
      const sid = res.headers.get('mcp-session-id');
      if (method === 'initialize' && res.ok) session = sid ?? undefined;
      const type = (res.headers.get('content-type') ?? '').toLowerCase();
      nowStarted();
      if (method === 'notifications/initialized' && res.ok && legacyVersion) {
        listening.abort(); // of a session that is gone
        listening = new AbortController();
        void listen(nowHeard);
        nowHeard = () => {}; // the stream says so itself, not the end of this request
      }
      if (res.status === 202 || (res.ok && !res.body)) {
        // Read to its end, so that the connection can be used again.
        const never = setTimeout(() => abort.abort(), CLOSE_MS).unref();
        if (res.body) await readLimited(res.body, maxMessageBytes);
        return clearTimeout(never);
      }
      if (type.includes('text/event-stream') && res.body) {
        let answered = false;
        const place: Place = { waitMs: RETRY_MS };
        let body: ReadableStream<Uint8Array> | undefined = res.body;
        for (let resumed = 0; body; resumed++) {
          try {
            for await (const event of sseEvents(body, maxMessageBytes, place)) {
              const m = tryJson(event);
              if (method === 'tools/list') learn(m);
              if (method === 'initialize') agree(m);
              if (!answered && isObj(m) && !('method' in m) && m.id === id) {
                answered = true;
                setTimeout(() => abort.abort(), ANSWERED_MS).unref(); // a server that never closes the stream would leave one open per call
              }
              onMessage(event);
              await settled(abort.signal);
              // A stream taken up again may stay open after the answer.
              if (answered && resumed) break;
            }
          } catch (e) {
            if (abort.signal.aborted || place.id === undefined || e instanceof TooLarge) throw e;
          }
          // A server of the 2025-11-25 binding may close the stream before it answers and let us come back for the rest.
          if (answered || id === undefined || !legacyVersion || place.id === undefined || resumed >= MAX_RESUMES) break;
          await sleep(place.waitMs, undefined, { signal: abort.signal, ref: false });
          body = await getStream(place, abort.signal);
        }
        // Without this the client would wait until the time limit.
        if (!answered) errorFor(id, 'the server closed the connection before it answered');
        return;
      }
      let text = res.body ? await readLimited(res.body, maxMessageBytes) : '';
      if (text === undefined) return errorFor(id, 'the server response is larger than the message limit');
      let parsed = tryJson(text);
      if (method === 'tools/call' && modern && !again && isObj(parsed) && isObj(parsed.error) && parsed.error.code === HEADER_MISMATCH) {
        // The tool wants headers we do not know yet (the client may have cached the tool list): read the list, then send the refused call once more.
        const before = JSON.stringify(paramHeaders());
        let cursor: unknown;
        for (let page = 0; page < 20; page++) {
          const body = JSON.stringify({ jsonrpc: '2.0', id: `vantgate-list-${page}`, method: 'tools/list', params: { _meta: meta, ...(cursor === undefined ? {} : { cursor }) } });
          const { 'Mcp-Name': _, ...own } = h;
          const r = await send(await tokens?.get(), { ...own, 'Mcp-Method': 'tools/list' }, body);
          const list = await answerIn(r);
          learn(list);
          cursor = isObj(list) && isObj(list.result) ? list.result.nextCursor : undefined;
          if (cursor === undefined) break;
        }
        if (JSON.stringify(paramHeaders()) !== before) return await post(line, true);
      }
      const used = h['Mcp-Session-Id'];
      const problem = isObj(parsed) && isObj(parsed.error) ? parsed.error : {};
      // The binding says 404; servers made from the SDK's examples say 400. An error about something else keeps the session.
      if (used && id !== undefined && !again && (/session/i.test(String(problem.message)) ? res.status === 404 || res.status === 400 : res.status === 404 && !Object.keys(problem).length)) {
        const renewed = await (renewing ??= newSession(used, async (own, body) => send(await tokens?.get(), own, body)).finally(() => (renewing = undefined)));
        if (abort.signal.aborted) return;
        // What the calls before it set up (a chosen project, a login) is gone with the session, so a call is not repeated behind the model's back.
        if (renewed && method === 'tools/call') return errorFor(id, 'the server restarted or ended the session, and this call was not run. A new session is open; anything set up earlier in the old one is gone. Call the tool again if it still makes sense');
        if (renewed) return await post(line, true);
      }
      // Not JSON-RPC: report the status only, never the server's text.
      if (isObj(parsed)) {
        if (method === 'tools/list') learn(parsed);
        // An HTTP error may carry a JSON-RPC error without an id; it answers this request, so give it the id.
        if (id !== undefined && isObj(parsed.error) && (parsed.id === undefined || parsed.id === null)) text = JSON.stringify({ ...parsed, id });
        if (method === 'initialize') agree(parsed);
        onMessage(text);
      } else errorFor(id, `the server answered HTTP ${res.status}`);
    } catch (e) {
      if (abort.signal.aborted) return;
      errorFor(id, (e as Error).name === 'ProxyProblem' || e instanceof TooLarge ? (e as Error).message : `cannot reach the server (${(e as Error).name})`);
    } finally {
      nowStarted();
      nowHeard();
      if (id === undefined) leave();
      clearTimeout(late);
      running.delete(abort);
      if (id !== undefined) open.delete(id);
    }
  }

  return {
    send(line) {
      if (!closed) void post(line);
    },
    async close() {
      listening.abort();
      for (const a of open.values()) a.abort();
      // What needs no answer may still arrive, but a server that keeps the connection open must not keep us running.
      setTimeout(() => {
        closed = true;
        running.forEach((a) => a.abort());
      }, CLOSE_MS).unref();
      if (session) {
        const token = await tokens?.get().catch(() => undefined);
        await doFetch(url, { method: 'DELETE', headers: { ...headers, ...(token ? { Authorization: `Bearer ${token}` } : {}), 'Mcp-Session-Id': session }, redirect: 'error', signal: AbortSignal.timeout(CLOSE_MS) }).catch(() => {});
      }
    },
  };
}
