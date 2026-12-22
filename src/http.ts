// Streamable HTTP upstream: lets vantgate sit in front of a remote MCP server. The client still
// talks to vantgate over stdio; every message the gate lets through is POSTed to the server, and
// every message the server sends back (a JSON body or the events of an SSE stream) is handed to
// the gate like a line from a child process. Speaks the 2026-07-28 binding (no session, Mcp-Method
// and Mcp-Name headers) and the 2025-11-25 one (Mcp-Session-Id from initialize).

import { lookup as dnsLookup } from 'node:dns/promises';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { BlockList, isIP } from 'node:net';
import { Readable } from 'node:stream';
import type { Tokens } from './oauth.ts';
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
const METADATA = range([['169.254.0.0', 16], ['100.100.100.200', 32], ['fd00:ec2::254', 128], ['fe80::', 10]]);
const LOOPBACK = range([['127.0.0.0', 8], ['::1', 128]]);
const PRIVATE = range([['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['100.64.0.0', 10], ['fc00::', 7]]);
const NOWHERE = range([['0.0.0.0', 8], ['224.0.0.0', 4], ['240.0.0.0', 4], ['::', 128], ['ff00::', 8]]);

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
    return `cannot resolve ${host}`;
  }
  if (!addrs.length) return `cannot resolve ${host}`;
  for (let { address, family } of addrs) {
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
    if (mapped) [address, family] = [mapped[1]!, 4];
    const type = family === 6 ? 'ipv6' : 'ipv4';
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
 * Redirects are refused, as with fetch's redirect: 'error'.
 */
export function pinnedFetch(allowPrivate: boolean, lookup: Lookup = systemLookup): typeof fetch {
  return ((input: string | URL, init: RequestInit = {}) =>
    new Promise<Response>(async (resolve, reject) => {
      const url = new URL(String(input));
      // node never calls lookup for an address written as an IP, so check that here.
      const literal = isIP(url.hostname.replace(/^\[|\]$/g, '')) ? await addressProblem(url.href, allowPrivate, lookup) : undefined;
      if (literal) return reject(Object.assign(new Error(literal), { name: 'BlockedAddress' }));
      const checkedLookup = (host: string, opts: { all?: boolean }, cb: (...a: unknown[]) => void) => {
        lookup(host).then(async (addrs) => {
          const bad = await addressProblem(url.href, allowPrivate, async () => addrs);
          if (bad) return cb(Object.assign(new Error(bad), { name: 'BlockedAddress' }));
          if (opts.all) cb(null, addrs);
          else cb(null, addrs[0]!.address, addrs[0]!.family);
        }, (e) => cb(e));
      };
      const req = (url.protocol === 'https:' ? httpsRequest : httpRequest)(url, {
        method: init.method ?? 'GET',
        headers: init.headers as Record<string, string>,
        signal: init.signal ?? undefined,
        lookup: checkedLookup as never,
      }, (res) => {
        const status = res.statusCode ?? 0;
        if (status >= 300 && status < 400) {
          res.destroy();
          return reject(new TypeError('redirect refused'));
        }
        const headers = new Headers();
        for (let i = 0; i < res.rawHeaders.length; i += 2) headers.append(res.rawHeaders[i]!, res.rawHeaders[i + 1]!);
        const empty = [204, 205, 304].includes(status);
        if (empty) res.resume();
        resolve(new Response(empty ? null : (Readable.toWeb(res) as ReadableStream), { status, headers }));
      });
      req.on('error', reject);
      req.end(typeof init.body === 'string' ? init.body : undefined);
    })) as typeof fetch;
}

const PROTOCOL_KEY = 'io.modelcontextprotocol/protocolVersion';
const NAMED = new Set(['tools/call', 'resources/read', 'prompts/get']);
const HEADER_MISMATCH = -32020;
type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);

const tryJson = (text: string): unknown => {
  try {
    return JSON.parse(text);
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
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of body as unknown as AsyncIterable<Uint8Array>) {
    size += chunk.length;
    if (size > max) {
      await body.cancel().catch(() => {});
      return undefined;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** Splits an SSE byte stream into the data of each event. */
async function* sseEvents(body: ReadableStream<Uint8Array>, max: number): AsyncGenerator<string> {
  const decoder = new TextDecoder();
  let buf = '';
  let data: string[] = [];
  let size = 0; // of `data`, a line that is empty too: an event of those only would never reach the limit
  for await (const chunk of body as unknown as AsyncIterable<Uint8Array>) {
    const end = /\r\n|\r|\n/g;
    end.lastIndex = buf.length; // what is left from the last chunk has no line end in it
    buf += decoder.decode(chunk, { stream: true });
    if (buf.length + size > max) throw new Error('an SSE event is larger than the message limit');
    let start = 0;
    for (let m = end.exec(buf); m; m = end.exec(buf)) {
      const line = buf.slice(start, m.index);
      start = end.lastIndex;
      if (line === '') {
        if (data.length) yield data.join('\n');
        data = [];
        size = 0;
      } else if (line.startsWith('data:')) {
        data.push(line.slice(line.startsWith('data: ') ? 6 : 5));
        size += line.length;
      }
      // event:, id:, retry: and comments are ignored: there is no resumption in this binding.
    }
    buf = buf.slice(start);
  }
  if (data.length) yield data.join('\n');
}

export function createHttpUpstream({ url, headers = {}, onMessage, maxMessageBytes, fetch: givenFetch, allowPrivateNetwork = false, lookup = systemLookup, tokens }: HttpOptions): HttpUpstream {
  const doFetch = givenFetch ?? pinnedFetch(allowPrivateNetwork, lookup);
  let session: string | undefined; // 2025-11-25 only
  let legacyVersion: string | undefined; // protocol version agreed by initialize
  const open = new Map<unknown, AbortController>();
  const mirrored = new Map<string, { header: string; path: string[] }[]>(); // tool -> parameters it wants as headers
  const learn = (answer: unknown) => {
    const tools = isObj(answer) && isObj(answer.result) && Array.isArray(answer.result.tools) ? answer.result.tools : [];
    for (const t of tools) if (isObj(t) && typeof t.name === 'string') mirrored.set(t.name, headerParams(t.inputSchema) ?? []);
  };
  const errorFor = (id: unknown, message: string) => {
    if (id !== undefined) onMessage(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32000, message } }));
  };

  async function post(line: string, again = false): Promise<void> {
    const msg = JSON.parse(line) as Json;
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
    if (session) h['Mcp-Session-Id'] = session;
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
    if (id !== undefined) open.set(id, abort);
    try {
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
      let res = await send(token);
      if (res.status === 401 && token) {
        // Refused before anything ran, so the same message may be sent again with a renewed token.
        const newer = await tokens!.renew(token);
        if (newer && newer !== token) {
          void res.body?.cancel().catch(() => {});
          res = await send(newer);
        }
      }
      if (res.status === 401 || (res.status === 403 && /insufficient_scope/i.test(res.headers.get('www-authenticate') ?? ''))) {
        void res.body?.cancel().catch(() => {});
        if (res.status === 403) tokens?.want(res.headers.get('www-authenticate') ?? '');
        return errorFor(id, res.status === 403 ? (tokens ? `the server wants more permissions than this login has; to ask for them, run: vantgate login --url ${url}` : 'the server wants more permissions than the token in server.bearer has') : tokens ? `the server asks for a login; run: vantgate login --url ${url}` : 'the server refused the token in server.bearer');
      }
      const sid = res.headers.get('mcp-session-id');
      if (method === 'initialize' && sid) session = sid;
      const type = res.headers.get('content-type') ?? '';
      if (res.status === 202 || (res.ok && !res.body)) return;
      if (type.includes('text/event-stream') && res.body) {
        let answered = false;
        for await (const event of sseEvents(res.body, maxMessageBytes)) {
          const m = tryJson(event);
          if (method === 'tools/list') learn(m);
          answered ||= isObj(m) && !('method' in m) && m.id === id;
          onMessage(event);
        }
        // Streams cannot be resumed: without this the client would wait until the time limit.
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
          let list: unknown;
          if (r.body && (r.headers.get('content-type') ?? '').includes('text/event-stream')) {
            for await (const event of sseEvents(r.body, maxMessageBytes)) {
              const m = tryJson(event);
              if (isObj(m) && 'result' in m) list = m;
            }
          } else list = tryJson((r.body ? await readLimited(r.body, maxMessageBytes) : '') ?? '');
          learn(list);
          cursor = isObj(list) && isObj(list.result) ? list.result.nextCursor : undefined;
          if (cursor === undefined) break;
        }
        if (JSON.stringify(paramHeaders()) !== before) return await post(line, true);
      }
      // Not JSON-RPC: report the status only, never the server's text.
      if (isObj(parsed)) {
        if (method === 'tools/list') learn(parsed);
        // An HTTP error may carry a JSON-RPC error without an id; it answers this request, so give it the id.
        if (id !== undefined && isObj(parsed.error) && (parsed.id === undefined || parsed.id === null)) text = JSON.stringify({ ...parsed, id });
        if (method === 'initialize' && isObj(parsed.result) && typeof parsed.result.protocolVersion === 'string') legacyVersion = parsed.result.protocolVersion;
        onMessage(text);
      } else errorFor(id, `the server answered HTTP ${res.status}`);
      if (res.status === 404 && session) session = undefined; // the old binding: the session expired
    } catch (e) {
      if (abort.signal.aborted) return;
      errorFor(id, `cannot reach the server (${(e as Error).name})`);
    } finally {
      if (id !== undefined) open.delete(id);
    }
  }

  return {
    send(line) {
      void post(line);
    },
    async close() {
      for (const a of open.values()) a.abort();
      if (session) {
        const token = await tokens?.get().catch(() => undefined);
        await doFetch(url, { method: 'DELETE', headers: { ...headers, ...(token ? { Authorization: `Bearer ${token}` } : {}), 'Mcp-Session-Id': session }, redirect: 'error' }).catch(() => {});
      }
    },
  };
}
