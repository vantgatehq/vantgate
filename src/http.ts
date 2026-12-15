// Streamable HTTP upstream: lets vantgate sit in front of a remote MCP server. The client still
// talks to vantgate over stdio; every message the gate lets through is POSTed to the server, and
// every message the server sends back (a JSON body or the events of an SSE stream) is handed to
// the gate like a line from a child process. Speaks the 2026-07-28 binding (no session, Mcp-Method
// and Mcp-Name headers) and the 2025-11-25 one (Mcp-Session-Id from initialize).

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
  fetch?: typeof fetch;
}

const PROTOCOL_KEY = 'io.modelcontextprotocol/protocolVersion';
const NAMED = new Set(['tools/call', 'resources/read', 'prompts/get']);
type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);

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

/** Splits an SSE byte stream into the data of each event. */
async function* sseEvents(body: ReadableStream<Uint8Array>, max: number): AsyncGenerator<string> {
  const decoder = new TextDecoder();
  let buf = '';
  let data: string[] = [];
  for await (const chunk of body as unknown as AsyncIterable<Uint8Array>) {
    buf += decoder.decode(chunk, { stream: true });
    if (buf.length > max * 2) throw new Error('an SSE event is larger than the message limit');
    let i: number;
    while ((i = buf.search(/\r\n|\r|\n/)) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + (buf.startsWith('\r\n', i) ? 2 : 1));
      if (line === '') {
        if (data.length) yield data.join('\n');
        data = [];
      } else if (line.startsWith('data:')) {
        data.push(line.slice(line.startsWith('data: ') ? 6 : 5));
      }
      // event:, id:, retry: and comments are ignored: there is no resumption in this binding.
    }
  }
  if (data.length) yield data.join('\n');
}

export function createHttpUpstream({ url, headers = {}, onMessage, maxMessageBytes, fetch: doFetch = fetch }: HttpOptions): HttpUpstream {
  let session: string | undefined; // 2025-11-25 only
  let legacyVersion: string | undefined; // protocol version agreed by initialize
  const open = new Map<unknown, AbortController>();
  const errorFor = (id: unknown, message: string) => {
    if (id !== undefined) onMessage(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32000, message } }));
  };

  async function post(line: string) {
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

    const abort = new AbortController();
    if (id !== undefined) open.set(id, abort);
    try {
      const res = await doFetch(url, { method: 'POST', headers: h, body: line, redirect: 'error', signal: abort.signal });
      const sid = res.headers.get('mcp-session-id');
      if (method === 'initialize' && sid) session = sid;
      const type = res.headers.get('content-type') ?? '';
      if (res.status === 202 || (res.ok && !res.body)) return;
      if (type.includes('text/event-stream') && res.body) {
        for await (const event of sseEvents(res.body, maxMessageBytes)) onMessage(event);
        return;
      }
      const text = await res.text();
      if (text.length > maxMessageBytes) return errorFor(id, 'the server response is larger than the message limit');
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch {
        // Not JSON-RPC: report the status only, never the server's text.
        return errorFor(id, `the server answered HTTP ${res.status}`);
      }
      if (isObj(parsed)) {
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
        await doFetch(url, { method: 'DELETE', headers: { ...headers, 'Mcp-Session-Id': session }, redirect: 'error' }).catch(() => {});
      }
    },
  };
}
