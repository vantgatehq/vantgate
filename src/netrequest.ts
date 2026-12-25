// The connection part of netproxy.ts: one request, straight or inside a CONNECT tunnel of the network proxy.

import { Agent as HttpAgent, request as httpRequest } from 'node:http';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import { isIP, type Socket } from 'node:net';
import { Readable } from 'node:stream';
import { connect as tlsConnect } from 'node:tls';
import { problem, proxyFor } from './netproxy.ts';

const CONNECT_MS = 30_000;
const decoded = (s: string) => {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
};

/** An agent whose connections to a host are TLS inside a tunnel through `proxy`. Idle ones are used again. */
class TunnelAgent extends HttpsAgent {
  #proxy: URL;
  constructor(proxy: URL) {
    super({ keepAlive: true, timeout: 5000 });
    this.#proxy = proxy;
  }
  override createConnection(options: object, done?: (e: Error | null, s: never) => void): undefined {
    const { host, port, servername } = options as { host: string; port: number; servername?: string };
    const { protocol, hostname, port: proxyPort, username, password, host: at } = this.#proxy;
    const target = `${isIP(host) === 6 ? `[${host}]` : host}:${port}`;
    const fail = (text: string) => done!(problem(text), undefined as never);
    const req = (protocol === 'https:' ? httpsRequest : httpRequest)({
      host: hostname.replace(/^\[|\]$/g, ''),
      port: proxyPort || (protocol === 'https:' ? 443 : 80),
      method: 'CONNECT',
      path: target,
      agent: false,
      headers: { host: target, ...(username && { 'proxy-authorization': `Basic ${Buffer.from(`${decoded(username)}:${decoded(password)}`).toString('base64')}` }) },
      timeout: CONNECT_MS,
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e: NodeJS.ErrnoException) => fail(`cannot reach the network proxy ${at} (${e.code ?? e.message})`));
    const refused = (status?: number) => fail(status === 407 ? `the network proxy ${at} asks for a user name and password` : `the network proxy ${at} refused to connect to ${target} (HTTP ${status})`);
    req.on('response', (res) => {
      res.destroy();
      refused(res.statusCode);
    });
    req.on('connect', (res, socket: Socket, head: Buffer) => {
      if (res.statusCode !== 200 || head.length) {
        socket.destroy();
        // A TLS server never speaks first.
        return head.length && res.statusCode === 200 ? fail(`the network proxy ${at} sent data of its own`) : refused(res.statusCode);
      }
      socket.setTimeout(0);
      // rejectUnauthorized is fixed here: with NODE_TLS_REJECT_UNAUTHORIZED=0 nothing would tell which host the proxy reached.
      const tls = tlsConnect({ ...options, socket, host, servername: isIP(host) ? '' : servername || host, rejectUnauthorized: true } as never);
      const early = (e: Error) => done!(e, undefined as never);
      tls.setTimeout(CONNECT_MS, () => tls.destroy(new Error('timeout')));
      tls.once('error', early);
      tls.once('secureConnect', () => {
        tls.off('error', early);
        tls.setTimeout(0);
        done!(null, tls as never);
      });
    });
    req.end();
    return undefined;
  }
}

// Agents of our own: with NODE_USE_ENV_PROXY=1 node's shared ones go through a proxy, where the address check would see the proxy's address.
const plain = new HttpAgent({ keepAlive: true, timeout: 5000 });
const secure = new HttpsAgent({ keepAlive: true, timeout: 5000 });
const tunnels = new Map<string, TunnelAgent>();

/** One request, through the network proxy where there is one. `lookup` finds the address when there is none. A redirect is an answer like any other. */
export function request(url: URL, init: RequestInit = {}, lookup?: unknown): Promise<Response> {
  return new Promise((resolve, reject) => {
    init.signal?.throwIfAborted();
    const proxy = proxyFor(url);
    let agent: HttpAgent | undefined;
    if (proxy && !(agent = tunnels.get(proxy.href))) tunnels.set(proxy.href, (agent = new TunnelAgent(proxy)));
    const https = url.protocol === 'https:';
    const req = (https ? httpsRequest : httpRequest)(url, {
      method: init.method ?? 'GET',
      headers: init.headers as Record<string, string>,
      signal: init.signal ?? undefined,
      agent: agent ?? (https ? secure : plain),
      ...(!proxy && lookup !== undefined && { lookup: lookup as never }),
    }, (res) => {
      const status = res.statusCode ?? 0;
      // `Response` takes no other numbers, and an error thrown in here would end the whole program.
      if (status < 200 || status > 599) {
        res.destroy();
        return reject(new Error(`the server answered with HTTP ${status}, which is no valid answer`));
      }
      const headers = new Headers();
      for (let i = 0; i < res.rawHeaders.length; i += 2) headers.append(res.rawHeaders[i]!, res.rawHeaders[i + 1]!);
      const empty = [204, 205, 304].includes(status);
      if (empty) res.resume();
      resolve(new Response(empty ? null : (Readable.toWeb(res) as ReadableStream), { status, headers }));
    });
    req.on('error', reject);
    // While the tunnel is being made the request has no socket yet, and node reports an abort only once it has one.
    init.signal?.addEventListener('abort', () => reject(init.signal!.reason), { once: true });
    req.end(typeof init.body === 'string' ? init.body : undefined);
  });
}
