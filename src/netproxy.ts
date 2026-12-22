// Vantgate's own connections behind a company proxy (HTTPS_PROXY, ALL_PROXY, NO_PROXY; needs no package).
// Only https goes through the proxy, inside a CONNECT tunnel: the proxy sees the host name and nothing else.
// The tunnel is asked for by name, because many proxies refuse addresses. The proxy then picks the address, so the
// other end must prove with its certificate that it is that host before one byte of a request is sent.

import { Agent as HttpAgent, request as httpRequest } from 'node:http';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import { BlockList, isIP, type Socket } from 'node:net';
import { Readable } from 'node:stream';
import { connect as tlsConnect } from 'node:tls';

type Env = NodeJS.ProcessEnv;
const CONNECT_MS = 30_000;
const problem = (text: string) => Object.assign(new Error(text), { name: 'ProxyProblem' });
const bare = (host: string) => host.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();

/** Whether NO_PROXY names this host: a name and what is under it, an address, a range, `*`; each with a port if wanted. */
function direct(host: string, port: string, list: string): boolean {
  return list.toLowerCase().split(/[\s,]+/).filter(Boolean).some((entry) => {
    if (entry === '*') return true;
    const [, net, bits] = /^\[?([\da-f.:]+)\]?\/(\d{1,3})$/.exec(entry) ?? [];
    if (net) {
      const [a, b] = [isIP(net), isIP(host)];
      if (!a || a !== b || Number(bits) > (a === 6 ? 128 : 32)) return false;
      const range = new BlockList();
      range.addSubnet(net, Number(bits), a === 6 ? 'ipv6' : 'ipv4');
      return range.check(host, a === 6 ? 'ipv6' : 'ipv4');
    }
    const withPort = isIP(entry) ? undefined : /^(.+):(\d+)$/.exec(entry);
    if (withPort && withPort[2] !== port) return false;
    const name = bare(withPort?.[1] ?? entry).replace(/^\*?\./, '');
    return host === name || (!isIP(host) && host.endsWith(`.${name}`));
  });
}

/**
 * The proxy an address is reached through, or undefined when it is reached directly. This computer (localhost) never is:
 * on the proxy that name means the proxy itself. Throws for a proxy address that cannot be used, instead of going around it.
 */
export function proxyFor(url: string | URL, env: Env = process.env): URL | undefined {
  const u = new URL(url);
  const host = bare(u.hostname);
  if (u.protocol !== 'https:' || /(^|\.)localhost$/.test(host) || /^127\./.test(host) || host === '::1') return undefined;
  const set = env.https_proxy || env.HTTPS_PROXY || env.all_proxy || env.ALL_PROXY;
  if (!set || direct(host, u.port || '443', env.no_proxy || env.NO_PROXY || '')) return undefined;
  let proxy: URL | undefined;
  try {
    proxy = new URL(/^[a-z\d+.-]+:\/\//i.test(set) ? set : `http://${set}`);
  } catch {}
  // The address may hold a password, so it is not repeated.
  if (!proxy || !/^https?:$/.test(proxy.protocol) || !proxy.hostname) throw problem('the proxy address in HTTPS_PROXY or ALL_PROXY cannot be used; it must start with http:// or https://');
  return proxy;
}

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
      const headers = new Headers();
      for (let i = 0; i < res.rawHeaders.length; i += 2) headers.append(res.rawHeaders[i]!, res.rawHeaders[i + 1]!);
      const empty = [204, 205, 304].includes(status);
      if (empty) res.resume();
      resolve(new Response(empty ? null : (Readable.toWeb(res) as ReadableStream), { status, headers }));
    });
    req.on('error', reject);
    req.end(typeof init.body === 'string' ? init.body : undefined);
  });
}

/** fetch for the public addresses Vantgate asks itself (registries, the malware list): the built-in one, or through the network proxy. */
export const netFetch = (async (input: string | URL, init: RequestInit = {}) => {
  let url = new URL(input);
  if (!proxyFor(url)) return fetch(url, init);
  for (let hops = 0; hops < 6; hops++) {
    const res = await request(url, init);
    const to = res.status >= 300 && res.status < 400 && res.headers.get('location');
    if (!to) return res;
    void res.body?.cancel().catch(() => {});
    url = new URL(to, url);
    if (init.redirect === 'error' || url.protocol !== 'https:') break;
  }
  throw new TypeError('redirect refused');
}) as typeof fetch;
