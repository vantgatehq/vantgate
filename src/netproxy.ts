// Vantgate's own connections behind a company proxy (HTTPS_PROXY, ALL_PROXY, NO_PROXY; needs no package).
// Only https goes through the proxy, inside a CONNECT tunnel: the proxy sees the host name and nothing else.
// The tunnel is asked for by name, because many proxies refuse addresses. The proxy then picks the address, so the
// other end must prove with its certificate that it is that host before one byte of a request is sent.

import { BlockList, isIP } from 'node:net';

type Env = NodeJS.ProcessEnv;
export const problem = (text: string) => Object.assign(new Error(text), { name: 'ProxyProblem' });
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

/** One request, through the network proxy where there is one; see netrequest.ts, loaded on the first one because node:http takes a while. */
export const request = async (url: URL, init?: RequestInit, lookup?: unknown): Promise<Response> => (await import('./netrequest.ts')).request(url, init, lookup);

/** fetch for the public addresses Vantgate asks itself (registries, the malware list): the built-in one, or through the network proxy. */
export const netFetch = (async (input: string | URL, init: RequestInit = {}) => {
  let url = new URL(input);
  if (!proxyFor(url)) return fetch(url, init);
  // As the built-in one does: some answers of the registries are ten times smaller this way. A part of a document cannot be unpacked by itself.
  const h = new Headers(init.headers);
  if (!h.has('range')) h.set('accept-encoding', 'gzip');
  init = { ...init, headers: Object.fromEntries(h) };
  for (let hops = 0; hops < 6; hops++) {
    const res = await request(url, init);
    const to = res.status >= 300 && res.status < 400 && res.headers.get('location');
    if (!to) return res.body && res.headers.get('content-encoding') === 'gzip' ? new Response(res.body.pipeThrough(new DecompressionStream('gzip')), { status: res.status }) : res;
    void res.body?.cancel().catch(() => {});
    url = new URL(to, url);
    if (init.redirect === 'error' || url.protocol !== 'https:') break;
  }
  throw new Error('redirect refused: the server sends this on to another address');
}) as typeof fetch;
