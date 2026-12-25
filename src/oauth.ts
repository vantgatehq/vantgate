// Login to a remote MCP server (OAuth 2.1 with PKCE, MCP authorization 2026-07-28), so the token stays
// with vantgate and never reaches the client or the model. Everything the server says about where to log
// in is untrusted: addresses must be https and not local or private, the metadata must name the issuer it
// was fetched from, and the token is stored for one server URL and one login server and sent nowhere else.

import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { setTimeout as sleep } from 'node:timers/promises';
import { openInBrowser } from './approve.ts';
import { readLimited } from './http.ts';
import { forgetKey, isSealedText, type Keystore, keystoreWorks, seal, systemKeystore, unseal } from './keystore.ts';
import { age, clear, keepFresh, release, take } from './lock.ts';
import { isObj } from './paths.ts';
import { OTHER_USER, sameUser } from './peer.ts';

type Json = Record<string, unknown>;
const str = (v: unknown): string | undefined => (typeof v === 'string' && v !== '' ? v : undefined);
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);

export interface Login {
  /** The exact server URL the token is for; never sent to any other. */
  url: string;
  resource: string;
  issuer: string;
  tokenEndpoint: string;
  revocationEndpoint?: string;
  clientId: string;
  clientSecret?: string;
  /** client_secret_basic or client_secret_post when the login server gave a secret. */
  clientAuth?: string;
  accessToken: string;
  refreshToken?: string;
  expiresAt?: number;
  /** What this login asked for, and what the server has since said it lacks: the next login asks for both. */
  scopes?: string[];
  wanted?: string[];
  /** The user named the scopes (--scope): the next login does not go back to all that the server lists. */
  chosen?: boolean;
}

// RFC 6749 scope characters only: these are shown to the user, and stored.
const scopeNames = (list: string[]) => [...new Set(list.filter((x) => /^[\x21\x23-\x5b\x5d-\x7e]{1,128}$/.test(x)))].slice(0, 50);
/** The scopes a WWW-Authenticate header names. */
export const challengedScopes = (challenge: string) => scopeNames(/\bscope\s*=\s*"([^"]*)"/i.exec(challenge)?.[1]?.split(' ') ?? []);

/** What is wrong with an address, without how to allow it: that advice is for the server the user chose, not for one it names. */
const noAdvice = (problem: string) => problem.split(';')[0]!;

const isLocal = (u: URL) => ['localhost', '[::1]'].includes(u.hostname) || /^127\./.test(u.hostname) || u.hostname.endsWith('.localhost');

/** An address the server or its login server gave us: https only, and never this machine unless the MCP server itself is local. */
export function remoteUrl(value: unknown, what: string, serverUrl: string): string {
  const text = str(value);
  // Printable ASCII only: some of these are shown in the terminal.
  if (!text || !/^[\x21-\x7e]+$/.test(text) || !URL.canParse(text)) throw new Error(`the server gave no valid ${what}`);
  const u = new URL(text);
  const localOk = isLocal(new URL(serverUrl)) && isLocal(u);
  if (u.protocol !== 'https:' && !(localOk && u.protocol === 'http:')) throw new Error(`the ${what} does not use https`);
  if (isLocal(u) && !localOk) throw new Error(`the ${what} points to this machine`);
  if (u.username || u.password || u.hash) throw new Error(`the ${what} is not a plain address`);
  return text;
}

export async function getJson(doFetch: typeof fetch, url: string, init: RequestInit = {}): Promise<{ status: number; body: Json | undefined }> {
  const res = await doFetch(url, { ...init, headers: { Accept: 'application/json', ...(init.headers as Record<string, string>) }, redirect: 'error', signal: AbortSignal.timeout(20_000) }).catch((e: Error) => {
    throw e.name === 'BlockedAddress' ? new Error(noAdvice(e.message)) : e;
  });
  const text = res.body ? await readLimited(res.body, 1_000_000) : '';
  try {
    const body = JSON.parse(text ?? '');
    return { status: res.status, body: isObj(body) ? body : undefined };
  } catch {
    return { status: res.status, body: undefined };
  }
}

/** The first of the addresses that answers with a JSON object; `failed` hears why one gave no answer at all. */
async function firstJson(doFetch: typeof fetch, urls: string[], failed?: (why: string) => void): Promise<Json | undefined> {
  for (const url of urls) {
    const r = await getJson(doFetch, url).catch((e) => failed?.((e as Error).message));
    if (r?.status === 200 && r.body) return r.body;
  }
  return undefined;
}

/** True when the token's resource is the server URL itself, its origin, or a parent path of it. */
export function resourceCovers(resource: string, serverUrl: string): boolean {
  if (!URL.canParse(resource)) return false;
  const [r, s] = [new URL(resource), new URL(serverUrl)];
  const base = r.pathname.replace(/\/$/, '');
  return r.origin === s.origin && !r.hash && (!r.search || r.search === s.search) && (s.pathname === base || s.pathname.startsWith(base + '/'));
}

/** https://a.example/ and https://a.example name the same login server: widely used libraries add or drop that one slash. Nothing else may differ. */
const issuerName = (s: string) => s.replace(/^(https?:\/\/[^/]+)\/$/, '$1');

export interface Discovered {
  resource: string;
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  registrationEndpoint?: string;
  revocationEndpoint?: string;
  issInResponse: boolean;
  scopes: string[];
  /** The login server takes a client secret only in the form body, not in the Authorization header. */
  secretInBody: boolean;
}

/** Finds the login server for an MCP server and checks what both say. */
export async function discover(serverUrl: string, doFetch: typeof fetch, knownIssuer?: string, more: string[] = [], only?: string[]): Promise<Discovered> {
  const ask = async (method: string, params: unknown) => {
    const r = await doFetch(serverUrl, {
      method: 'POST',
      headers: { Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 0, method, params }),
      redirect: 'error',
      signal: AbortSignal.timeout(20_000),
    });
    void r.body?.cancel().catch(() => {});
    return r;
  };
  let probe = await ask('initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'vantgate', version: '1' } });
  // Some servers let anyone say hello and ask for a login only when something is used.
  if (probe.status !== 401) probe = await ask('tools/list', {});
  const challenge = probe.headers.get('www-authenticate') ?? '';
  const named = /\bresource_metadata\s*=\s*"?([^"\s,]+)/i.exec(challenge)?.[1];
  const s = new URL(serverUrl);
  if (named && new URL(remoteUrl(named, 'login information address', serverUrl)).origin !== s.origin) throw new Error('the login information address is on another host than the server');
  const wellKnown = `${s.origin}/.well-known/oauth-protected-resource`;
  let prm = await firstJson(doFetch, named ? [named] : [...(s.pathname === '/' ? [] : [wellKnown + s.pathname]), wellKnown]);
  // Google's servers show even their tools to anyone and ask only when one is called: what they publish says where to log in.
  // One that answers every address with some JSON publishes nothing.
  if (probe.status !== 401 && prm?.resource === undefined && prm?.authorization_servers === undefined) throw new Error(`the server did not ask for a login (HTTP ${probe.status})`);
  // Servers from before this metadata existed (2025-03-26) are their own login server: same host, so nobody new is trusted.
  prm ??= { resource: serverUrl, authorization_servers: [s.origin] };
  const resource = str(prm.resource);
  if (!resource || !resourceCovers(resource, serverUrl)) throw new Error('the login information is for another server than this one');

  const servers = strings(prm.authorization_servers);
  const loginServer = remoteUrl(servers.find((x) => knownIssuer !== undefined && issuerName(x) === issuerName(knownIssuer)) ?? servers[0], 'login server address', serverUrl);
  const i = new URL(loginServer);
  const path = i.pathname.replace(/\/$/, '');
  let why = '';
  const as = await firstJson(doFetch, [
    `${i.origin}/.well-known/oauth-authorization-server${path}`,
    `${i.origin}/.well-known/openid-configuration${path}`,
    ...(path ? [`${i.origin}${path}/.well-known/openid-configuration`] : []),
  ], (w) => (why ||= w));
  if (!as) throw new Error(why ? `what the login server ${i.host} says about itself could not be read: ${why}` : 'the login server has no metadata');
  const issuer = str(as.issuer); // as the login server writes it, which is also how it signs its answer (iss)
  if (!issuer || issuerName(issuer) !== issuerName(loginServer)) throw new Error('the login server metadata names another issuer');
  if (!strings(as.code_challenge_methods_supported).includes('S256')) throw new Error('the login server does not support PKCE (S256)');
  const scopes = scopeNames([...(only ? only : /\bscope\s*=/i.test(challenge) ? challengedScopes(challenge) : strings(prm.scopes_supported)), ...more]);
  if (strings(as.scopes_supported).includes('offline_access') && !scopes.includes('offline_access')) scopes.push('offline_access');
  const optional = (v: unknown, what: string) => (v === undefined ? undefined : remoteUrl(v, what, serverUrl));
  return {
    resource,
    issuer,
    authorizationEndpoint: remoteUrl(as.authorization_endpoint, 'login page address', serverUrl),
    tokenEndpoint: remoteUrl(as.token_endpoint, 'token address', serverUrl),
    registrationEndpoint: optional(as.registration_endpoint, 'registration address'),
    revocationEndpoint: optional(as.revocation_endpoint, 'revocation address'),
    issInResponse: as.authorization_response_iss_parameter_supported === true,
    scopes,
    secretInBody: !strings(as.token_endpoint_auth_methods_supported ?? ['client_secret_basic']).includes('client_secret_basic'),
  };
}

/** A form POST to the login server, with the client's credentials the way it asked for them. */
function form(doFetch: typeof fetch, endpoint: string, client: Pick<Login, 'clientId' | 'clientSecret' | 'clientAuth'>, fields: Record<string, string>) {
  const body = new URLSearchParams(fields);
  const headers: Record<string, string> = { 'Content-Type': 'application/x-www-form-urlencoded' };
  if (client.clientSecret && client.clientAuth !== 'client_secret_post') {
    const enc = (v: string) => new URLSearchParams({ v }).toString().slice(2);
    headers.Authorization = `Basic ${Buffer.from(`${enc(client.clientId)}:${enc(client.clientSecret)}`).toString('base64')}`;
  } else {
    body.set('client_id', client.clientId);
    if (client.clientSecret) body.set('client_secret', client.clientSecret);
  }
  return getJson(doFetch, endpoint, { method: 'POST', headers, body: body.toString() });
}

/** The parts of a token answer we keep. Throws on anything that is not a usable bearer token. */
function readTokens(r: { status: number; body: Json | undefined }): Pick<Login, 'accessToken' | 'refreshToken' | 'expiresAt'> {
  const token = str(r.body?.access_token);
  // The token goes into a header, so only visible ASCII (real servers use more than the RFC 6750 set, such as ':').
  // Short ones could not be masked in replies. The reason names the fault, never the token.
  const why = r.status !== 200 || !token ? 'none in the answer' : token.length < 8 ? 'too short' : !/^[\x21-\x7e]+$/.test(token) ? 'characters that cannot go into a header' : String(r.body!.token_type ?? 'bearer').toLowerCase() !== 'bearer' ? 'not a bearer token' : undefined;
  if (why) throw new Error(`the login server gave no usable token (HTTP ${r.status}: ${why})`);
  const seconds = Math.min(Number(r.body!.expires_in), 1e9);
  // Renewed a minute early, or at half its life when it lives shorter: some last only a minute, and would be renewed on every call.
  return { accessToken: token!, refreshToken: str(r.body!.refresh_token), expiresAt: seconds > 0 ? Date.now() + seconds * 1000 - Math.min(60_000, seconds * 500) : undefined };
}

const same = (a: string, b: string) => {
  const [x, y] = [Buffer.from(a), Buffer.from(b)];
  return x.length === y.length && timingSafeEqual(x, y);
};
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

export interface LoginOptions {
  url: string;
  file: string;
  fetch: typeof fetch;
  /** What is wrong with an address, if anything. The browser opens the login page, so `fetch` never checks that one. */
  checkAddress: (url: string) => Promise<string | undefined>;
  /** A client ID registered by hand, for login servers that do not register clients themselves. */
  clientId?: string;
  /** The secret of that client, when the login server gave one with it. */
  clientSecret?: string;
  /** Callback port; any free one by default. */
  port?: number;
  /** The only scopes to ask for, instead of all that the server lists. */
  scopes?: string[];
  /** Name this computer `localhost` in the callback address, for login servers that refuse 127.0.0.1. */
  localhost?: boolean;
  keystore?: Keystore;
  /** The user's own choice (--plain-file) to store the login unencrypted where the system has no keystore. */
  plainFile?: boolean;
  open: (url: string) => void;
  say: (text: string) => void;
  timeoutMs?: number;
}

/** Runs the whole login in the user's browser and stores the token. */
export async function login({ url, file, fetch: doFetch, checkAddress, clientId, clientSecret, scopes, port = 0, localhost = false, keystore = systemKeystore, plainFile = false, open, say, timeoutMs = 300_000 }: LoginOptions): Promise<Login> {
  // Before the browser opens: a login that cannot be stored the way the user expects is not started.
  if (!plainFile && !keystoreWorks(file, keystore)) throw new Error(NO_KEYSTORE);
  const old = readLogin(file, url, keystore);
  // What the last login had and what the server said was missing since are asked for again, so nothing is lost.
  if (scopes && scopeNames(scopes).length !== new Set(scopes).size) throw new Error('--scope has a name that cannot be the name of a permission');
  const only = scopes ?? (old?.chosen ? old.scopes : undefined);
  const d = await discover(url, doFetch, old?.issuer, scopes ? [] : [...(old?.scopes ?? []), ...(old?.wanted ?? [])], only);
  // A server that suddenly sends its users to another login page is what a takeover looks like.
  if (old && issuerName(old.issuer) !== issuerName(d.issuer)) throw new Error(`the login server changed from ${old.issuer} to ${d.issuer}; if you expected this, run "vantgate logout --url ${url}" and log in again`);

  const bad = await checkAddress(d.authorizationEndpoint);
  if (bad) throw new Error(`the login page address is blocked: ${noAdvice(bad)}`);

  const added = only ? d.scopes.filter((x) => !only.includes(x)) : [];
  const state = randomBytes(32).toString('base64url');
  const verifier = randomBytes(32).toString('base64url');
  const page = `/${randomBytes(16).toString('hex')}`;
  let authorizationUrl = '';
  // The login page can be a well-known one while the answer goes somewhere else: then the user is told where.
  const [loginHost, tokenHost, issuerHost] = [d.authorizationEndpoint, d.tokenEndpoint, d.issuer].map((x) => new URL(x).host) as [string, string, string];
  const others = [...new Set([issuerHost, tokenHost])].filter((h) => h !== loginHost);
  // `localhost` is only another name in the callback address: this still listens on 127.0.0.1 alone. A program of someone
  // else on [::1] could catch the answer of the browser, but the code in it is worth nothing without our verifier.
  let hosts: string[] = [];
  let settle: { ok: (code: string) => void; bad: (e: Error) => void };
  const answered = new Promise<string>((ok, bad) => (settle = { ok, bad }));
  answered.catch(() => {}); // awaited below; a failure before that must not count as unhandled
  const server = createServer((req, res) => {
    const reply = (status: number, html: string) =>
      res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'", connection: 'close' })
        .end(`<!doctype html><meta charset="utf-8"><title>vantgate login</title><body style="font:15px system-ui,sans-serif;max-width:44rem;margin:2rem auto;padding:0 1rem">${html}`);
    if (!hosts.includes(req.headers.host ?? '')) return reply(421, 'Wrong host.');
    // Otherwise another account could finish this login with its own, and the user would work in a stranger's account.
    if (!sameUser(req.socket)) return reply(403, OTHER_USER);
    const u = new URL(`http://x/${(req.url ?? '').slice(1)}`); // never throws, also not for a path like //
    if (req.method !== 'GET') return reply(405, 'Not allowed.');
    if (u.pathname === page) {
      return reply(200, `<h1>Log in to an MCP server</h1><p>The server <b>${esc(new URL(url).host)}</b> sends you to this login page:</p><p><b>${esc(new URL(authorizationUrl).host)}</b></p>${others.length ? `<p>The login itself${clientSecret ? ' and your client secret' : ''} then goes to another address: <b>${esc(others.join(', '))}</b></p>` : ''}` +
        `<p>Permissions asked for: ${d.scopes.length ? esc(d.scopes.join(', ')) : 'none named'}</p>${added.length ? `<p>Not named by you with --scope: <b>${esc(added.join(', '))}</b></p>` : ''}` +
        `<p>After the login <b>${esc(new URL(url).host)}</b> can use these permissions in your account.</p><p>Continue only if you trust it and know the address${others.length ? 'es' : ''} above.</p><p><a href="${esc(authorizationUrl)}">Continue to ${esc(new URL(authorizationUrl).host)}</a></p>`);
    }
    if (u.pathname !== '/callback') return reply(404, 'Not found.');
    const one = (k: string) => (u.searchParams.getAll(k).length === 1 ? u.searchParams.get(k)! : undefined);
    // Anyone can call this address; without our state it is not an answer to this login, so keep waiting.
    if (!same(one('state') ?? '', state)) return reply(400, 'This is not the answer to the login that is running.');
    const iss = one('iss');
    if (u.searchParams.has('iss') ? iss !== d.issuer : d.issInResponse) {
      settle.bad(new Error('the answer came from another login server (iss does not match)'));
      return reply(400, 'Login refused: the answer came from another login server.');
    }
    const code = one('code');
    if (!code || u.searchParams.has('error')) {
      settle.bad(new Error(one('error') === 'access_denied' ? 'the login was refused' : 'the login server reported an error'));
      return reply(400, 'The login did not succeed. See the terminal.');
    }
    settle.ok(code);
    reply(200, 'Login received. You can close this tab and go back to the terminal.');
  });
  await new Promise<void>((ok, bad) => server.once('error', bad).listen(port, '127.0.0.1', ok));
  hosts = ['127.0.0.1', 'localhost'].map((h) => `${h}:${(server.address() as { port: number }).port}`);
  let redirectUri = `http://${hosts[localhost ? 1 : 0]}/callback`;
  const timer = setTimeout(() => settle.bad(new Error('no login within the time limit')), timeoutMs);
  try {
    let client: Pick<Login, 'clientId' | 'clientSecret' | 'clientAuth'>;
    if (clientId) client = { clientId, clientSecret, clientAuth: clientSecret && d.secretInBody ? 'client_secret_post' : undefined };
    else {
      // shortcut: no Client ID Metadata Document (it needs a page we host); add one when login servers drop registration.
      if (!d.registrationEndpoint) throw new Error('this login server does not register clients itself; create a client there with the redirect address http://127.0.0.1:<port>/callback and pass --client-id and --port (if it takes only http://localhost, add --localhost); the steps for GitHub, Google, Slack and HubSpot: https://github.com/vantgatehq/vantgate/blob/main/USAGE.md#servers-that-need-a-client-of-your-own');
      const register = (scope: string) => getJson(doFetch, d.registrationEndpoint!, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ client_name: 'Vantgate', application_type: 'native', redirect_uris: [redirectUri], grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], token_endpoint_auth_method: 'none', ...(scope ? { scope } : {}) }),
      });
      const refused = (x: { status: number }) => x.status === 400 || x.status === 422;
      // Many servers later allow only the scopes named here; a few refuse to be told, or take only `localhost`.
      const scope = d.scopes.join(' ');
      let r = await register(scope);
      if (refused(r) && scope) r = await register('');
      if (refused(r) && !localhost) {
        redirectUri = `http://${hosts[1]}/callback`;
        r = await register(scope);
      }
      const id = str(r.body?.client_id);
      if (r.status >= 300 || !id) throw new Error(`the login server refused to register vantgate (HTTP ${r.status})`);
      // Without a method in the answer the secret goes the way the login server says it takes one; with `none` it is not used.
      const method = str(r.body!.token_endpoint_auth_method);
      client = { clientId: id, clientSecret: method === 'none' ? undefined : str(r.body!.client_secret), clientAuth: method ?? (d.secretInBody ? 'client_secret_post' : undefined) };
    }
    const a = new URL(d.authorizationEndpoint);
    const query = { response_type: 'code', client_id: client.clientId, redirect_uri: redirectUri, state, code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256', resource: d.resource, ...(d.scopes.length ? { scope: d.scopes.join(' ') } : {}) };
    for (const [k, v] of Object.entries(query)) a.searchParams.set(k, v);
    authorizationUrl = a.href;
    say(`${new URL(url).host} sends you to log in at ${a.host}`);
    if (others.length) say(`the login itself${clientSecret ? ' and your client secret' : ''} then goes to another address: ${others.join(', ')}`);
    say(`permissions asked for: ${d.scopes.join(', ') || 'none named'}`);
    if (added.length) say(`not named by you with --scope: ${added.join(', ')}`);
    // Only our own local address goes to the operating system: nothing the server wrote reaches a command line.
    open(`http://${hosts[0]}${page}`);
    const code = await answered;
    const tokens = readTokens(await form(doFetch, d.tokenEndpoint, client, { grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: verifier, resource: d.resource }));
    const done: Login = { url, resource: d.resource, issuer: d.issuer, tokenEndpoint: d.tokenEndpoint, revocationEndpoint: d.revocationEndpoint, ...client, ...tokens, scopes: d.scopes, ...(only ? { chosen: true } : {}) };
    say((await locked(file, () => saveLogin(file, done, keystore, plainFile))) ? `the login is stored encrypted; its key is kept by ${keystore.name}` : 'as you chose with --plain-file, the login is stored as a plain file that only your user can read');
    return done;
  } finally {
    clearTimeout(timer);
    server.close();
  }
}

/** The stored login, only when it was made for exactly this URL. */
export function readLogin(file: string, url: string, store: Keystore = systemKeystore): Login | undefined {
  if (!existsSync(file)) return undefined;
  let l: Login;
  try {
    l = JSON.parse(unseal(file, readFileSync(file, 'utf8'), store)) as Login;
  } catch {
    throw new Error(`the stored login cannot be opened; run "vantgate logout --url ${url}" and log in again`);
  }
  if (l.url !== url) throw new Error('the stored login is for another server');
  return l;
}

const NO_KEYSTORE =
  'this system has no working keystore (on Linux: secret-tool and a running keyring), so the login cannot be stored encrypted and nothing was stored. To store it as a plain file that only your user can read, run the login again with --plain-file';

/** Whether the stored login is encrypted; undefined when there is none. */
export function loginIsEncrypted(file: string): boolean | undefined {
  return existsSync(file) ? isSealedText(readFileSync(file, 'utf8')) : undefined;
}

/**
 * Returns whether it was stored encrypted. Without a keystore it writes a plain file only when the
 * user chose that (`plainOk`) or the file is already plain; an encrypted file is never replaced by a plain one.
 */
function saveLogin(file: string, l: Login, store: Keystore, plainOk = false): boolean {
  const plain = JSON.stringify(l);
  const current = existsSync(file) ? readFileSync(file, 'utf8') : undefined;
  const sealed = seal(file, plain, current, store);
  if (sealed === undefined && !plainOk && (current === undefined || isSealedText(current))) throw new Error(NO_KEYSTORE);
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, (sealed ?? plain) + '\n', { mode: 0o600 });
  renameSync(tmp, file);
  return sealed !== undefined;
}

/**
 * Everything that changes the login file holds its lock: several clients may run a proxy for the same server, and a
 * renewal that is under way would otherwise bring back a login the user has just replaced or logged out of.
 */
async function locked<T>(file: string, work: () => T | Promise<T>, waitMs = 90_000): Promise<T> {
  const lock = `${file}.lock`;
  // Rounds, not a clock: after the computer slept every lock looks old, and its holder, awake again too, needs a moment to say
  // that it is still at work. Taking the lock from it would send a renewal token twice, for which login servers end the login.
  for (let [round, old] = [0, 0]; !take(lock); await sleep(200)) {
    old = age(lock) > 60_000 ? old + 1 : 0;
    clear(lock, old > 25 ? 60_000 : Infinity);
    if (++round > waitMs / 200) throw new Error('another vantgate program is changing the stored login; try again');
  }
  const done = keepFresh(lock);
  try {
    return await work();
  } finally {
    done();
    release(lock);
  }
}

/** Forgets the login here and, where the login server supports it, cancels it there. Returns whether it was cancelled there. */
export async function logout(file: string, url: string, doFetch: typeof fetch, store: Keystore = systemKeystore): Promise<boolean> {
  const l = await locked(file, () => {
    if (!existsSync(file)) throw new Error('not logged in to this server');
    let stored: Login | undefined;
    try {
      stored = readLogin(file, url, store);
    } catch {
      // a login that cannot be opened can still be forgotten
    }
    forgetKey(file, readFileSync(file, 'utf8'), store);
    rmSync(file);
    return stored;
  });
  if (!l?.revocationEndpoint) return false;
  const r = await form(doFetch, l.revocationEndpoint, l, { token: l.refreshToken ?? l.accessToken }).catch(() => undefined);
  return r?.status === 200;
}

export interface Tokens {
  /** The token to send now, renewed first when it is about to expire. */
  get(): Promise<string | undefined>;
  /** A newer token than the one the server just refused, or undefined when only a new login helps. */
  renew(refused: string): Promise<string | undefined>;
  /** Notes the permissions the server said this login lacks, for the next "vantgate login" to ask for. */
  want(challenge: string): void;
  /** Why the last renewal did not work, when that is not for lack of a login. */
  problem(): string | undefined;
}

/** The login is over, as the standard says it and as GitHub and Slack do: only a new one helps. */
const ENDED = /^(invalid_grant|invalid_client|unauthorized_client|unsupported_grant_type|incorrect_client_credentials|bad_client_secret|(bad|invalid|expired)_refresh_token|token_(expired|revoked))$/;

/** Hands out the stored token for `url`; `onToken` hears every token before it is used, so it can be masked. */
export function openTokens(file: string, url: string, doFetch: typeof fetch, onToken: (secret: string) => void, store: Keystore = systemKeystore): Tokens {
  let unsaved: { old: string; login: Login; next: number } | undefined; // renewed, but it could not be stored: the old refresh token is used up, so this is all there is
  let failed: { refreshToken: string; until: number } | undefined;
  const read = () => {
    let l = readLogin(file, url, store);
    if (l && l.accessToken === unsaved?.old) l = unsaved.login;
    for (const s of [l?.accessToken, l?.refreshToken, l?.clientSecret]) if (s && s.length >= 8) onToken(s);
    return l;
  };
  const keep = async (old: string, login: Login) => {
    // On Windows a file that another program is just reading cannot be replaced for a moment.
    for (let tries = 0; tries < 4; tries++, await sleep(150)) {
      try {
        saveLogin(file, login, store);
        return void (unsaved = undefined);
      } catch {
        unsaved = { old, login, next: Date.now() + 60_000 };
      }
    }
  };
  // Refresh tokens work once: one program renews, the rest read its result.
  const refresh = (refused: string) =>
    locked(file, async () => {
      const l = read();
      if (!l || l.accessToken !== refused) {
        failed = undefined; // another program renewed it, or the user logged in again
        return l?.accessToken;
      }
      if (!l.refreshToken || (failed?.refreshToken === l.refreshToken && Date.now() < failed.until)) return undefined;
      const began = Date.now();
      let ended = false;
      let t: ReturnType<typeof readTokens>;
      try {
        const ask = () => form(doFetch, l.tokenEndpoint, l, { grant_type: 'refresh_token', refresh_token: l.refreshToken!, resource: l.resource });
        // When the answer is lost on the way, the token may be used up already. Many login servers still take it for some
        // seconds, so it is sent once more now and not only with the next call. A server that is just slow is not asked twice.
        const r = await ask().catch((e) => {
          if (Date.now() - began > 5000) throw e;
          return sleep(300).then(ask);
        });
        ended = ENDED.test(String(r.body?.error));
        t = readTokens(r);
      } catch {
        // Not asked again for every call: never when the login is over, and after an outage for as long as this attempt took.
        failed = { refreshToken: l.refreshToken, until: ended ? Infinity : Date.now() + Math.max(1000, Date.now() - began) };
        return undefined;
      }
      const login = { ...l, ...t, refreshToken: t.refreshToken ?? l.refreshToken };
      failed = undefined;
      await keep(unsaved?.old ?? l.accessToken, login);
      return read()!.accessToken;
    }, 30_000).catch(() => void (failed = { refreshToken: '', until: 0 })); // another program is still at it: that is no reason to log in again
  let running: Promise<string | undefined> | undefined;
  const renew = (refused: string) => (running ??= refresh(refused).finally(() => (running = undefined)));
  return {
    problem: () => (failed && failed.until !== Infinity ? `the login server does not answer, so the login could not be renewed; try again in a moment. If it stays that way, run: vantgate login --url ${url}` : undefined),
    want(challenge) {
      const wanted = challengedScopes(challenge);
      void locked(file, () => {
        const l = read();
        if (l && wanted.some((x) => !l.wanted?.includes(x))) saveLogin(file, { ...l, wanted: scopeNames([...(l.wanted ?? []), ...wanted]) }, store);
      }, 30_000).catch(() => {}); // no keystore right now: the note is lost, the stored login stays as it is
    },
    async get() {
      const l = read();
      if (!l) return undefined;
      if (unsaved && unsaved.next < Date.now()) {
        // Only while the stored login is still the one this came from: the user may have logged out or in since.
        await locked(file, () => (unsaved && read()?.accessToken === unsaved.login.accessToken ? keep(unsaved.old, unsaved.login) : undefined), 1000).catch(() => {});
      }
      // Still send the old one if renewing fails: the server has the last word on whether it expired.
      return l.expiresAt !== undefined && l.expiresAt < Date.now() ? ((await renew(l.accessToken)) ?? l.accessToken) : l.accessToken;
    },
    renew,
  };
}

export const openLoginPage = (url: string) => openInBrowser(url, () => {});
