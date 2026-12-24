// Vantgate's own connections behind a network proxy. The proxy here is a real CONNECT proxy that decides itself where a
// name leads, as a company proxy does; each case runs in its own process, because the variables are read from there.
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createServer as createTls } from 'node:https';
import { type AddressInfo, connect, type Server } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { gzipSync } from 'node:zlib';
import { proxyFor } from '../src/netproxy.ts';

test('which addresses go through the proxy', () => {
  const via = (url: string, env: Record<string, string>) => proxyFor(url, env)?.href;
  const P = { HTTPS_PROXY: 'http://proxy.corp:8080' };
  assert.equal(via('https://a.example/x', P), 'http://proxy.corp:8080/');
  assert.equal(via('https://a.example/x', { all_proxy: 'proxy.corp:3128' }), 'http://proxy.corp:3128/');
  assert.equal(via('https://a.example/x', { HTTPS_PROXY: '', HTTP_PROXY: 'http://p:1' }), undefined);
  for (const local of ['http://a.example/', 'https://localhost/', 'https://localhost./', 'https://x.localhost/', 'https://127.0.0.1/', 'https://2130706433/', 'https://127.9.9.9/', 'https://[::1]/']) assert.equal(via(local, P), undefined, local);
  const skips = (url: string, NO_PROXY: string) => via(url, { ...P, NO_PROXY }) === undefined;
  for (const [url, list] of [['https://a.example/', 'b.test, a.example'], ['https://x.a.example/', '.a.example'], ['https://x.a.example/', '*.a.example'], ['https://A.example./', 'a.EXAMPLE'], ['https://a.example:8443/', 'a.example:8443'], ['https://10.1.2.3/', '10.0.0.0/8'], ['https://[fd00::5]/', 'fd00::/8'], ['https://[fd00::5]/', '[fd00::5]'], ['https://a.example/', '*']] as const) assert.ok(skips(url, list), `${url} ${list}`);
  for (const [url, list] of [['https://nota.example/', 'a.example'], ['https://a.example.evil.test/', 'a.example'], ['https://a.example/', 'a.example:8443'], ['https://11.1.2.3/', '10.0.0.0/8'], ['https://110.1.2.3/', '10.1.2.3'], ['https://a.example/', '10.0.0.0/8 10.0.0.0/99 / :'], ['https://10.1.2.3/', '.2.3']] as const) assert.ok(!skips(url, list), `${url} ${list}`);
  for (const bad of ['socks5://p:1080', 'http://', 'http://me:not-to-print@']) assert.throws(() => via('https://a.example/', { HTTPS_PROXY: bad }), (e: Error) => /must start with/.test(e.message) && !e.message.includes('not-to-print'), bad);
});

const dir = mkdtempSync(join(tmpdir(), 'vg-proxy-'));
const cert = (name: string) => {
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', `/CN=${name}`, '-addext', `subjectAltName=DNS:${name}`, '-keyout', join(dir, `${name}.key`), '-out', join(dir, `${name}.crt`)], { stdio: 'ignore', env: { ...process.env, MSYS_NO_PATHCONV: '1' } });
  return { key: readFileSync(join(dir, `${name}.key`)), cert: readFileSync(join(dir, `${name}.crt`)) };
};
let certs: { key: Buffer; cert: Buffer }[] | undefined;
try {
  certs = [cert('mcp.test'), cert('intranet.test')];
  writeFileSync(join(dir, 'ca.pem'), Buffer.concat(certs.map((c) => c.cert)));
} catch {}

const open: Server[] = [];
after(() => open.forEach((s) => s.close()));
const listen = async (s: Server) => {
  open.push(s);
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  return (s.address() as AddressInfo).port;
};

test('through a real proxy', { skip: !certs && 'openssl is not there to make certificates' }, async (t) => {
  // For a failure on one system only: what its openssl made.
  for (const c of certs!) { const x = new X509Certificate(c.cert); t.diagnostic(`certificate ${x.subject}: ca ${x.ca}, serial ${x.serialNumber}, ${x.subjectAltName}`); }
  const got: Record<string, string[]> = { mcp: [], intranet: [], plain: [] };
  const site = (name: string) => (req: IncomingMessage, res: ServerResponse) => {
    got[name]!.push(`${req.method} ${req.url} ${req.headers['proxy-authorization'] ?? ''}`.trim());
    if (req.url === '/moved') return void res.writeHead(302, { location: '/end' }).end();
    if (req.url === '/packed') return void (req.headers['accept-encoding'] === 'gzip' ? res.setHeader('content-encoding', 'gzip').end(gzipSync('unpacked')) : res.end('plain'));
    if (req.url === '/down') return void res.writeHead(302, { location: 'http://mcp.test/end' }).end();
    res.end(name);
  };
  const mcp = await listen(createTls(certs![0]!, site('mcp')));
  const intranet = await listen(createTls(certs![1]!, site('intranet')));
  const plain = await listen(createServer(site('plain')));
  let asked: string[] = [];
  let auth: string | undefined;
  /** Where the proxy takes a name; a number is an HTTP status to refuse with. */
  let route: { to?: number; refuse?: number; talk?: boolean; silent?: boolean } = {};
  const proxyServer = createServer((req, res) => {
    asked.push(`${req.method} ${req.url}`);
    res.end('the proxy itself');
  }).on('connect', (req, socket) => {
    asked.push(req.url!);
    auth = req.headers['proxy-authorization'];
    socket.on('error', () => {});
    if (route.refuse) return void socket.end(`HTTP/1.1 ${route.refuse} No\r\nContent-Length: 0\r\n\r\n`);
    if (route.silent) return void socket.write('HTTP/1.1 200 OK\r\n\r\n');
    const up = connect(route.to!, '127.0.0.1', () => {
      socket.write(`HTTP/1.1 200 OK\r\n\r\n${route.talk ? 'HTTP/1.1 200 OK\r\n\r\nplanted' : ''}`);
      up.pipe(socket).pipe(up);
    }).on('error', () => socket.destroy());
  });
  const proxy = await listen(proxyServer);

  const src = (f: string) => JSON.stringify(pathToFileURL(join(import.meta.dirname, '../src', f)).href);
  /** Runs `code` behind the proxy; `at` is what this computer's own lookup says of every name (none: it cannot look names up). */
  const run = async (code: string, { at, env = {}, how = {} }: { at?: string; env?: Record<string, string>; how?: typeof route } = {}) => {
    asked = [];
    auth = undefined;
    for (const k of Object.keys(got)) got[k] = [];
    route = { to: mcp, ...how };
    const clean = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/proxy|^NODE_/i.test(k)));
    const script = `import { addressProblem, createHttpUpstream, pinnedFetch } from ${src('http.ts')};
      import { netFetch } from ${src('netproxy.ts')};
      const lookup = async () => { ${at ? `return [{ address: ${JSON.stringify(at)}, family: ${at.includes(':') ? 6 : 4} }]` : "throw new Error('ENOTFOUND')"}; };
      const get = async (f, url, init) => { const r = await f(url, init); return r.status + ' ' + (await r.text()); };
      try { console.log(await (async () => { ${code} })()); } catch (e) { console.log(e.name + ': ' + e.message + ' ' + (e.code ?? '')); }`;
    return new Promise<string>((resolve) => execFile(process.execPath, ['--input-type=module', '-e', script], { timeout: 20_000, env: { ...clean, HTTPS_PROXY: `http://127.0.0.1:${proxy}`, NODE_EXTRA_CA_CERTS: join(dir, 'ca.pem'), ...env } as NodeJS.ProcessEnv }, (e, out, err) => resolve(e?.killed ? 'did not end' : out.trim() || err)));
  };
  const pinned = (url: string, allow = false) => `return get(pinnedFetch(${allow}, lookup), '${url}')`;
  const PUBLIC = '93.184.216.34';

  await t.test('a remote server is reached, by name, and idle tunnels are used again', async () => {
    assert.equal(await run(`const f = pinnedFetch(false, lookup); const a = await get(f, 'https://mcp.test/a'); await new Promise((r) => setTimeout(r, 50)); return a + ' ' + (await get(f, 'https://mcp.test/b'))`, { at: PUBLIC }), '200 mcp 200 mcp');
    assert.deepEqual(asked, ['mcp.test:443']);
    assert.deepEqual(got.mcp, ['GET /a', 'GET /b']);
  });
  await t.test('the password goes to the proxy only', async () => {
    assert.equal(await run(pinned('https://mcp.test/a'), { at: PUBLIC, env: { HTTPS_PROXY: `http://me:p%40ss@127.0.0.1:${proxy}` } }), '200 mcp');
    assert.equal(auth, `Basic ${Buffer.from('me:p@ss').toString('base64')}`);
    assert.deepEqual(got.mcp, ['GET /a']);
  });
  await t.test('the final address is still checked: the proxy is not even asked', async () => {
    for (const [url, at, allow, why] of [
      ['https://mcp.test/', '10.1.2.3', false, /private network/],
      ['https://mcp.test/', '127.0.0.1', true, /this machine/],
      ['https://mcp.test/', '169.254.169.254', true, /metadata/],
      ['https://mcp.test/', 'fd00:ec2::254', true, /metadata/],
      ['https://10.0.0.1/', undefined, false, /private network/],
      ['https://0xa9fea9fe/', undefined, true, /metadata/],
      ['https://[::ffff:10.0.0.1]/', undefined, false, /private network|not a server address/],
      ['https://mcp.test/', undefined, false, /cannot resolve mcp\.test on this computer.*allowPrivateNetwork/],
      ['https://x.localhost/', undefined, true, /ENOTFOUND/],
    ] as const) {
      assert.match(await run(pinned(url, allow), { at }), why, `${url} ${at}`);
      assert.deepEqual(asked, [], `${url} ${at}`);
    }
  });
  await t.test('names only the proxy can look up need the user to allow it', async () => {
    assert.equal(await run(pinned('https://mcp.test/a', true)), '200 mcp');
  });
  await t.test('a proxy that lands on another host gets no request, even with certificate checks turned off', async () => {
    for (const env of [{}, { NODE_TLS_REJECT_UNAUTHORIZED: '0' }] as Record<string, string>[]) {
      assert.match(await run(pinned('https://mcp.test/secret'), { at: PUBLIC, env, how: { to: intranet } }), /ERR_TLS_CERT_ALTNAME_INVALID/);
      assert.deepEqual(asked, ['mcp.test:443']);
      assert.deepEqual(got.intranet, []);
      assert.match(await run(pinned('https://93.184.216.34/secret'), { env, how: { to: intranet } }), /ERR_TLS_CERT_ALTNAME_INVALID/);
      assert.deepEqual(got.intranet, []);
    }
  });
  await t.test('a proxy that speaks before the server is not believed', async () => {
    assert.doesNotMatch(await run(pinned('https://mcp.test/a'), { at: PUBLIC, how: { talk: true } }), /^200/);
    assert.deepEqual(got.mcp, []);
  });
  await t.test('this computer and NO_PROXY hosts are reached directly, also with NODE_USE_ENV_PROXY', async () => {
    const env = { NODE_USE_ENV_PROXY: '1', HTTP_PROXY: `http://127.0.0.1:${proxy}`, NO_PROXY: 'mcp.test' };
    assert.equal(await run(`return get(pinnedFetch(false), 'http://127.0.0.1:${plain}/a')`, { env }), '200 plain');
    assert.deepEqual(asked, []);
    assert.match(await run(pinned('https://mcp.test/'), { at: '10.1.2.3', env }), /private network/);
    assert.deepEqual(asked, []);
  });
  await t.test('a refusal says what to do and never shows the password', async () => {
    const say = (refuse: number) => run(`return await new Promise((onMessage) => createHttpUpstream({ url: 'https://mcp.test/mcp', onMessage, maxMessageBytes: 1e6, lookup }).send('{"jsonrpc":"2.0","id":1,"method":"ping"}'))`, { at: PUBLIC, env: { HTTPS_PROXY: `http://me:not-to-print@127.0.0.1:${proxy}` }, how: { refuse } });
    assert.match(await say(403), /"id":1,"error".*refused to connect to mcp\.test:443 \(HTTP 403\)/);
    const login = await say(407);
    assert.match(login, /asks for a user name and password/);
    assert.ok(!login.includes('not-to-print'));
    assert.match(await run(pinned('https://mcp.test/'), { at: PUBLIC, env: { HTTPS_PROXY: 'http://127.0.0.1:1' } }), /cannot reach the network proxy 127\.0\.0\.1:1 \(ECONNREFUSED\)/, 'and it is not gone around');
  });
  await t.test('a time limit also holds while the tunnel is being made', async () => {
    const said = await run(`const s = Date.now(); const e = await get(netFetch, 'https://mcp.test/', { signal: AbortSignal.timeout(300) }).catch((e) => e.name); console.log(e, Date.now() - s < 5000); process.exit()`, { how: { silent: true } });
    assert.equal(said, 'TimeoutError true');
  });
  await t.test('redirects: refused for a server, followed over https for a registry', async () => {
    assert.match(await run(pinned('https://mcp.test/moved'), { at: PUBLIC }), /redirect refused/);
    assert.equal(await run(`return get(netFetch, 'https://mcp.test/moved')`), '200 mcp');
    assert.equal(await run(`return get(netFetch, 'https://mcp.test/packed')`), '200 unpacked');
    assert.equal(await run(`return get(netFetch, 'https://mcp.test/packed', { headers: { range: 'bytes=-5' } })`), '200 plain');
    assert.match(await run(`return get(netFetch, 'https://mcp.test/moved', { redirect: 'error' })`), /redirect refused/);
    assert.match(await run(`return get(netFetch, 'https://mcp.test/down')`), /redirect refused/);
  });
});
