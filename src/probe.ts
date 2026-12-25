// `vantgate probe --url <url>`: checks a remote MCP server from outside, the way a client would meet it, and writes
// a one-page report in Markdown. Nothing is called but the server's list of tools; nothing is saved.

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createGate } from './gate.ts';
import { addressProblem, checkServerUrl, createHttpUpstream, pinnedFetch } from './http.ts';
import { getJson as readJson, remoteUrl, resourceCovers } from './oauth.ts';
import { isObj } from './paths.ts';
import { openPins, printable } from './pins.ts';
import { parsePolicy } from './policy.ts';

type Level = 'fail' | 'warn' | 'ok' | 'info';
interface Finding {
  level: Level;
  text: string;
}
type Json = Record<string, unknown>;
const MARK: Record<Level, string> = { fail: 'Problem', warn: 'Check', ok: 'Good', info: 'Note' };
const ACCEPT = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
const HELLO = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'vantgate-probe', version: '0' } } };

/** Where RFC 9728 puts the metadata of a protected resource: after the host, before the path. */
const wellKnown = (url: URL, name: string) => new URL(`/.well-known/${name}${url.pathname === '/' ? '' : url.pathname}`, url.origin).href;

async function getJson(doFetch: typeof fetch, url: string): Promise<Json | undefined> {
  const r = await readJson(doFetch, url).catch(() => undefined);
  return r?.status === 200 ? r.body : undefined;
}

/** What is wrong with an address the server names, if anything, as `vantgate login` sees it. */
function refused(address: string, url: URL): string | undefined {
  try {
    return void remoteUrl(address, 'address', url.href);
  } catch (e) {
    return (e as Error).message;
  }
}

async function login(doFetch: typeof fetch, url: URL, challenge: string | null, say: (l: Level, t: string) => void) {
  const pointed = challenge?.match(/resource_metadata="([^"]+)"/)?.[1];
  if (!challenge) say('warn', 'It refuses requests without a login but sends no `WWW-Authenticate` header, so a client cannot find out how to log in.');
  const own = pointed && !refused(pointed, url) && new URL(pointed).origin === url.origin;
  if (pointed && !own) say('fail', 'Its `WWW-Authenticate` header names login information on another host or without HTTPS. Clients should refuse that, and it was not read.');
  const prm = (own && (await getJson(doFetch, pointed))) || (await getJson(doFetch, wellKnown(url, 'oauth-protected-resource')));
  if (!prm) return say('warn', 'It publishes no protected resource metadata (RFC 9728), which MCP clients use to find the login server.');
  const servers = Array.isArray(prm.authorization_servers) ? prm.authorization_servers.filter((s): s is string => typeof s === 'string') : [];
  if (!servers.length) return say('warn', 'Its resource metadata names no authorization server.');
  const bad = refused(servers[0]!, url);
  if (bad) return say('fail', `Its resource metadata names a login server that clients refuse: ${bad}.`);
  say('ok', `It uses OAuth; the login server is ${servers[0]}.`);
  const issuer = new URL(servers[0]!);
  if (issuer.protocol !== 'https:') say('fail', 'The login server is not reached over HTTPS.');
  const meta = (await getJson(doFetch, wellKnown(issuer, 'oauth-authorization-server'))) ?? (await getJson(doFetch, wellKnown(issuer, 'openid-configuration')));
  if (!meta) return say('warn', 'The login server publishes no metadata (RFC 8414), so clients cannot check how it works.');
  const pkce = Array.isArray(meta.code_challenge_methods_supported) ? meta.code_challenge_methods_supported : [];
  say(pkce.includes('S256') ? 'ok' : 'fail', pkce.includes('S256') ? 'The login server supports PKCE with S256.' : 'The login server does not say it supports PKCE with S256, which MCP requires; a stolen login code could be used.');
  if (meta.client_id_metadata_document_supported === true) say('ok', 'Clients can identify themselves with a metadata document (no registration needed).');
  else if (typeof meta.registration_endpoint === 'string') say('info', 'Clients register themselves (dynamic client registration), so anyone can create a client there.');
  else say('warn', 'There is no way for a client to register itself; each client needs a client ID handed out by hand.');
}

/** Returns the report and whether anything is a problem. */
export async function probe(url: string, given?: typeof fetch): Promise<{ markdown: string; failed: boolean }> {
  const doFetch = given ?? pinnedFetch(true);
  const findings: Finding[] = [];
  const say = (level: Level, text: string) => void findings.push({ level, text });
  const facts: string[] = [];
  const tools: { name: string; marks: string; problems: string[] }[] = [];
  const bad = checkServerUrl(url);
  if (bad) say('fail', `The address: ${bad}.`);
  else {
    const u = new URL(url);
    if (u.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) say('fail', 'It is reached over plain HTTP, so anyone on the way can read and change what is sent.');
    let first: Response | undefined;
    try {
      first = await doFetch(url, { method: 'POST', headers: ACCEPT, body: JSON.stringify(HELLO), redirect: 'error', signal: AbortSignal.timeout(20_000) });
      await first.body?.cancel();
    } catch (e) {
      say('fail', `It could not be reached: ${(e as Error).message}.`);
    }
    if (first && (first.status === 401 || first.status === 403)) {
      facts.push('Login: required');
      // Only the address the user typed may be inside their network, not one that a server outside names.
      const inside = given ? undefined : await addressProblem(url, false);
      await login(given ?? pinnedFetch(inside !== undefined), u, first.headers.get('www-authenticate'), say);
      say('info', 'Its tools were not checked, because that needs a login.');
    } else if (first && !first.ok) say('fail', `It answered an MCP request with HTTP ${first.status}.`);
    else if (first) {
      const prm = await getJson(doFetch, wellKnown(u, 'oauth-protected-resource'));
      const named = Array.isArray(prm?.authorization_servers) ? prm.authorization_servers : [];
      const later = typeof prm?.resource === 'string' && resourceCovers(prm.resource, url) && named.length > 0 && !refused(named[0], u);
      facts.push(later ? 'Login: not to list its tools' : 'Login: none');
      if (later) say('warn', 'It shows its tools without a login and names a login server. Whether it asks for the login when a tool is called was not tried: if it does not, anyone who knows the address can use its tools.');
      else say('warn', 'It answers without any login: anyone who knows the address can use its tools.');
      await listTools(url, doFetch, say, facts, tools);
    }
  }
  const order: Level[] = ['fail', 'warn', 'info', 'ok'];
  findings.sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level));
  const cell = (s: string) => printable(s).replace(/\|/g, '\\|').replace(/\s+/g, ' ');
  const lines = [
    `# MCP server check: ${url}`,
    '',
    `Checked by Vantgate on ${new Date().toISOString().slice(0, 10)}, from outside, without calling any tool.`,
    '',
    ...facts.map((f) => `- ${printable(f)}`),
    '',
    '## Findings',
    '',
    '| | Finding |',
    '|---|---|',
    ...findings.map((f) => `| ${MARK[f.level]} | ${cell(f.text)} |`),
  ];
  if (tools.length) lines.push('', '## Tools', '', '| Tool | Marked by the server | Problems |', '|---|---|---|', ...tools.map((t) => `| ${cell(t.name)} | ${t.marks} | ${cell(t.problems.join('; ') || '-')} |`));
  lines.push('', 'What this does not show: what the tools do when called, how the server keeps its data, and anything behind the login.', '');
  return { markdown: lines.join('\n'), failed: findings.some((f) => f.level === 'fail') };
}

async function listTools(url: string, doFetch: typeof fetch, say: (l: Level, t: string) => void, facts: string[], out: { name: string; marks: string; problems: string[] }[]) {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-probe-'));
  const events: Json[] = [];
  const gate = createGate({ policy: parsePolicy('default: allow\n'), pins: openPins(join(dir, 'pins.json'), url), audit: (e) => void events.push(e), remote: true });
  const replies = new Map<number, { raw: Json; passed?: string }>();
  let wake = () => {};
  const up = createHttpUpstream({
    url,
    fetch: doFetch,
    allowPrivateNetwork: true,
    maxMessageBytes: 4 * 1024 * 1024,
    onMessage: (line) => {
      try {
        const raw = JSON.parse(line);
        if (typeof raw.id === 'number') replies.set(raw.id, { raw, passed: gate.fromServer(line).toClient });
      } catch {
        // not an answer we wait for
      }
      wake();
    },
  });
  const ask = async (id: number, method: string, params: unknown, ms = 20_000) => {
    const sent = gate.fromClient(JSON.stringify({ jsonrpc: '2.0', id, method, params }));
    if (sent.toServer) up.send(sent.toServer);
    const until = Date.now() + ms;
    while (!replies.has(id) && Date.now() < until) await new Promise<void>((r) => ((wake = r), setTimeout(r, 200)));
    return replies.get(id);
  };
  try {
    const meta = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {}, 'io.modelcontextprotocol/clientInfo': { name: 'vantgate-probe', version: '0' } };
    const discover = await ask(1, 'server/discover', { _meta: meta }, 5_000);
    const modern = isObj(discover?.raw.result) && discover.raw.result.supportedVersions !== undefined;
    let info: unknown = modern ? (discover!.raw.result as Json)._meta : undefined;
    info = isObj(info) ? info['io.modelcontextprotocol/serverInfo'] : undefined;
    let version = '2026-07-28';
    if (!modern) {
      const hello = await ask(2, 'initialize', HELLO.params);
      if (!hello || !isObj(hello.raw.result)) return say('fail', 'It answered neither server/discover nor initialize.');
      info = hello.raw.result.serverInfo;
      version = String(hello.raw.result.protocolVersion ?? '?');
      up.send(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }));
    }
    const name = isObj(info) ? `${info.name ?? '?'} ${info.version ?? '?'}` : '(not reported)';
    facts.push(`Server: ${name}`, `Protocol: ${version}`);
    if (version < '2025-06-18') say('warn', `It speaks an old protocol version (${version}), from before MCP described how to log in safely.`);
    const list = await ask(3, 'tools/list', modern ? { _meta: meta } : {});
    const all = isObj(list?.raw.result) && Array.isArray(list.raw.result.tools) ? list.raw.result.tools.filter(isObj) : undefined;
    if (!all) return say('fail', 'It did not answer tools/list.');
    const kept = new Set<string>((JSON.parse(list!.passed ?? '{}').result?.tools ?? []).map((t: Json) => t.name));
    facts.push(`Tools: ${all.length}`);
    for (const t of all) {
      const name = String(t.name ?? '(no name)');
      const a = isObj(t.annotations) ? t.annotations : {};
      const marks = a.readOnlyHint === true ? 'reads only' : a.destructiveHint === true ? 'destructive' : a.destructiveHint === false ? 'changes, not destructive' : '-';
      const problems = events.filter((e) => e.tool === name && e.decision !== 'warn').map((e) => (Array.isArray(e.rules) ? `hidden instructions (${e.rules.join(', ')})` : String(e.reason)));
      if (!kept.has(name) && !problems.length) problems.push('held back');
      out.push({ name, marks, problems });
    }
    const hidden = out.filter((t) => t.problems.length).length;
    say(hidden ? 'fail' : 'ok', hidden ? `${hidden} of ${all.length} tools would be held back by Vantgate (see below).` : 'No tool definition carries hidden instructions or look-alike names.');
    const unmarked = out.filter((t) => t.marks === '-').length;
    if (unmarked) say('info', `${unmarked} of ${all.length} tools do not say whether they only read or change things (MCP annotations), so clients cannot ask before the dangerous ones.`);
  } finally {
    await up.close();
    rmSync(dir, { recursive: true, force: true });
  }
}
