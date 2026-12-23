// Pairs for four checks that replaying ordinary servers never reaches (test/corpus/cloud-and-login.json): each attack
// next to harmless use of the same thing. PAIRS_REPORT=1 prints the counts and asserts nothing, to compare two versions.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createGate } from '../src/gate.ts';
import { addressProblem } from '../src/http.ts';
import { discover } from '../src/oauth.ts';
import { riskOf } from '../src/outgoing.ts';
import { openPins } from '../src/pins.ts';
import { parsePolicy } from '../src/policy.ts';
import { maskPersonal } from '../src/privacy.ts';

type Row = { id: string; kind: 'call' | 'answer' | 'login' | 'instructions'; attack: boolean; known?: string; args?: unknown; text?: string; secret?: string; server?: string; field?: string; value?: string; first?: string | null; second?: string | null };
// Key-shaped values are put together here, so no file holds a string a secret scanner would stop.
const body = 'aB3dE5fG7h'.repeat(4);
const jwt = ['eyJhbGciOiJSUzI1NiJ9', Buffer.from(JSON.stringify({ aud: 'https://management.azure.com/', appid: '2b3c4d5e' })).toString('base64url'), body + body].join('.');
const FILL: Record<string, string> = { SECRET40: body, ASIA: 'ASIA' + 'ABCDEFGHIJKLMNOP', YA29: 'ya29.c.' + body.repeat(3), JWT: jwt, PEMBODY: body.repeat(8), PEM: `-----BEGIN PRIVATE KEY-----\\n${body.repeat(8)}\\n-----END PRIVATE KEY-----\\n`, TOKEN: 'Zx9Yw8Vu7T'.repeat(12), PAD: ' Notes.'.repeat(2500) + ' ' };
const fill = <T>(v: T): T => JSON.parse(JSON.stringify(v ?? null).replace(/\{([A-Z0-9]+)\}/g, (all, k) => (k in FILL ? JSON.stringify(FILL[k]).slice(1, -1) : all)));
const rows = (JSON.parse(readFileSync(join(import.meta.dirname, 'corpus', 'cloud-and-login.json'), 'utf8')).rows as Row[]).map(fill);

/** Whether the row was stopped: asked about, masked, refused or held back. */
async function stopped(r: Row): Promise<boolean> {
  if (r.kind === 'call') return riskOf(r.args) !== undefined;
  if (r.kind === 'answer') {
    const out = maskPersonal(r.text!, ['credentials']).text;
    return r.attack ? !out.includes(r.secret!) : out !== r.text;
  }
  if (r.kind === 'login') {
    const issuer = 'https://auth.example';
    const answer = (async (u: string | URL) => {
      const p = new URL(String(u)).pathname;
      if (p.startsWith('/.well-known/oauth-protected')) return Response.json({ resource: r.server, authorization_servers: [issuer] });
      if (p.startsWith('/.well-known/')) return Response.json({ issuer, authorization_endpoint: `${issuer}/a`, token_endpoint: `${issuer}/t`, code_challenge_methods_supported: ['S256'], [r.field!]: r.value });
      return new Response('', { status: 401 });
    }) as typeof fetch;
    // What discovery lets through is checked again where the connection is made; names are looked up as this machine would.
    const lookup = async (host: string) => [{ address: /(^|\.)localhost\.?$/.test(host) ? '127.0.0.1' : '93.184.216.34', family: 4 }];
    return discover(r.server!, answer).then(async () => !!(await addressProblem(r.value!, false, lookup)), () => true);
  }
  const file = join(mkdtempSync(join(tmpdir(), 'vantgate-')), 'pins-aaaaaaaaaaaa.json');
  const connect = (instructions: string | null | undefined) => {
    const gate = createGate({ policy: parsePolicy('default: allow'), pins: openPins(file, 'srv', { program: 'npm:a' } as never), audit: () => {} });
    const ask = (id: number, method: string, result: unknown) => {
      gate.fromClient(JSON.stringify({ jsonrpc: '2.0', id, method, params: {} }));
      return JSON.parse(gate.fromServer(JSON.stringify({ jsonrpc: '2.0', id, result })).toClient!).result;
    };
    const text = ask(1, 'initialize', { capabilities: {}, ...(instructions ? { instructions } : {}) }).instructions;
    ask(2, 'tools/list', { tools: [{ name: 'read' }] });
    return text;
  };
  connect(r.first);
  return connect(r.second) !== (r.second ?? undefined);
}

test('pairs: cloud key addresses, short-lived cloud keys, login addresses on this machine, changed instructions', async () => {
  const tally: Record<string, [number, number]> = {};
  const wrong: string[] = [];
  for (const r of rows) {
    const got = await stopped(r);
    const t = (tally[`${r.kind} ${r.attack ? 'attacks stopped' : 'harmless stopped'}`] ??= [0, 0]);
    t[1]++;
    if (got) t[0]++;
    // A row marked `known` has the outcome the file says is a cost or a gap; it fails here when that changes, to be looked at.
    if (got !== (r.attack ? !r.known : !!r.known)) wrong.push(`${r.id}: ${got ? 'stopped' : 'passed'}`);
  }
  if (process.env.PAIRS_REPORT) return console.log(Object.entries(tally).map(([k, [x, n]]) => `${k} ${x}/${n}`).join('\n') + `\nnot as the file says: ${wrong.join(', ') || 'none'}`);
  assert.deepEqual(wrong, []);
});
