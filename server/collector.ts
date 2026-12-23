import { timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { scrubMessage } from '../src/bugs.ts';
import { MAX_BUGS_PER_PAYLOAD, type Payload, type SharedBug } from '../src/bugshare.ts';
import { parseStrict } from '../src/json.ts';

const MAX_PAYLOAD_BYTES = 32 * 1024;

const LIMITS: Record<string, [RegExp, number]> = {
  fingerprint: [/^[0-9a-f]{16}$/, 16],
  version: [/^[0-9A-Za-z.+-]+$/, 32],
  kind: [/^[A-Za-z_$][\w$]*$/, 64],
  where: [/^[\w.-]+$/, 64],
  node: [/^[0-9A-Za-z.+-]+$/, 32],
  os: [/^[\w .+-]+$/, 96],
  first_seen: [/^\d{4}-\d\d-\d\dT[\d:.]+Z$/, 32],
  last_seen: [/^\d{4}-\d\d-\d\dT[\d:.]+Z$/, 32],
};

/** Checks a payload strictly. Returns the payload, or a short reason it was refused. */
export function validatePayload(body: unknown): Payload | string {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) return 'body must be an object';
  const { install, bugs, ...extra } = body as Record<string, unknown>;
  if (Object.keys(extra).length) return 'unknown fields';
  if (typeof install !== 'string' || !/^[0-9a-f-]{36}$/.test(install)) return 'bad install id';
  if (!Array.isArray(bugs) || bugs.length === 0 || bugs.length > MAX_BUGS_PER_PAYLOAD) return `bugs must be 1-${MAX_BUGS_PER_PAYLOAD} items`;
  const keys = ['fingerprint', 'version', 'kind', 'where', 'method', 'message', 'stack', 'node', 'os', 'count', 'first_seen', 'last_seen'];
  for (const b of bugs) {
    if (typeof b !== 'object' || b === null || Array.isArray(b)) return 'bug must be an object';
    const bug = b as Record<string, unknown>;
    if (Object.keys(bug).some((k) => !keys.includes(k)) || keys.some((k) => !(k in bug))) return 'bug fields do not match';
    for (const [field, [re, max]] of Object.entries(LIMITS)) {
      const v = bug[field];
      if (typeof v !== 'string' || v.length > max || !re.test(v)) return `bad ${field}`;
    }
    if (bug.method !== null && (typeof bug.method !== 'string' || !/^[\w/]{1,64}$/.test(bug.method))) return 'bad method';
    if (typeof bug.message !== 'string' || bug.message.length > 300) return 'bad message';
    if (typeof bug.stack !== 'string' || bug.stack.length > 1200) return 'bad stack';
    if (!Number.isInteger(bug.count) || (bug.count as number) < 1 || (bug.count as number) > 1_000_000) return 'bad count';
  }
  return { install, bugs: bugs as SharedBug[] };
}

/**
 * The bug collector: receives what installs with `vantgate bugs share on` send, and keeps one
 * row per bug (fingerprint + version) with a total count and the number of installs that hit it.
 *
 * It trusts nothing it receives. Payloads are checked field by field, the message and stack are
 * scrubbed again, and bodies over 32 KB are refused before they are read in full. Client IP
 * addresses are used only for the in-memory rate limit and are never stored.
 */
export interface CollectorOptions {
  dbFile: string;
  /** Required to read the collected bugs (GET /v1/bugs). Empty disables reading. */
  adminToken: string;
  maxBodyBytes?: number;
  /** POSTs allowed per client address per minute. */
  ratePerMinute?: number;
  now?: () => number;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS bugs (
  fingerprint TEXT NOT NULL,
  version     TEXT NOT NULL,
  kind        TEXT NOT NULL,
  where_      TEXT NOT NULL,
  method      TEXT,
  message     TEXT NOT NULL,
  stack       TEXT NOT NULL,
  node        TEXT NOT NULL,
  os          TEXT NOT NULL,
  first_seen  TEXT NOT NULL,
  last_seen   TEXT NOT NULL,
  count       INTEGER NOT NULL,
  PRIMARY KEY (fingerprint, version)
);
CREATE TABLE IF NOT EXISTS installs (
  fingerprint TEXT NOT NULL,
  version     TEXT NOT NULL,
  install     TEXT NOT NULL,
  PRIMARY KEY (fingerprint, version, install)
);`;

/** Keeps only frames shaped like the client's scrubStack output: "function file.ts:line". */
export function cleanStack(stack: string): string {
  return stack
    .split('\n')
    .filter((f) => /^[\w$.<>\[\] ]{1,120} [\w.-]{1,64}\.(?:ts|js):\d{1,6}$/.test(f))
    .slice(0, 12)
    .join('\n');
}

export function createCollector(opts: CollectorOptions): Server {
  const { DatabaseSync } = process.getBuiltinModule('node:sqlite') as typeof import('node:sqlite');
  const db = new DatabaseSync(opts.dbFile);
  db.exec(SCHEMA);
  const maxBody = opts.maxBodyBytes ?? MAX_PAYLOAD_BYTES;
  const rate = opts.ratePerMinute ?? 30;
  const now = opts.now ?? Date.now;

  // Each occurrence count adds up; first_seen keeps the earliest and last_seen the latest.
  const upsert = db.prepare(`
    INSERT INTO bugs (fingerprint, version, kind, where_, method, message, stack, node, os, first_seen, last_seen, count)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (fingerprint, version) DO UPDATE SET
      count = count + excluded.count,
      first_seen = min(first_seen, excluded.first_seen),
      last_seen = max(last_seen, excluded.last_seen)`);
  const seen = db.prepare('INSERT OR IGNORE INTO installs (fingerprint, version, install) VALUES (?, ?, ?)');
  const list = db.prepare(`
    SELECT b.*, (SELECT count(*) FROM installs i WHERE i.fingerprint = b.fingerprint AND i.version = b.version) AS installs
    FROM bugs b ORDER BY b.last_seen DESC LIMIT ?`);

  // shortcut: in-memory fixed window per address; behind a proxy every client shares one
  // address, so put the rate limit in the proxy too, or trust X-Forwarded-For there.
  const hits = new Map<string, { window: number; n: number }>();
  const limited = (addr: string) => {
    const window = Math.floor(now() / 60_000);
    if (hits.size > 10_000) hits.clear();
    const h = hits.get(addr);
    if (!h || h.window !== window) {
      hits.set(addr, { window, n: 1 });
      return false;
    }
    return ++h.n > rate;
  };

  const send = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(body));
  };

  const readBody = (req: IncomingMessage) =>
    new Promise<string | undefined>((resolve) => {
      const declared = Number(req.headers['content-length'] ?? 0);
      if (declared > maxBody) return resolve(undefined);
      const chunks: Buffer[] = [];
      let size = 0;
      req.on('data', (c: Buffer) => {
        size += c.length;
        if (size > maxBody) {
          resolve(undefined);
          req.destroy();
        } else chunks.push(c);
      });
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', () => resolve(undefined));
    });

  const isAdmin = (req: IncomingMessage) => {
    if (!opts.adminToken) return false;
    const given = Buffer.from(String(req.headers.authorization ?? ''));
    const want = Buffer.from(`Bearer ${opts.adminToken}`);
    return given.length === want.length && timingSafeEqual(given, want);
  };

  const server = createServer(async (req, res) => {
    try {
      const path = new URL(`http://x/${(req.url ?? '').slice(1)}`).pathname;
      if (req.method === 'GET' && path === '/healthz') return send(res, 200, { ok: true });
      if (path !== '/v1/bugs') return send(res, 404, { error: 'not found' });

      if (req.method === 'GET') {
        if (!isAdmin(req)) return send(res, 401, { error: 'unauthorized' });
        return send(res, 200, { bugs: list.all(200) });
      }
      if (req.method !== 'POST') return send(res, 405, { error: 'method not allowed' });
      if (limited(req.socket.remoteAddress ?? '')) return send(res, 429, { error: 'too many requests' });
      if (!String(req.headers['content-type'] ?? '').startsWith('application/json')) return send(res, 415, { error: 'expected application/json' });
      const text = await readBody(req);
      if (text === undefined) return send(res, 413, { error: 'body too large' });

      let body: unknown;
      try {
        body = parseStrict(text, 8);
      } catch {
        return send(res, 400, { error: 'invalid JSON' });
      }
      const payload = validatePayload(body);
      if (typeof payload === 'string') return send(res, 400, { error: payload });

      db.exec('BEGIN');
      try {
        for (const b of payload.bugs) {
          // Scrubbed again: the collector must not depend on every client being honest.
          upsert.run(b.fingerprint, b.version, b.kind, b.where, b.method, scrubMessage(b.message), cleanStack(b.stack), b.node, b.os, b.first_seen, b.last_seen, b.count);
          seen.run(b.fingerprint, b.version, payload.install);
        }
        db.exec('COMMIT');
      } catch (e) {
        db.exec('ROLLBACK');
        throw e;
      }
      return send(res, 202, { accepted: payload.bugs.length });
    } catch {
      if (!res.headersSent) send(res, 500, { error: 'internal error' });
    }
  });
  server.on('close', () => db.close());
  return server;
}
