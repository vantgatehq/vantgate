import { randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { BugRow, BugStore } from './bugs.ts';
import { netFetch } from './netproxy.ts';

/**
 * Sharing recorded bugs with the project's collector (server/collector.ts). Off until the
 * user turns it on with `vantgate bugs share on`. What is sent is exactly the bug rows that
 * `vantgate bugs` shows, already scrubbed when recorded, plus a random install id so the
 * collector can count how many installs hit a bug. Nothing else: no policy, no audit log, no
 * paths, no environment, no server command.
 */
export interface SharedBug {
  fingerprint: string;
  version: string;
  kind: string;
  where: string;
  method: string | null;
  message: string;
  stack: string;
  node: string;
  os: string;
  /** New occurrences since the last time this bug was shared. */
  count: number;
  first_seen: string;
  last_seen: string;
}

export interface Payload {
  install: string;
  bugs: SharedBug[];
}

export const MAX_BUGS_PER_PAYLOAD = 20;
export const MAX_PAYLOAD_BYTES = 32 * 1024;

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

export interface ShareConfig {
  enabled: boolean;
  endpoint: string;
  install: string;
}

const configFile = (stateDir: string) => join(stateDir, 'bug-sharing.json');

export function readShareConfig(stateDir: string): ShareConfig | undefined {
  try {
    const c = JSON.parse(readFileSync(configFile(stateDir), 'utf8'));
    if (typeof c.enabled === 'boolean' && typeof c.endpoint === 'string' && typeof c.install === 'string') return c;
  } catch {
    // missing or unreadable: sharing stays off
  }
  return undefined;
}

/** Only https, except a collector on this machine (for testing). */
export function checkEndpoint(url: string): string | undefined {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return 'not a valid URL';
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(local && u.protocol === 'http:')) return 'the collector must use https';
  if (u.username || u.password) return 'the URL must not contain a user name or password';
  return undefined;
}

export function writeShareConfig(stateDir: string, enabled: boolean, endpoint?: string): ShareConfig {
  const old = readShareConfig(stateDir);
  const config: ShareConfig = { enabled, endpoint: endpoint ?? old?.endpoint ?? '', install: old?.install ?? randomUUID() };
  if (enabled) {
    if (!config.endpoint) throw new Error('give the collector address: vantgate bugs share on --endpoint https://...');
    const bad = checkEndpoint(config.endpoint);
    if (bad) throw new Error(`endpoint: ${bad}`);
  }
  writeFileSync(configFile(stateDir), JSON.stringify(config, null, 2) + '\n', { mode: 0o600 });
  return config;
}

/** The payload for the occurrences not yet shared, or undefined when there is nothing new. */
export function buildPayload(store: BugStore, install: string): { payload: Payload; rows: BugRow[] } | undefined {
  const rows = store.unsent(MAX_BUGS_PER_PAYLOAD);
  if (!rows.length) return undefined;
  const payload: Payload = {
    install,
    bugs: rows.map((r) => ({
      fingerprint: r.fingerprint,
      version: r.version,
      kind: r.kind,
      where: r.where_,
      method: r.method,
      message: r.message,
      stack: r.stack,
      node: r.node,
      os: r.os,
      count: r.count - r.sent,
      first_seen: r.first_seen,
      last_seen: r.last_seen,
    })),
  };
  return { payload, rows };
}

/**
 * Sends what is new and marks it sent on success. Never throws: sharing is best effort and
 * must not disturb the proxy. Returns how many bug rows were sent.
 */
export async function shareBugs(store: BugStore, config: ShareConfig, timeoutMs = 5000): Promise<number> {
  if (!config.enabled || checkEndpoint(config.endpoint)) return 0;
  const built = buildPayload(store, config.install);
  if (!built) return 0;
  const { payload, rows } = built;
  try {
    const res = await netFetch(new URL('/v1/bugs', config.endpoint), {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
      redirect: 'error',
    });
    if (!res.ok) return 0;
    // Marked up to the count that was read, so occurrences recorded meanwhile are sent next time.
    store.markSent(rows);
    return payload.bugs.length;
  } catch {
    return 0;
  }
}
