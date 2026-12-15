#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { createCollector } from './collector.ts';

/**
 * Runs the bug collector:
 *   ADMIN_TOKEN=... node server/main.ts --port 8787 --db bugs-collected.sqlite
 * Put it behind a TLS-terminating proxy or platform; clients refuse plain http unless the
 * collector is on localhost.
 */
const { values } = parseArgs({
  options: { port: { type: 'string', default: process.env.PORT ?? '8787' }, db: { type: 'string', default: 'bugs-collected.sqlite' }, host: { type: 'string', default: '0.0.0.0' } },
});
const adminToken = process.env.ADMIN_TOKEN ?? '';
if (adminToken && adminToken.length < 24) {
  console.error('collector: ADMIN_TOKEN must be at least 24 characters');
  process.exit(2);
}
if (!adminToken) console.error('collector: ADMIN_TOKEN not set; GET /v1/bugs is disabled');

const server = createCollector({ dbFile: values.db!, adminToken });
server.listen(Number(values.port), values.host, () => console.error(`collector: listening on ${values.host}:${values.port}, db ${values.db}`));
for (const signal of ['SIGINT', 'SIGTERM'] as const) process.on(signal, () => server.close(() => process.exit(0)));
