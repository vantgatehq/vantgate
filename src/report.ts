import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { readAudit } from './audit.ts';
import { openBugStore } from './bugs.ts';
import { arch, release, userInfo } from 'node:os';
import { doctor } from './doctor.ts';
import { loadPolicy } from './policy.ts';
import type { Setup } from './setup.ts';

/**
 * A bug report to paste into a GitHub issue: versions, the doctor checks, a summary of the
 * policy and the last audit entries. It leaves out what could be private: argument patterns,
 * secret values, environment values, and the user's home folder and name.
 */
export async function bugReport(s: Setup, version: string, lastEntries = 30): Promise<string> {
  const lines: string[] = [];
  const add = (l = '') => lines.push(l);

  add('### vantgate bug report');
  add();
  add(`- vantgate: ${version}`);
  add(`- Node.js: ${process.versions.node}`);
  add(`- OS: ${process.platform} ${release()} (${arch()})`);
  add(`- server command: \`${s.server || '(not given)'}\``);
  add();
  add('#### doctor');
  add('```');
  await doctor(s, (l) => lines.push(l));
  add('```');

  add();
  add('#### policy summary (patterns left out)');
  add('```');
  try {
    const p = loadPolicy(s.policyFile);
    add(`default: ${p.default}, onInjection: ${p.onInjection}, onToolChange: ${p.onToolChange}`);
    add(`server.env: [${p.server.env.join(', ')}], server.secrets: ${p.server.secrets.length} name(s), server.requests: [${p.server.requests.join(', ')}]`);
    add(`limits: ${JSON.stringify(p.limits)}`);
    for (const [name, r] of p.tools)
      add(`${name}: ${r.action}${r.args.size ? `, rules on ${[...r.args.keys()].join(', ')}` : ''}${r.source ? ', source' : ''}${r.sink ? ', sink' : ''}`);
  } catch (e) {
    add(`(policy not loaded: ${(e as Error).message})`);
  }
  add('```');

  add();
  add(`#### last ${lastEntries} audit entries (arguments are never logged)`);
  add('```');
  if (existsSync(s.auditFile)) {
    const entries = readAudit(s.auditFile).trim().split('\n').slice(-lastEntries);
    for (const line of entries) {
      try {
        const { prev: _prev, env: _env, ...rest } = JSON.parse(line);
        add(JSON.stringify(rest));
      } catch {
        add('(unreadable line)');
      }
    }
  } else add('(no audit log)');
  add('```');

  add();
  add('#### recorded internal errors (local bug database)');
  add('```');
  if (existsSync(join(s.dir, 'bugs.sqlite'))) {
    const store = openBugStore(s.dir, version);
    const rows = store.list(10);
    store.close();
    if (!rows.length) add('(none)');
    for (const b of rows) {
      add(`${b.fingerprint} x${b.count} v${b.version} node ${b.node} ${b.os} first ${b.first_seen} last ${b.last_seen}`);
      add(`  ${b.where_}${b.method ? ` (${b.method})` : ''}: ${b.kind}: ${b.message}`);
      for (const f of b.stack.split('\n').filter(Boolean)) add(`    at ${f}`);
    }
  } else add('(none)');
  add('```');

  return anonymize(lines.join('\n') + '\n', s.penv.home);
}

/** Replaces the home folder and the user name, which appear in every path. */
export function anonymize(text: string, home: string): string {
  let out = text;
  for (const h of new Set([home, home.replace(/\\/g, '/'), home.replace(/\\/g, '\\\\')])) if (h) out = out.split(h).join('~');
  let name = '';
  try {
    name = userInfo().username;
  } catch {
    // no user name available
  }
  if (name.length >= 3) out = out.replace(new RegExp(name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi'), '<user>');
  return out;
}
