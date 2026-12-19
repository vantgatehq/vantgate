// One summary of many members' audit logs, for a team admin. Each member sends their audit.jsonl
// (or the admin collects it); nothing here talks to a server. The file name names the member.

import { readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { verifyAudit } from './audit.ts';

interface Row {
  member: string;
  intact: string;
  from?: string;
  to?: string;
  calls: number;
  blocked: number;
  tools: Map<string, number>;
  reasons: Map<string, number>;
}

const bump = (m: Map<string, number>, k: string) => m.set(k, (m.get(k) ?? 0) + 1);
const top = (m: Map<string, number>, n: number) =>
  [...m]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
    .slice(0, n)
    .map(([k, v]) => `${k} ${v}`)
    .join(', ') || '-';

function summarize(file: string): Row {
  const check = verifyAudit(file);
  const row: Row = { member: basename(file).replace(/\.jsonl$/, ''), intact: check.ok ? 'yes' : `NO (line ${check.brokenAt}: ${check.reason})`, calls: 0, blocked: 0, tools: new Map(), reasons: new Map() };
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    let e: Record<string, unknown>;
    try {
      e = JSON.parse(line);
    } catch {
      continue; // already reported by the hash check
    }
    if (typeof e.ts === 'string') {
      row.from ??= e.ts;
      row.to = e.ts;
    }
    const tool = typeof e.tool === 'string' ? e.tool : undefined;
    if (e.event === 'call') {
      row.calls++;
      if (tool) bump(row.tools, tool);
    }
    // Blocked calls and results only: a tool hidden from the list by the policy is not an incident.
    if (e.decision === 'block' && (e.event === 'call' || e.event === 'result' || e.event === 'confirm')) {
      row.blocked++;
      const why = Array.isArray(e.rules) ? e.rules.join('+') : typeof e.reason === 'string' ? e.reason : String(e.event);
      bump(row.reasons, why);
    }
  }
  return row;
}

/** A Markdown report over the given audit logs. */
export function teamReport(files: string[]): string {
  const rows = files.map(summarize);
  const all = { tools: new Map<string, number>(), reasons: new Map<string, number>() };
  for (const r of rows) {
    for (const [k, v] of r.tools) all.tools.set(k, (all.tools.get(k) ?? 0) + v);
    for (const [k, v] of r.reasons) all.reasons.set(k, (all.reasons.get(k) ?? 0) + v);
  }
  const out = [
    '# Vantgate team report',
    '',
    `${rows.length} member log(s), ${rows.reduce((s, r) => s + r.calls, 0)} tool calls, ${rows.reduce((s, r) => s + r.blocked, 0)} calls or results blocked.`,
    '',
    '| Member | Log intact | From | To | Calls | Blocked calls or results | Most used tools | Most common blocks |',
    '|---|---|---|---|---|---|---|---|',
    ...rows.map((r) => `| ${r.member} | ${r.intact} | ${r.from?.slice(0, 10) ?? '-'} | ${r.to?.slice(0, 10) ?? '-'} | ${r.calls} | ${r.blocked} | ${top(r.tools, 3)} | ${top(r.reasons, 3)} |`),
    '',
    `Most used tools across the team: ${top(all.tools, 10)}`,
    '',
    `Most common blocks across the team: ${top(all.reasons, 10)}`,
    '',
  ];
  if (rows.some((r) => r.intact !== 'yes')) out.push('A log that is not intact was changed after it was written, or cut short; ask that member for a fresh copy.', '');
  return out.join('\n');
}
