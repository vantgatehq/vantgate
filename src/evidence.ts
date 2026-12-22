// `vantgate report`: the audit log as evidence, in Markdown: what was recorded, whether the record is whole, and
// what was stopped, sorted by the OWASP Top 10 for Agentic Applications (2026). By our own reading; not legal advice.

import { nameList, summarize, type Group } from './activity.ts';
import type { AuditCheck } from './audit.ts';

/** [risk, group titles from activity.ts that belong to it]; a group may count for more than one risk. */
const RISKS: [string, RegExp][] = [
  ['ASI01 Agent goal hijack', /hidden instructions|Sending data out|look like an attack/],
  ['ASI02 Tool misuse', /not in your policy|your policy blocks|outside what your policy|change things|Too many calls|would take as an option/],
  ['ASI03 Identity and privilege abuse', /carry a key|decoy key|own files/],
  ['ASI04 Supply chain', /server packages|Malicious|new or changed|copy another|same name|name or version changed|Malware list|Installs of packages/i],
  ['ASI05 Unexpected code execution', /carry a key|would take as an option/],
  ['ASI06 Memory and context poisoning', /Answers with hidden|Notices with hidden/],
  ['ASI08 Cascading failures', /Too many calls|did not answer in time|vantgate stop|over the size limit/],
  ['ASI10 Rogue agents', /own files|decoy key/],
];

const cell = (s: string) => s.replace(/\|/g, '\\|').replace(/\s+/g, ' ');
const day = (ts: string) => ts.slice(0, 10);

export function complianceReport(log: string, check: AuditCheck, days: number, now = Date.now()): string {
  const since = now - days * 864e5;
  const a = summarize(log, since);
  const stamps = log.match(/"ts":"[^"]+"/g)?.map((s) => s.slice(6, -1)).sort() ?? [];
  const first = stamps[0];
  const record = !first && check.ok
    ? 'No entries yet: the log starts once a client runs a server through Vantgate.'
    : !check.ok
    ? `**Broken**: ${check.reason ?? 'the hash chain does not hold'}${check.brokenAt ? ` (line ${check.brokenAt})` : ''}. Entries after the break cannot be trusted as recorded.`
    : check.missing
      ? `Whole from the oldest file kept, but ${check.missing} older file(s) are gone.`
      : `Whole: every entry is chained to the one before by its hash (${check.lines} entries).`;
  const n = (gs: Group[]) => gs.reduce((s, g) => s + g.count, 0);
  // Entries of the period, read loosely: a line that is not JSON counts for nothing.
  const entries = log.split('\n').flatMap((l) => {
    try {
      const e = JSON.parse(l);
      return Date.parse(e.ts) >= since ? [e as Record<string, unknown>] : [];
    } catch {
      return [];
    }
  });
  const starts = entries.filter((e) => e.event === 'start');
  const names = (key: string) => [...new Set(starts.map((e) => e[key]).filter((v): v is string => typeof v === 'string'))];
  const learned = entries.filter((e) => e.event === 'call' && e.learning === true).length;
  const lines = [
    `# Vantgate report, ${day(new Date(since).toISOString())} to ${day(new Date(now).toISOString())}`,
    '',
    'From the audit log Vantgate keeps of every MCP message it judged. Mapped to the [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/top-10-for-agentic-applications-2026/) by our own reading; OWASP has not reviewed this. Not legal advice.',
    '',
    '## The record',
    '',
    `- Integrity: ${record}`,
    `- Oldest entry: ${first ? day(first) : 'none'}${first ? (Date.parse(first) <= now - 183 * 864e5 ? ' (at least six months back)' : ' (less than six months back)') : ''}. The EU AI Act asks deployers of high-risk AI systems to keep automatic logs for at least six months (Article 26(6)); whether that applies to you is for you to judge.`,
    '- Each entry holds its time, the event, the tool, the decision and the reason. Argument values and secrets are never written to it.',
    `- Coverage: ${names('server').length} server(s) started behind Vantgate in this period${names('version').length ? `, by version ${names('version').join(', ')}` : ''}${names('policy').length ? `, under ${names('policy').length} polic${names('policy').length === 1 ? 'y' : 'ies'} (${names('policy').join(', ')})` : ''}. Entries written before 0.1.12 do not name the version or the policy.`,
    '- What this record cannot show: servers and tools that were not behind Vantgate, what an AI client did without MCP, and who the person was. It is the log of one user account on one computer, not of a verified identity. A whole hash chain shows that kept entries were not changed, not that everything was covered.',
    '',
    '## In this period',
    '',
    `- Tool calls: ${a.calls}`,
    `- Calls allowed only because learning mode was on: ${learned}`,
    `- Questions put to the user: ${a.asked.allowed} allowed, ${a.asked.denied} refused, ${a.asked.notPossible} could not be asked (blocked)`,
    `- Secrets and personal data cut out of answers: ${a.masked}`,
    `- Tools kept from the AI by the policy: ${a.hidden}`,
    `- Stopped: ${n(a.groups.filter((g) => g.stopped))}; warnings only: ${n(a.groups.filter((g) => !g.stopped))}`,
    '',
    '## By risk',
    '',
    '| Risk | Stopped | Warnings | What |',
    '|---|---|---|---|',
  ];
  for (const [risk, words] of RISKS) {
    const own = a.groups.filter((g) => words.test(g.what));
    lines.push(`| ${risk} | ${n(own.filter((g) => g.stopped))} | ${n(own.filter((g) => !g.stopped))} | ${cell([...new Set(own.map((g) => g.what))].join('; ') || '-')} |`);
  }
  lines.push('', 'ASI07 (communication between agents) and ASI09 (human trust) are not measured in the log.');
  if (a.groups.length) {
    lines.push('', '## Everything stopped or warned about', '', '| What | Count | Last | Tools or packages | Stopped |', '|---|---|---|---|---|');
    for (const g of a.groups) lines.push(`| ${cell(g.what)} | ${g.count} | ${day(g.last)} | ${cell(nameList(g.names) || '-')} | ${g.stopped ? 'yes' : 'no, warning'} |`);
  }
  return lines.join('\n') + '\n';
}
