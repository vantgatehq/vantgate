// `vantgate audit --sarif`: the findings in the format GitHub code scanning reads (SARIF 2.1.0).

import { isAbsolute, relative } from 'node:path';
import type { Finding } from './configs.ts';

const RULES = {
  fail: { id: 'vantgate/dangerous', level: 'error', text: 'Dangerous MCP server or instruction file', severity: '8.0' },
  warn: { id: 'vantgate/risky', level: 'warning', text: 'Risky MCP server or instruction file', severity: '5.0' },
  info: { id: 'vantgate/runs-by-itself', level: 'note', text: 'A command that runs when the project is opened or an AI works in it', severity: undefined },
} as const;

/** Findings outside `root` (the user's own configs) are left out: code scanning takes files of the repository only. */
export function toSarif(findings: Finding[], root: string, version: string) {
  const results = findings.flatMap((f) => {
    const path = relative(root, f.file).replaceAll('\\', '/');
    if ((f.level === 'info' && !f.note) || !path || path.startsWith('../') || isAbsolute(path)) return [];
    const rule = RULES[f.level];
    return [{
      ruleId: rule.id,
      level: rule.level,
      message: { text: `${f.server === undefined ? '' : `Server "${f.server}": `}${f.text}` },
      locations: [{ physicalLocation: { artifactLocation: { uri: path.split('/').map(encodeURIComponent).join('/') }, region: { startLine: f.line ?? 1 } } }],
    }];
  });
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'Vantgate', version, informationUri: 'https://github.com/vantgatehq/vantgate', rules: Object.values(RULES).map((r) => ({ id: r.id, shortDescription: { text: r.text }, defaultConfiguration: { level: r.level }, ...(r.severity && { properties: { 'security-severity': r.severity } }) })) } },
      results,
    }],
  };
}

/** A shields.io endpoint badge (https://shields.io/badges/endpoint-badge) for the same findings, with the day of the check. */
export function toBadge(findings: { level: string }[], day = new Date().toISOString().slice(0, 10)) {
  const fails = findings.filter((f) => f.level === 'fail').length;
  const warns = findings.filter((f) => f.level === 'warn').length;
  const [message, color] = fails ? [`${fails} dangerous`, 'red'] : warns ? [`${warns} to check`, 'yellow'] : ['passed', 'brightgreen'];
  return { schemaVersion: 1, label: 'vantgate audit', message: `${message} · ${day}`, color };
}
