// `vantgate audit --sarif`: the findings in the format GitHub code scanning reads (SARIF 2.1.0).

import { isAbsolute, relative } from 'node:path';
import type { Finding } from './configs.ts';

const RULES = {
  fail: { id: 'vantgate/dangerous', level: 'error', text: 'Dangerous MCP server or instruction file', severity: '8.0' },
  warn: { id: 'vantgate/risky', level: 'warning', text: 'Risky MCP server or instruction file', severity: '5.0' },
} as const;

/** Findings outside `root` (the user's own configs) are left out: code scanning takes files of the repository only. */
export function toSarif(findings: Finding[], root: string, version: string) {
  const results = findings.flatMap((f) => {
    const path = relative(root, f.file).replaceAll('\\', '/');
    if (f.level === 'info' || !path || path.startsWith('../') || isAbsolute(path)) return [];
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
      tool: { driver: { name: 'Vantgate', version, informationUri: 'https://github.com/vantgatehq/vantgate', rules: Object.values(RULES).map((r) => ({ id: r.id, shortDescription: { text: r.text }, defaultConfiguration: { level: r.level }, properties: { 'security-severity': r.severity } })) } },
      results,
    }],
  };
}
