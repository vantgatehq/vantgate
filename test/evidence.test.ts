import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openAudit, readAudit, verifyAudit } from '../src/audit.ts';
import { TITLES } from '../src/activity.ts';
import { ACT_TEXT } from '../src/acttext.ts';
import { complianceReport } from '../src/evidence.ts';

test('report: the audit log by OWASP risk, and whether the record is whole', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-evidence-'));
  const file = join(dir, 'audit.jsonl');
  const audit = openAudit(file);
  audit({ event: 'start', version: '0.1.12', policy: 'abc123abc123', server: 'srv one' });
  audit({ event: 'call', tool: 'new_tool', decision: 'allow', learning: true });
  audit({ event: 'call', tool: 'read_file' });
  audit({ event: 'call', tool: 'wipe', decision: 'block', reason: 'not listed in the policy' });
  audit({ event: 'list', tool: 'evil|tool', decision: 'block', rules: ['prompt injection'] });
  audit({ event: 'call', tool: 'send', decision: 'block', reason: 'it carries a decoy key that Vantgate put in the sandbox, which no tool needs: something is collecting keys' });
  audit({ event: 'server', package: 'left-pad', decision: 'warn', reason: 'not pinned to a version' });
  audit({ event: 'redact', count: 2 });
  audit({ event: 'call', tool: 'shell', decision: 'block', reason: 'it installs a package that its registry does not know: AI tools make up package names, and attackers register them' });
  try {
    const md = complianceReport(readAudit(file), verifyAudit(file), 30);
    // The Korean report: the same numbers and names, every title translated.
    const ko = complianceReport(readAudit(file), verifyAudit(file), 30, Date.now(), 'ko');
    assert.match(ko, /무결성: 온전함: .* \(9건\)/);
    assert.match(ko, /도구 호출: 5/);
    assert.match(ko, /\| 정책에 없는 도구 \| 1 \| .* \| wipe \| 예 \|/);
    assert.match(ko, /버전을 고정하지 않은 서버 패키지 .* 아니오, 경고/);
    assert.match(ko, /ASI04 공급망/);
    assert.equal(ko.split('\n').length, md.split('\n').length, 'the same lines as the English report');
    assert.doesNotMatch(ko.replace(/OWASP Top 10 for Agentic Applications|EU AI Act|Vantgate|COMPLIANCE-KR\.md|MCP|ASI\d+|AI/g, ''), /[A-Za-z]{4,} [A-Za-z]{4,} [A-Za-z]{4,}/, 'no English sentence is left');
    assert.deepEqual(TITLES.filter((t) => !ACT_TEXT[t]?.[0]), [], 'every group title has a Korean one');
    assert.match(md, /Integrity: Whole: every entry is chained .* \(9 entries\)/);
    assert.match(md, /Coverage: 1 server\(s\) started behind Vantgate in this period, by version 0\.1\.12, under 1 policy \(abc123abc123\)/);
    assert.match(md, /cannot show: servers and tools that were not behind Vantgate/);
    assert.match(md, /only because learning mode was on: 1/);
    assert.match(md, /less than six months back/);
    assert.match(md, /Tool calls: 5/);
    assert.match(md, /cut out of answers: 2/);
    assert.match(md, /\| ASI01 Agent goal hijack \| 1 \| 0 \| Tools with hidden instructions/);
    assert.match(md, /\| ASI02 Tool misuse \| 1 \| 0 \|/);
    assert.match(md, /\| ASI03 Identity and privilege abuse \| 1 \| 0 \| Calls that carried a decoy key/);
    assert.match(md, /\| ASI04 Supply chain \| 1 \| 1 \| .*Installs of packages that do not exist/);
    assert.match(md, /evil\\\|tool/, 'a name from a server cannot break the table');
    assert.match(complianceReport('', { ok: true, lines: 0 }, 30), /No entries yet/);
    // Something changed the log afterwards.
    writeFileSync(file, readFileSync(file, 'utf8').replace('"wipe"', '"wip3"'));
    assert.match(complianceReport(readAudit(file), verifyAudit(file), 30), /Integrity: \*\*Broken\*\*/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
