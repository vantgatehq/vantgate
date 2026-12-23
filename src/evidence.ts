// `vantgate report`: the audit log as evidence, in Markdown: what was recorded, whether the record is whole, and
// what was stopped, sorted by the OWASP Top 10 for Agentic Applications (2026). By our own reading; not legal advice.

import { nameList, summarize, type Group } from './activity.ts';
import type { AuditCheck } from './audit.ts';

/** [risk, group titles from activity.ts that belong to it]; a group may count for more than one risk. */
const RISKS: [string, RegExp][] = [
  ['ASI01 Agent goal hijack', /hidden instructions|Sending data out|look like an attack/],
  ['ASI02 Tool misuse', /not in your policy|your policy blocks|outside what your policy|change things|Too many calls|would take as an option/],
  ['ASI03 Identity and privilege abuse', /carry a key|decoy key|own files/],
  ['ASI04 Supply chain', /server packages|Malicious|looks like malware|fetch their code|new or changed|copy another|same name|name or version changed|Malware list|Installs (of packages|that could not)/i],
  ['ASI05 Unexpected code execution', /carry a key|would take as an option/],
  ['ASI06 Memory and context poisoning', /Answers with hidden|Notices with hidden/],
  ['ASI08 Cascading failures', /Too many calls|did not answer in time|vantgate stop|over the size limit/],
  ['ASI10 Rogue agents', /own files|decoy key/],
];

/** The group titles of activity.ts in Korean; test/evidence.test.ts fails when one is missing. */
export const TITLES_KO: Record<string, string> = {
  'Calls held because the settings had changed': '설정이 바뀌어 멈춘 호출',
  'Tools your policy asks you about': '정책에서 물어보게 한 도구',
  'Calls you were asked about and did not allow': '물어봤지만 허용하지 않은 호출',
  'Tools that are not in your policy': '정책에 없는 도구',
  'Tools your policy blocks': '정책이 막은 도구',
  'Sending data out after reading content from strangers': '외부 내용을 읽은 뒤의 데이터 전송',
  "Attempts to reach Vantgate's own files": 'Vantgate 자체 파일에 접근하려는 시도',
  'Calls that carried a decoy key from the sandbox': '샌드박스의 미끼 키가 실린 호출',
  'Installs of packages that do not exist or are very new': '존재하지 않거나 아주 새로운 패키지 설치',
  'Installs that run code of the project itself': '프로젝트 자체 코드를 실행하는 설치',
  'Installs that could not be checked': '확인하지 못한 패키지 설치',
  'Arguments that a command line would take as an option': '명령줄이 옵션으로 받아들일 인수',
  'Calls that carry a key, open a key file or hide what they run': '키가 실렸거나, 키 파일을 열거나, 실행 내용을 숨긴 호출',
  'Calls of tools that can change things': '무언가를 바꿀 수 있는 도구 호출',
  'Arguments outside what your policy allows': '정책이 허용한 범위를 벗어난 인수',
  'Too many calls in one minute': '1분 안에 너무 많은 호출',
  'Calls that took too long to check': '확인하는 데 너무 오래 걸린 호출',
  'Tools held back because they are new or changed': '새로 생겼거나 바뀌어서 보류된 도구',
  'Calls to tools with hidden instructions in their description': '설명에 숨은 지시가 있는 도구에 대한 호출',
  'Calls to tools that were held back': '보류된 도구에 대한 호출',
  'Everything, because you used vantgate stop': '전체 (vantgate stop 사용)',
  'Answers the classifier did not judge in time': '판별기가 제때 판단하지 못한 응답',
  'Answers with hidden instructions for the AI': 'AI에게 보내는 숨은 지시가 든 응답',
  'Notices with hidden instructions for the AI': 'AI에게 보내는 숨은 지시가 든 알림',
  "Tools that copy another server's tool": '다른 서버의 도구를 베낀 도구',
  'Tools with the same name on two servers': '두 서버에 같은 이름으로 있는 도구',
  'Tools that are new or changed since you approved them': '승인한 뒤 새로 생겼거나 바뀐 도구',
  'Tools with a broken definition': '정의가 잘못된 도구',
  'Tools with hidden instructions in their description': '설명에 숨은 지시가 있는 도구',
  'Malicious server packages': '악성 서버 패키지',
  'Server code that looks like malware': '악성 코드처럼 보이는 서버 코드',
  'Server packages with known security holes': '알려진 보안 구멍이 있는 서버 패키지',
  'Servers that fetch their code from an address': '인터넷 주소에서 코드를 받아 실행하는 서버',
  'Server packages without a fixed version': '버전을 고정하지 않은 서버 패키지',
  'Server packages released less than 72 hours ago': '공개된 지 72시간이 안 된 서버 패키지',
  'Malware list not reachable': '악성 패키지 목록에 연결할 수 없음',
  'Servers whose name or version changed': '이름이나 버전이 바뀐 서버',
  'Servers whose instructions look like an attack': '안내문이 공격처럼 보이는 서버',
  'Servers asking your client for something not allowed': '허용되지 않은 것을 클라이언트에 요청한 서버',
  'Requests Vantgate does not pass on': 'Vantgate가 전달하지 않는 요청',
  'Calls the server did not answer in time': '서버가 제때 응답하지 않은 호출',
  'Calls stopped because the backup failed': '백업 실패로 멈춘 호출',
  'Messages over the size limit': '크기 제한을 넘은 메시지',
  'Errors inside Vantgate': 'Vantgate 내부 오류',
};
const RISKS_KO: Record<string, string> = {
  'ASI01 Agent goal hijack': 'ASI01 에이전트 목표 탈취',
  'ASI02 Tool misuse': 'ASI02 도구 오용',
  'ASI03 Identity and privilege abuse': 'ASI03 신원과 권한 남용',
  'ASI04 Supply chain': 'ASI04 공급망',
  'ASI05 Unexpected code execution': 'ASI05 예상 밖의 코드 실행',
  'ASI06 Memory and context poisoning': 'ASI06 기억과 맥락 오염',
  'ASI08 Cascading failures': 'ASI08 연쇄 장애',
  'ASI10 Rogue agents': 'ASI10 통제를 벗어난 에이전트',
};

const cell = (s: string) => s.replace(/\|/g, '\\|').replace(/\s+/g, ' ');
const day = (ts: string) => ts.slice(0, 10);

export function complianceReport(log: string, check: AuditCheck, days: number, now = Date.now(), lang: 'en' | 'ko' = 'en'): string {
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
  if (lang === 'ko') {
    const what = (t: string) => TITLES_KO[t] ?? t;
    const recordKo = !first && check.ok
      ? '아직 기록이 없습니다. 클라이언트가 Vantgate를 거쳐 서버를 실행하면 기록이 시작됩니다.'
      : !check.ok
      ? `**깨짐**: ${check.reason ?? 'the hash chain does not hold'}${check.brokenAt ? ` (${check.brokenAt}번째 줄)` : ''}. 깨진 곳 뒤의 기록은 적힌 그대로라고 믿을 수 없습니다.`
      : check.missing
        ? `남아 있는 가장 오래된 파일부터는 온전하지만, 그보다 오래된 파일 ${check.missing}개가 없습니다.`
        : `온전함: 모든 기록이 앞 기록의 해시로 이어져 있습니다 (${check.lines}건).`;
    const ko = [
      `# Vantgate 보고서, ${day(new Date(since).toISOString())} ~ ${day(new Date(now).toISOString())}`,
      '',
      'Vantgate가 판단한 모든 MCP 메시지를 남긴 감사 로그에서 만든 보고서입니다. [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/top-10-for-agentic-applications-2026/)와의 대응은 저희가 읽고 맞춘 것이며 OWASP의 검토를 받지 않았습니다. 법률 자문이 아닙니다.',
      '',
      '## 기록',
      '',
      `- 무결성: ${recordKo}`,
      `- 가장 오래된 기록: ${first ? day(first) : '없음'}${first ? (Date.parse(first) <= now - 183 * 864e5 ? ' (6개월 이상 전)' : ' (6개월 미만)') : ''}. EU AI Act는 고위험 AI 시스템의 배포자에게 자동 로그를 6개월 이상 보관하라고 요구합니다 (제26조 6항). 귀사에 해당하는지는 직접 판단해야 합니다. 국내 기준과의 대응은 COMPLIANCE-KR.md를 보십시오.`,
      '- 각 기록에는 시각, 이벤트, 도구, 결정, 이유가 들어 있습니다. 인수 값과 비밀 값은 기록하지 않습니다.',
      `- 범위: 이 기간에 Vantgate 뒤에서 시작된 서버 ${names('server').length}개${names('version').length ? `, 버전 ${names('version').join(', ')}` : ''}${names('policy').length ? `, 정책 ${names('policy').length}개 (${names('policy').join(', ')})` : ''}. 0.1.12 이전의 기록에는 버전과 정책이 없습니다.`,
      '- 이 기록으로 알 수 없는 것: Vantgate 뒤에 두지 않은 서버와 도구, AI 클라이언트가 MCP 없이 한 일, 그리고 사용자가 누구였는지. 한 컴퓨터의 한 사용자 계정의 로그이며, 확인된 신원의 로그가 아닙니다. 해시 사슬이 온전하다는 것은 남은 기록이 바뀌지 않았다는 뜻이지, 모든 것을 기록했다는 뜻이 아닙니다.',
      '',
      '## 이 기간',
      '',
      `- 도구 호출: ${a.calls}`,
      `- 학습 모드라서 허용된 호출: ${learned}`,
      `- 사용자에게 물은 것: 허용 ${a.asked.allowed}, 거절 ${a.asked.denied}, 물을 수 없어 차단 ${a.asked.notPossible}`,
      `- 응답에서 지운 비밀 값과 개인정보: ${a.masked}`,
      `- 정책에 따라 AI에게 보이지 않게 한 도구: ${a.hidden}`,
      `- 차단: ${n(a.groups.filter((g) => g.stopped))}, 경고만: ${n(a.groups.filter((g) => !g.stopped))}`,
      '',
      '## 위험별',
      '',
      '| 위험 | 차단 | 경고 | 내용 |',
      '|---|---|---|---|',
    ];
    for (const [risk, words] of RISKS) {
      const own = a.groups.filter((g) => words.test(g.what));
      ko.push(`| ${RISKS_KO[risk] ?? risk} | ${n(own.filter((g) => g.stopped))} | ${n(own.filter((g) => !g.stopped))} | ${cell([...new Set(own.map((g) => what(g.what)))].join('; ') || '-')} |`);
    }
    ko.push('', 'ASI07(에이전트 사이의 통신)과 ASI09(사람의 신뢰)는 로그로 측정하지 않습니다.');
    if (a.groups.length) {
      ko.push('', '## 차단하거나 경고한 것 전체', '', '| 내용 | 횟수 | 마지막 | 도구 또는 패키지 | 차단 |', '|---|---|---|---|---|');
      for (const g of a.groups) ko.push(`| ${cell(what(g.what))} | ${g.count} | ${day(g.last)} | ${cell(nameList(g.names) || '-')} | ${g.stopped ? '예' : '아니오, 경고'} |`);
    }
    return ko.join('\n') + '\n';
  }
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
