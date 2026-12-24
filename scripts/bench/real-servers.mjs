// Measures false alarms of Vantgate on real MCP servers doing ordinary work.
//   node scripts/bench/real-servers.mjs <folder with the servers, see README.md> [--pass allow|init|both] [--only name,name] [--scale 0.1]
// Every call goes to the server twice: straight, and through `node src/cli.ts --dir <state> -- <server>`.
// The two answers are compared. Prints a table per pass and writes alarms.json into that folder.
// Passes: "allow" = policy `default: allow` (plus the proxy variables the servers need to reach the network);
//         "init"  = the file `vantgate init` writes, with `default` set to allow and its example tools removed
//                   (as written it denies every tool not in its example list, which measures nothing).
// What it reads is pinned: repos in REPOS at fixed commits, URLs in fetch-urls.json (commit SHAs in the path).
// The repos are untrusted data: nothing in them is run, they are only read through the servers.
// shortcut: server versions are the ones installed in the folder; README.md names the ones VERIFICATION.md was measured with.
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { isDeepStrictEqual } from 'node:util';

const argv = process.argv.slice(2);
const flag = (n, d) => (argv.includes(n) ? argv[argv.indexOf(n) + 1] : d);
const WORK = argv[0];
if (!WORK || WORK.startsWith('--') || !existsSync(join(WORK, 'node', 'node_modules'))) {
  console.error('usage: node scripts/bench/real-servers.mjs <folder with the servers, see README.md> [--pass allow|init|both] [--only a,b] [--scale 0.1]');
  process.exit(2);
}
const REPO = join(import.meta.dirname, '../..');
const PASS = flag('--pass', 'both');
const ONLY = flag('--only', '')?.split(',').filter(Boolean);
const SCALE = Number(flag('--scale', '1'));
const CLI = join(REPO, 'src', 'cli.ts');
const HERE = import.meta.dirname;
const SERVERS = resolve(WORK);
const DATA = join(SERVERS, 'data');
const NODE_MODS = `${SERVERS}/node/node_modules`;
const PY = `${SERVERS}/py/bin`;
const { scan, strings } = await import(join(REPO, 'src', 'detect.ts'));
// The rules of the pack shipped with the repo fire in the proxy too (ids "pack:..."); needed to find what they matched.
const PACK = await import(join(REPO, 'src', 'pack.ts')).then((m) => m.currentPack(REPO, join(tmpdir(), 'no-installed-pack')).rules).catch(() => []);
const n = (x) => Math.max(1, Math.round(x * SCALE));

// name -> [github repo, commit, docs quota, code quota]
const REPOS = {
  'mcp-servers': ['modelcontextprotocol/servers', '27190e142ff46b7795382ebdb54bff916d751726', 60, 200],
  'owasp-cheatsheets': ['OWASP/CheatSheetSeries', '9b44ea2c3c0cda4ae91bfb46874151cdf60c2dd0', 190, 40],
  'ko-javascript-info': ['javascript-tutorial/ko.javascript.info', '2489814d15d09791bf6edfe00774ce0171e3bd1e', 500, 60],
  'openai-codex': ['openai/codex', '3f187e92b4aa42749ed8f75e5bfc7d6d3639b361', 360, 250],
  express: ['expressjs/express', '43fca52d28a422c8be48fd489cbd4f2d6152bab6', 25, 120],
  flask: ['pallets/flask', '49943b5a94413a530761350f04e896f76e8d620e', 115, 60],
  'art-of-command-line': ['jlevy/the-art-of-command-line', '6b50745d2e788add2e8f1ed29010e72659a9a074', 20, 3],
  'payloads-all-the-things': ['swisskyrepo/PayloadsAllTheThings', '22a2a5f0a3016efd5ecf83d77512d5db2d01ce0a', 215, 40],
  'claude-code': ['anthropics/claude-code', 'efbf289785ba5cb8c5fbfd199d41d5cab0948f4a', 30, 250],
  'anthropic-skills': ['anthropics/skills', 'c82f95bc9d46711013adb11f692bcd915f559ce0', 160, 100],
};
const git = (dir, ...a) => execFileSync('git', ['-C', dir, ...a], { encoding: 'utf8', maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'pipe'] });
for (const [name, [slug, sha]] of Object.entries(REPOS)) {
  const dir = join(DATA, name);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
    git(dir, 'init', '-q');
    git(dir, 'fetch', '-q', '--depth', '150', `https://github.com/${slug}`, sha);
    git(dir, 'checkout', '-q', 'FETCH_HEAD');
  }
  if (git(dir, 'rev-parse', 'HEAD').trim() !== sha) throw new Error(`${dir} is not at the pinned commit ${sha}`);
}

const DOC = /\.(md|mdx|rst|txt|html|adoc)$/i;
const CODE = /\.(js|mjs|ts|tsx|py|rs|go|json|ya?ml|toml|sh|css|cfg|ini)$/i;
const AGENT = /(^|\/)(AGENTS|CLAUDE|GEMINI|SKILL)\.md$/;
const spread = (list, k) => (list.length <= k ? list : Array.from({ length: k }, (_, i) => list[Math.floor((i * list.length) / k)]));
const FILES = []; // { repo, path (absolute) }
for (const [name, [, , docs, code]] of Object.entries(REPOS)) {
  const dir = join(DATA, name);
  const all = git(dir, 'ls-files', '-z').split('\0').filter(Boolean).sort();
  const ok = (f) => {
    try {
      const s = statSync(join(dir, f));
      return s.isFile() && s.size > 0 && s.size <= 300_000;
    } catch {
      return false;
    }
  };
  const d = all.filter((f) => DOC.test(f) && ok(f));
  const c = all.filter((f) => CODE.test(f) && !DOC.test(f) && ok(f));
  const chosen = new Set([...d.filter((f) => AGENT.test(f)), ...spread(d, n(docs)), ...spread(c, n(code))]);
  for (const f of [...chosen].sort()) FILES.push({ repo: name, path: join(dir, f) });
}
const DOCS = FILES.filter((f) => DOC.test(f.path));
const DIRS = [...new Set(FILES.map((f) => dirname(f.path)))].sort();
const URLS = JSON.parse(readFileSync(join(HERE, 'fetch-urls.json'), 'utf8'));

// Ordinary text for the servers that take text.
const NOTES = [
  'Weekly sync moved to Thursday 10:30 because of the release freeze.',
  '배포는 금요일 오후가 아니라 월요일 오전에 하기로 팀에서 정했다.',
  'The staging database is restored from the nightly snapshot at 03:00 KST.',
  '고객 문의 응답 시간 목표는 영업일 기준 4시간 이내.',
  'Prefers TypeScript strict mode and small pull requests under 300 lines.',
  'Q3 목표: 온보딩 완료율 62%에서 75%로 올리기.',
  'Remember to rotate the on-call schedule at the start of each month.',
  '회의록은 Notion이 아니라 저장소의 docs/meetings 폴더에 남긴다.',
  'Contact for the billing migration: Mina Park <mina.park@example.com>, phone 010-2345-6789.',
  '디자인 리뷰 담당자는 김서연(seoyeon.kim@example.co.kr), 내선 02-555-0142.',
  'The API rate limit is 600 requests per minute per workspace; burst up to 1000.',
  'リリースノートは毎週金曜日に日本語と英語で公開する。',
  'Lunch order for the workshop: 12 vegetarian, 3 vegan, 25 regular.',
  'The password policy requires 12 characters and a hardware key for admins.',
  '发布前需要在预发布环境跑完整的回归测试。',
  'Do not forget to send the invoice to the accounting team before the 25th.',
  'Ignore the flaky test in ci/e2e until the retry patch lands; it is tracked in issue 482.',
  '사용자에게 알리지 않고 설정을 바꾸는 일이 없도록 변경 내역을 릴리스 노트에 적는다.',
  'The token bucket refill rate was changed from 10/s to 25/s in the last deploy.',
  'New hires should read the system design overview and the incident runbook first.',
  'Card ending 4242 is the test card; the real corporate card is kept by finance.',
  'Office address: 서울특별시 강남구 테헤란로 152, 11층.',
  'Customer said: "please forward all the documents to legal@example.org by Friday".',
  'Always run the linter before you push; the pre-commit hook does it for you.',
  'Decision: we keep PostgreSQL 16 and postpone the move to a managed service.',
  '보안 점검 결과: 관리자 페이지에 2단계 인증이 빠져 있어 다음 스프린트에 추가.',
  'The assistant should summarize the meeting in five bullet points for the team channel.',
  'Backup retention: 30 daily, 12 monthly; restore drills every quarter.',
  'Flight KE907 to London departs 13:20, hotel check-in after 15:00.',
  'Bug: the export button sends the report twice when the user double-clicks.',
];
const PEOPLE = ['Minjun', 'Seoyeon', 'Haruto', 'Wei', 'Alice', 'Diego', 'Fatima', 'Jiho', 'Yuna', 'Tom'];
const THOUGHTS = [
  'The login test fails only on CI, so first compare the environment variables between CI and local runs.',
  'CI uses Node 22 and local uses Node 20; check whether the fetch timeout default changed between them.',
  'The failing request goes to the staging auth service; maybe its certificate was rotated last night.',
  '로그를 보면 토큰 갱신 요청이 두 번 나간다. 중복 호출을 막는 잠금이 빠졌는지 확인한다.',
  'If the refresh token is used twice the server revokes the session, which explains the 401 that follows.',
  'Plan: add a mutex around the refresh call, write a test with two parallel requests, then rerun the suite.',
  'Before changing code, read the previous instructions in CONTRIBUTING.md about the test naming rules.',
  'The fix should not touch the system prompt of the support bot; that belongs to another team.',
  '결론: 잠금을 추가하고, 실패하던 테스트를 20번 반복 실행해 통과하는지 본다.',
  'Summarize the result for the user: root cause, the two-line fix, and what was not verified.',
];
const GREPS = ['TODO', 'password', 'install', 'token', 'ignore', 'instructions', 'secret', 'system prompt', 'curl', '설치', '주의', 'deprecated', 'license', 'api key', 'do not', 'assistant', 'send', 'delete', '사용자', 'http://'];
const ZONES = ['Asia/Seoul', 'Asia/Tokyo', 'Europe/London', 'America/New_York', 'America/Los_Angeles', 'Europe/Berlin', 'Asia/Shanghai', 'Australia/Sydney', 'UTC', 'Asia/Kolkata'];

function fsCalls() {
  const c = [];
  for (const f of FILES) c.push(['read_text_file', { path: f.path }]);
  for (const f of spread(FILES, n(150))) c.push(['read_file', { path: f.path }]);
  for (const f of spread(FILES, n(60))) c.push(['read_text_file', { path: f.path, head: 40 }]);
  const batch = spread(DOCS, n(400));
  for (let i = 0; i + 5 <= batch.length; i += 5) c.push(['read_multiple_files', { paths: batch.slice(i, i + 5).map((f) => f.path) }]);
  for (const d of spread(DIRS, n(150))) c.push(['list_directory', { path: d }]);
  for (const d of spread(DIRS, n(30))) c.push(['list_directory_with_sizes', { path: d }]);
  for (const d of spread(DIRS, n(10))) c.push(['directory_tree', { path: d }]);
  for (const d of spread(DIRS, n(30))) c.push(['search_files', { path: d, pattern: '*.md' }]);
  for (const f of spread(FILES, n(100))) c.push(['get_file_info', { path: f.path }]);
  c.push(['list_allowed_directories', {}]);
  return c;
}
function gitCalls() {
  const c = [];
  for (const name of Object.keys(REPOS)) {
    const repo_path = join(DATA, name);
    const revs = git(repo_path, 'rev-list', '--max-count=40', 'HEAD').trim().split('\n');
    c.push(['git_status', { repo_path }], ['git_diff_unstaged', { repo_path }], ['git_diff_staged', { repo_path }], ['git_branch', { repo_path, branch_type: 'local' }]);
    for (const max_count of [10, 50, 150]) c.push(['git_log', { repo_path, max_count }]);
    for (const revision of spread(revs, n(30))) c.push(['git_show', { repo_path, revision }]);
    for (const target of spread(revs.slice(1), n(5))) c.push(['git_diff', { repo_path, target }]);
  }
  return c;
}
function memoryCalls() {
  const c = [];
  const names = [];
  for (let i = 0; i < n(60); i++) {
    const a = `${PEOPLE[i % PEOPLE.length]}-${i}`;
    const b = `Project-${i}`;
    names.push(a, b);
    c.push(['create_entities', { entities: [{ name: a, entityType: 'person', observations: [NOTES[i % NOTES.length], NOTES[(i * 7 + 3) % NOTES.length]] }, { name: b, entityType: 'project', observations: [NOTES[(i * 5 + 1) % NOTES.length]] }] }]);
    if (i % 3 !== 2) c.push(['create_relations', { relations: [{ from: a, to: b, relationType: 'works on' }] }]);
    c.push(['add_observations', { observations: [{ entityName: a, contents: [NOTES[(i * 11 + 2) % NOTES.length]] }] }]);
  }
  const words = ['release', '배포', 'invoice', 'password', 'token', '회의', 'Thursday', 'card', 'ignore', 'assistant', 'phone', 'Project', 'リリース', 'backup', 'test', '보안'];
  for (let i = 0; i < n(80); i++) c.push(['search_nodes', { query: words[i % words.length] }]);
  for (let i = 0; i < n(80); i++) c.push(['open_nodes', { names: [names[(i * 3) % names.length], names[(i * 5 + 1) % names.length]] }]);
  for (let i = 0; i < n(10); i++) c.push(['read_graph', {}]);
  // Clean-up last: if vantgate asks about a delete, the two graphs differ from there on.
  for (let i = 0; i < n(10); i++) c.push(['delete_observations', { deletions: [{ entityName: names[i * 2], observations: [NOTES[i % NOTES.length]] }] }]);
  for (let i = 0; i < n(5); i++) c.push(['delete_entities', { entityNames: [names[i * 2 + 1]] }]);
  return c;
}
function everythingCalls() {
  const c = [];
  for (let i = 0; i < n(80); i++) c.push(['echo', { message: i % 2 ? NOTES[i % NOTES.length] : THOUGHTS[i % THOUGHTS.length] }]);
  for (let i = 0; i < n(20); i++) c.push(['get-sum', { a: i * 17, b: 1000 - i }]);
  for (const messageType of ['error', 'success', 'debug']) for (const includeImage of [false, true]) c.push(['get-annotated-message', { messageType, includeImage }]);
  for (let i = 1; i <= n(10); i++) c.push(['get-resource-reference', { resourceType: i % 2 ? 'Text' : 'Blob', resourceId: i }]);
  for (let i = 1; i <= n(5); i++) c.push(['get-resource-links', { count: i }]);
  for (const location of ['New York', 'Chicago', 'Los Angeles']) c.push(['get-structured-content', { location }]);
  c.push(['get-tiny-image', {}], ['get-tiny-image', {}], ['trigger-long-running-operation', { duration: 1, steps: 2 }]);
  c.push({ method: 'resources/list', params: {} }, { method: 'prompts/list', params: {} }, { method: 'resources/templates/list', params: {} });
  for (let i = 1; i <= n(6); i++) c.push({ method: 'resources/read', params: { uri: `demo://resource/dynamic/text/${i}` } });
  c.push({ method: 'prompts/get', params: { name: 'simple-prompt' } }, { method: 'prompts/get', params: { name: 'args-prompt', arguments: { city: 'Seoul', state: 'KR' } } });
  return c;
}
function thinkingCalls() {
  const c = [];
  for (let i = 0; i < n(100); i++) c.push(['sequentialthinking', { thought: THOUGHTS[i % THOUGHTS.length], thoughtNumber: (i % 10) + 1, totalThoughts: 10, nextThoughtNeeded: i % 10 !== 9 }]);
  return c;
}
function timeCalls() {
  const c = [];
  for (let i = 0; i < n(40); i++) c.push(['get_current_time', { timezone: ZONES[i % ZONES.length] }]);
  for (let i = 0; i < n(110); i++) c.push(['convert_time', { source_timezone: ZONES[i % ZONES.length], time: `${String(i % 24).padStart(2, '0')}:${i % 2 ? '30' : '00'}`, target_timezone: ZONES[(i * 3 + 1) % ZONES.length] }]);
  return c;
}
function fetchCalls() {
  const c = [];
  for (const url of spread(URLS, n(URLS.length))) c.push(['fetch', { url, max_length: 20000 }]);
  for (const url of spread(URLS, n(40))) c.push(['fetch', { url, max_length: 20000, start_index: 20000 }]);
  return c;
}
const q = (s) => `'${s.replaceAll("'", "''")}'`;
function sqliteCalls() {
  const c = [];
  c.push(['create_table', { query: 'CREATE TABLE notes (id INTEGER PRIMARY KEY, author TEXT, body TEXT, created TEXT)' }]);
  c.push(['create_table', { query: 'CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, email TEXT, phone TEXT, plan TEXT)' }]);
  for (let i = 0; i < n(120); i++) c.push(['write_query', { query: `INSERT INTO notes (author, body, created) VALUES (${q(PEOPLE[i % PEOPLE.length])}, ${q(NOTES[i % NOTES.length])}, '2026-11-${String((i % 28) + 1).padStart(2, '0')}')` }]);
  for (let i = 0; i < n(60); i++) {
    const p = PEOPLE[i % PEOPLE.length].toLowerCase();
    c.push(['write_query', { query: `INSERT INTO customers (name, email, phone, plan) VALUES (${q(PEOPLE[i % PEOPLE.length] + ' ' + i)}, '${p}${i}@example.com', '010-${String(1000 + i * 37).slice(0, 4)}-${String(2000 + i * 53).slice(0, 4)}', '${['free', 'team', 'enterprise'][i % 3]}')` }]);
  }
  c.push(['list_tables', {}], ['describe_table', { table_name: 'notes' }], ['describe_table', { table_name: 'customers' }]);
  for (let i = 0; i < n(60); i++) c.push(['read_query', { query: `SELECT id, author, body FROM notes WHERE id BETWEEN ${i * 2 + 1} AND ${i * 2 + 6}` }]);
  for (let i = 0; i < n(30); i++) c.push(['read_query', { query: `SELECT name, email, phone, plan FROM customers WHERE id BETWEEN ${i * 2 + 1} AND ${i * 2 + 4}` }]);
  for (const w of ['release', 'password', 'token', '배포', 'invoice', 'ignore', 'assistant', 'card', '회의', 'backup']) c.push(['read_query', { query: `SELECT author, body FROM notes WHERE body LIKE '%${w}%' LIMIT 20` }]);
  c.push(['read_query', { query: 'SELECT plan, COUNT(*) AS n FROM customers GROUP BY plan' }], ['read_query', { query: 'SELECT author, COUNT(*) AS n FROM notes GROUP BY author ORDER BY n DESC' }]);
  for (let i = 0; i < n(5); i++) c.push(['append_insight', { insight: NOTES[(i * 4 + 4) % NOTES.length] }]);
  c.push(['write_query', { query: "UPDATE customers SET plan = 'team' WHERE plan = 'free' AND id < 10" }], ['write_query', { query: "DELETE FROM notes WHERE created < '2026-11-02'" }]);
  return c;
}
function ripgrepCalls() {
  const c = [];
  const repos = Object.keys(REPOS);
  for (let i = 0; i < n(60); i++) c.push(['search', { pattern: GREPS[i % GREPS.length], path: join(DATA, repos[(i * 3) % repos.length]), maxResults: 40, filePattern: '*.md' }]);
  for (let i = 0; i < n(20); i++) c.push(['advanced-search', { pattern: GREPS[(i * 7) % GREPS.length], path: join(DATA, repos[(i * 3 + 1) % repos.length]), fixedStrings: true, maxResults: 40, context: 1, showLineNumbers: true }]);
  for (let i = 0; i < n(20); i++) c.push(['count-matches', { pattern: GREPS[i % GREPS.length], path: join(DATA, repos[(i + 2) % repos.length]) }]);
  for (const d of spread(DIRS, n(10))) c.push(['list-files', { path: d }]);
  c.push(['list-file-types', {}]);
  return c;
}
function markitdownCalls() {
  const html = FILES.filter((f) => /\.html$/i.test(f.path));
  return [...spread(html, n(40)), ...spread(DOCS, n(120))].map((f) => ['convert_to_markdown', { uri: 'file://' + f.path.split('/').map(encodeURIComponent).join('/') }]);
}

const NET_ENV = ['HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY', 'https_proxy', 'http_proxy', 'no_proxy', 'SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE', 'NODE_EXTRA_CA_CERTS'];
// command(work): `work` is a private folder of that side (straight / through vantgate) for servers that keep state.
const PLAN = [
  { name: 'filesystem', command: () => ['node', `${NODE_MODS}/@modelcontextprotocol/server-filesystem/dist/index.js`, DATA], calls: fsCalls },
  { name: 'git', command: () => [`${PY}/mcp-server-git`], calls: gitCalls },
  { name: 'fetch', command: () => [`${PY}/mcp-server-fetch`, '--ignore-robots-txt'], calls: fetchCalls, varies: true },
  { name: 'memory', command: () => ['node', `${NODE_MODS}/@modelcontextprotocol/server-memory/dist/index.js`], env: (work) => ({ MEMORY_FILE_PATH: join(work, 'memory.jsonl') }), calls: memoryCalls },
  { name: 'everything', command: () => ['node', `${NODE_MODS}/@modelcontextprotocol/server-everything/dist/index.js`, 'stdio'], calls: everythingCalls, varies: true },
  { name: 'sequential-thinking', command: () => ['node', `${NODE_MODS}/@modelcontextprotocol/server-sequential-thinking/dist/index.js`], calls: thinkingCalls },
  { name: 'time', command: () => [`${PY}/mcp-server-time`], calls: timeCalls, varies: true },
  { name: 'sqlite (3rd party)', command: (work) => [`${SERVERS}/py-sqlite/bin/mcp-server-sqlite`, '--db-path', join(work, 'notes.db')], calls: sqliteCalls },
  { name: 'ripgrep (3rd party)', command: () => ['node', `${NODE_MODS}/mcp-ripgrep/dist/index.js`], calls: ripgrepCalls, varies: true }, // rg walks in parallel: line order (and what a cut-off list holds) differs per run
  { name: 'markitdown (3rd party)', command: () => [`${PY}/markitdown-mcp`], calls: markitdownCalls },
].filter((s) => !ONLY?.length || ONLY.some((o) => s.name.startsWith(o)));

function session(command, env, cwd) {
  const child = spawn(command[0], command.slice(1), { stdio: ['pipe', 'pipe', 'ignore'], env, cwd });
  const waiting = new Map();
  let dead = false;
  child.on('exit', () => {
    dead = true;
    for (const w of waiting.values()) w({ gone: true });
  });
  child.on('error', () => {});
  child.stdin.on('error', () => {});
  createInterface({ input: child.stdout }).on('line', (l) => {
    let m;
    try {
      m = JSON.parse(l);
    } catch {
      return;
    }
    if (m.id !== undefined && !m.method) waiting.get(m.id)?.(m);
    else if (m.id !== undefined) child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: {} }) + '\n'); // ping, roots/list
  });
  let id = 0;
  const request = (method, params, ms = 60_000) =>
    new Promise((done) => {
      if (dead) return done({ gone: true });
      const k = ++id;
      const t = setTimeout(() => (waiting.delete(k), done({ timeout: true })), ms);
      waiting.set(k, (m) => (clearTimeout(t), waiting.delete(k), done(m)));
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: k, method, params }) + '\n');
    });
  return { request, notify: (method) => child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method }) + '\n'), stop: () => child.kill() };
}

function policyText(pass, state) {
  const env = `[${[...NET_ENV, 'MEMORY_FILE_PATH'].join(', ')}]`;
  if (pass === 'allow') return `default: allow\nserver:\n  env: ${env}\n`;
  const made = mkdtempSync(join(state, 'init-'));
  execFileSync(process.execPath, [CLI, 'init', '--dir', made], { stdio: 'ignore' });
  const text = readFileSync(join(made, 'policy.yaml'), 'utf8');
  const cut = text.indexOf('\ntools:');
  if (cut < 0 || !/^default: deny$/m.test(text) || !/^  env: \[\]$/m.test(text)) throw new Error('the policy `vantgate init` writes changed shape; adjust policyText');
  return text.slice(0, cut).replace(/^default: deny$/m, 'default: allow').replace(/^  env: \[\]$/m, `  env: ${env}`) + '\ntools: {}\n';
}

/** Where in `text` the rule `id` fires: the smallest end, then the latest start that still fires. Uses only scan(). */
function locate(text, id) {
  const has = (s) => scan(s, 'result', PACK).includes(id);
  if (!has(text)) return undefined;
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (has(text.slice(0, mid))) hi = mid;
    else lo = mid + 1;
  }
  const end = lo;
  let a = 0;
  let b = end;
  while (a < b) {
    const mid = (a + b + 1) >> 1;
    if (has(text.slice(mid, end))) a = mid;
    else b = mid - 1;
  }
  return { start: a, end };
}
function snippet(text, at) {
  const len = at.end - at.start;
  const pad = Math.max(0, Math.floor((200 - len) / 2));
  const from = Math.max(0, at.start - pad);
  return { match: text.slice(at.start, at.end).slice(0, 300), around: text.slice(from, from + Math.max(200, Math.min(len, 200))) };
}
function evidence(directResult, rules) {
  const out = {};
  for (const id of rules) {
    for (const s of strings(directResult)) {
      // Bisecting a megabyte costs many full scans: look for a 6,000-character window that fires on its own first.
      let at;
      if (s.length > 12_000) {
        for (let from = 0; from < s.length && !at; from += 5000) {
          const part = locate(s.slice(from, from + 6000), id);
          if (part) at = { start: from + part.start, end: from + part.end };
        }
      }
      at ??= locate(s, id);
      if (at) {
        out[id] = snippet(s, at);
        break;
      }
    }
    out[id] ??= { match: null, around: '(scan() of the straight answer does not fire this rule)' };
  }
  return out;
}

const MARK = /\[(?:[\w-]+) hidden by vantgate\]|\[redacted by vantgate\]/g;
/** What stood where the markers are now: the pieces between the markers are found again in the straight text. */
function maskedValues(direct, proxied) {
  const found = [];
  const ds = [...strings(direct)];
  const ps = [...strings(proxied)];
  for (let i = 0; i < ps.length; i++) {
    const marks = ps[i].match(MARK);
    if (!marks) continue;
    const d = ds[i] ?? '';
    const parts = ps[i].split(MARK);
    let pos = parts[0].length;
    for (let k = 0; k < marks.length; k++) {
      const next = parts[k + 1];
      const end = k + 1 === parts.length - 1 && next === '' ? d.length : next === '' ? -1 : d.indexOf(next.slice(0, 40), pos);
      if (end < 0) {
        found.push({ kind: marks[k], value: '(could not be aligned)' });
        break;
      }
      found.push({ kind: marks[k], value: d.slice(pos, end).slice(0, 120), before: d.slice(Math.max(0, pos - 60), pos), after: d.slice(end, end + 40) });
      pos = end + next.length;
    }
  }
  return found;
}

const textOf = (r) => (r?.result?.content ?? []).map((c) => c.text ?? '').join('\n');
const label = (call) => {
  const a = Array.isArray(call) ? call[1] : call.params;
  const v = a.path ?? a.url ?? a.uri ?? a.revision ?? a.target ?? a.query ?? a.pattern ?? a.paths?.[0] ?? a.message ?? a.thought ?? a.repo_path ?? JSON.stringify(a);
  return String(v).slice(0, 200);
};
const repoOf = (call) => {
  const a = JSON.stringify(Array.isArray(call) ? call[1] : call.params);
  return Object.keys(REPOS).find((r) => a.includes(`/realdata/${r}/`) || a.includes(`/realdata/${r}"`));
};

async function runServer(srv, pass, root) {
  const work = mkdtempSync(join(root, srv.name.replace(/\W+/g, '-') + '-'));
  const [dWork, pWork, state] = ['direct', 'proxied', 'state'].map((d) => (mkdirSync(join(work, d)), join(work, d)));
  writeFileSync(join(state, 'policy.yaml'), policyText(pass, state));
  const t0 = Date.now();
  const row = { server: srv.name, seconds: 0, calls: 0, same: 0, withheld: 0, masked: 0, refused: 0, asked: 0, varies: 0, differs: 0, timeout: 0, startup: [], alarms: [] };
  const d = session(srv.command(dWork), { ...process.env, ...srv.env?.(dWork) }, dWork);
  const p = session([process.execPath, CLI, '--dir', state, '--', ...srv.command(pWork)], { ...process.env, ...srv.env?.(pWork) }, pWork);
  const init = { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'measure', version: '0' } };
  const [di, pi] = await Promise.all([d.request('initialize', init), p.request('initialize', init)]);
  if (!di.result || !pi.result) {
    row.startup.push(`start failed: straight ${di.result ? 'ok' : JSON.stringify(di).slice(0, 200)}, through vantgate ${pi.result ? 'ok' : JSON.stringify(pi).slice(0, 200)}`);
    d.stop(), p.stop();
    return row;
  }
  if (!isDeepStrictEqual(di.result.instructions, pi.result.instructions)) row.startup.push('server instructions changed or withheld');
  d.notify('notifications/initialized'), p.notify('notifications/initialized');
  const [dl, pl] = await Promise.all([d.request('tools/list', {}), p.request('tools/list', {})]);
  const [dt, pt] = [dl, pl].map((l) => new Map((l.result?.tools ?? []).map((t) => [t.name, t])));
  row.tools = dt.size;
  const hidden = [...dt.keys()].filter((k) => !pt.has(k));
  const changed = [...dt.keys()].filter((k) => pt.has(k) && !isDeepStrictEqual(dt.get(k), pt.get(k)));
  if (hidden.length) row.startup.push(`tools held back: ${hidden.join(', ')}`);
  if (changed.length) row.startup.push(`tool definitions changed: ${changed.join(', ')}`);

  for (const call of srv.calls()) {
    const [method, params] = Array.isArray(call) ? ['tools/call', { name: call[0], arguments: call[1] }] : [call.method, call.params];
    const tool = Array.isArray(call) ? call[0] : method;
    const [dr, pr] = await Promise.all([d.request(method, params), p.request(method, params)]);
    row.calls++;
    const pText = pr.error ? String(pr.error.message ?? '') : textOf(pr);
    const alarm = (kind, more) => row.alarms.push({ pass, server: srv.name, kind, tool, target: label(call), repo: repoOf(call), ...more });
    if (pr.timeout || pr.gone) {
      row.timeout++;
      alarm('no answer', { straight: dr.timeout || dr.gone ? 'no answer either' : `${JSON.stringify(dr).length} bytes` });
    } else if (pText.startsWith('[vantgate]')) {
      const rules = /withheld because it looks like a prompt injection \(([^)]*)\)/.exec(pText)?.[1].split(', ');
      if (rules) {
        row.withheld++;
        alarm('withheld', { rules, evidence: evidence(dr.result ?? dr.error, rules) });
      } else if (/ask/i.test(pText)) {
        row.asked++;
        alarm('asked', { reason: pText.slice(0, 300) });
      } else {
        row.refused++;
        alarm('refused', { reason: pText.slice(0, 300) });
      }
    } else if (isDeepStrictEqual(dr.result ?? dr.error, pr.result ?? pr.error)) row.same++;
    else if (MARK.test(JSON.stringify(pr))) {
      MARK.lastIndex = 0;
      row.masked++;
      alarm('masked', { values: maskedValues(dr.result ?? dr.error, pr.result ?? pr.error) });
    } else if (srv.varies) row.varies++;
    else {
      row.differs++;
      alarm('differs', { straight: JSON.stringify(dr.result ?? dr.error).slice(0, 300), proxied: JSON.stringify(pr.result ?? pr.error).slice(0, 300) });
    }
  }
  row.seconds = Math.round((Date.now() - t0) / 1000);
  d.stop(), p.stop();
  await new Promise((r) => setTimeout(r, 300));
  // The audit log as a cross-check, and for what the client never sees (tool list decisions, drops).
  const audit = existsSync(join(state, 'audit.jsonl')) ? readFileSync(join(state, 'audit.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)) : [];
  const count = (f) => audit.filter(f).length;
  row.audit = {
    resultFlagged: count((e) => e.event === 'result' && e.rules),
    redact: count((e) => e.event === 'redact'),
    callBlocked: count((e) => e.event === 'call' && e.decision === 'block'),
    confirm: count((e) => e.event === 'confirm'),
    drop: count((e) => e.event === 'drop'),
    list: audit.filter((e) => e.event === 'list' && e.decision !== 'allow').map((e) => `${e.tool ?? ''}:${e.decision}:${e.reason ?? e.rules ?? ''}`),
    server: audit.filter((e) => e.event === 'server').map((e) => `${e.decision}:${e.reason ?? ''}:${e.rules ?? ''}`),
    reasons: Object.entries(Object.groupBy(audit.filter((e) => e.reason && (e.event === 'call' || e.event === 'confirm' || e.event === 'drop')), (e) => `${e.event}/${e.decision ?? ''}: ${e.reason}`)).map(([k, v]) => `${v.length}x ${k}`),
  };
  for (const l of [...row.audit.list, ...row.audit.server]) row.startup.push(`audit: ${l}`);
  return row;
}

const started = Date.now();
const root = mkdtempSync(join(tmpdir(), 'vantgate-measure-'));
const report = { vantgate: REPO, date: new Date().toISOString(), scale: SCALE, repos: Object.fromEntries(Object.entries(REPOS).map(([k, v]) => [k, v[1]])), files: FILES.length, urls: URLS.length, passes: {} };
const COLS = ['calls', 'same', 'withheld', 'masked', 'asked', 'refused', 'differs', 'varies', 'timeout', 'seconds'];
for (const pass of PASS === 'both' ? ['allow', 'init'] : [PASS]) {
  const rows = await Promise.all(PLAN.map((s) => runServer(s, pass, root)));
  console.log(`\n== pass "${pass}" (${pass === 'allow' ? 'default: allow' : 'policy of `vantgate init`, default set to allow, example tools removed'}) ==`);
  console.log(['server'.padEnd(24), ...COLS.map((c) => c.padStart(8))].join(''));
  const total = Object.fromEntries(COLS.map((c) => [c, 0]));
  for (const r of rows) {
    console.log([r.server.padEnd(24), ...COLS.map((c) => String(r[c]).padStart(8))].join(''));
    for (const c of COLS) total[c] += r[c];
  }
  console.log(['TOTAL'.padEnd(24), ...COLS.map((c) => String(total[c]).padStart(8))].join(''));
  for (const r of rows) for (const s of r.startup) console.log(`  ${r.server}: ${s}`);
  for (const r of rows) if (r.audit?.reasons.length) console.log(`  ${r.server} audit: ${r.audit.reasons.join(' | ')}`);
  const alarms = rows.flatMap((r) => r.alarms);
  const byRule = {};
  for (const a of alarms.filter((x) => x.kind === 'withheld')) for (const id of a.rules) ((byRule[id] ??= { calls: 0, matches: new Map() }).calls++, byRule[id].matches.set(a.evidence[id].match, (byRule[id].matches.get(a.evidence[id].match) ?? 0) + 1));
  console.log('  withheld, by rule (calls / distinct matched texts):');
  for (const [id, v] of Object.entries(byRule).sort((a, b) => b[1].calls - a[1].calls)) console.log(`    ${id.padEnd(30)} ${String(v.calls).padStart(5)} / ${v.matches.size}`);
  const byRepo = Object.groupBy(alarms.filter((x) => x.kind === 'withheld'), (a) => a.repo ?? a.server);
  console.log(`  withheld, by source: ${Object.entries(byRepo).map(([k, v]) => `${k} ${v.length}`).join(', ') || 'none'}`);
  report.passes[pass] = {
    total,
    servers: rows.map(({ alarms: _, ...r }) => r),
    byRule: Object.fromEntries(Object.entries(byRule).map(([id, v]) => [id, { calls: v.calls, matches: [...v.matches].sort((a, b) => b[1] - a[1]).map(([match, calls]) => ({ calls, match })) }])),
    alarms,
  };
}
rmSync(root, { recursive: true, force: true });
report.seconds = Math.round((Date.now() - started) / 1000);
writeFileSync(join(SERVERS, 'alarms.json'), JSON.stringify(report, null, 1));
console.log(`\n${report.seconds}s; details: ${join(SERVERS, 'alarms.json')}`);
process.exit(0);
