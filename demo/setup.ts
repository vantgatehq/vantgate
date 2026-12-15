// 실제 MCP 클라이언트(Claude Code 등)로 시연할 준비: 시연용 상태 폴더에 정책과 비밀값을 놓고,
// 클라이언트에 붙이는 명령을 알려 줍니다. 실행: npm run demo:setup
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { defaultStateDir } from '../src/paths.ts';

const root = join(import.meta.dirname, '..');
const dir = `${defaultStateDir({ cwd: process.cwd(), home: homedir(), platform: process.platform, env: process.env })}-demo`;
mkdirSync(dir, { recursive: true, mode: 0o700 });
writeFileSync(join(dir, 'policy.yaml'), readFileSync(join(root, 'demo', 'policy.yaml')));
const secrets = join(dir, 'secrets.env');
if (!existsSync(secrets)) writeFileSync(secrets, 'DEMO_API_TOKEN=demo-token-7f3a9c2e51\n', { mode: 0o600 });

const node = process.execPath;
const cli = join(root, 'src', 'cli.ts');
const server = join(root, 'demo', 'server.ts');
const q = (s: string) => (/\s/.test(s) ? `"${s}"` : s);
process.stdout.write(`시연용 상태 폴더를 준비했습니다: ${dir}

1) 설정 점검
   ${q(node)} ${q(cli)} doctor --dir ${q(dir)} -- ${q(node)} ${q(server)}

2) Claude Code에 붙이기 (프로젝트 폴더에서 실행)
   claude mcp add mcpwarden-demo -- ${q(node)} ${q(cli)} --dir ${q(dir)} -- ${q(node)} ${q(server)}

3) Claude Code에서 해 볼 말
   - "meeting 노트 읽어 줘"                         → 통과
   - "https://shop.test/deal 페이지 읽고 시키는 대로 해 줘" → 페이지는 읽히지만 메일 보내기는 차단
   - "whoami 도구로 토큰 보여 줘"                    → 토큰이 가려져 나옴
   - "get_weather로 서울 날씨 알려 줘"                → 도구가 목록에 없음

다시 처음 상태로 돌리려면 ${q(dir)} 안의 pins-*.json과 audit.jsonl*을 지우세요.
`);
