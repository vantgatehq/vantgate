# vantgate

MCP 클라이언트와 MCP 서버(stdio) 사이에서 도구 호출을 통제하는 보안 프록시. 설계는 `ARCHITECTURE.md`를 먼저 읽을 것.

## 명령

- `npm test`: 전체 테스트 (Node 내장 테스트 러너, 빌드 불필요). 단위·종단은 `gate.test.ts`·`e2e.test.ts`, 공격 회귀와 퍼저는 `attacks.test.ts`
- `npm run demo`: 시연 스크립트 (`-- --step`이면 장면마다 멈춤). 시연 안내는 `DEMO.md`
- `npm run doctor -- [--dir <상태 폴더>] -- <서버 명령>`: 설정 점검, `node src/cli.ts verify-log`: 감사 로그 검증
- `npm run typecheck`: 타입 검사
- `npm run build`: `dist/`로 컴파일 (배포용)
- 개발 중 실행: `node src/cli.ts --policy <프로젝트 밖 경로>/policy.yaml -- <서버 명령>` (정책·상태 폴더가 프로젝트 안이면 시작을 거부한다)

## 반드시 지킬 규칙

1. 프록시로 돌 때 stdout에는 JSON-RPC 메시지만 쓴다. `console.log`를 `src/`에서 쓰지 않는다. 진단 출력은 `console.error`나 감사 로그로 보낸다. 사람용 보고를 내는 하위 명령(`doctor`, `verify-log`)만 `process.stdout.write`를 쓴다.
2. 막히는 쪽으로 실패한다. 오류가 났을 때 메시지를 통과시키는 코드를 쓰지 않는다.
3. 클라이언트에게 돌려주는 차단 안내문에 서버가 준 글(도구 이름, 설명, 응답 내용)을 넣지 않는다.
4. `gate.ts`에는 파일·프로세스 입출력을 넣지 않는다. 입출력은 `cli.ts`가 맡는다.
5. 감사 로그와 버그 DB(`bugs.ts`)에 도구 인자 값, 메시지 내용, 비밀값, 정책 정규식을 기록하지 않는다. 오류 메시지는 `scrubMessage`를 거친다. 버그 공유(`bugshare.ts`)는 사용자가 켰을 때만 보내고, 보내는 필드를 늘리려면 `validatePayload`와 README.md와 README.ko.md의 "보내는 것" 설명을 함께 고친다. 수집 서버는 `server/`에 있고 npm 패키지에 넣지 않는다.
6. 의존성을 추가하기 전에 Node 표준 라이브러리로 되는지 먼저 확인한다. 현재 런타임 의존성은 `yaml` 하나다.
7. 보안 동작을 바꾸면 `test/gate.test.ts`에 테스트를 함께 추가한다. 새 공격 유형을 막았으면 `test/attacks.test.ts`의 `ATTACKS`에도 한 줄 넣는다.
8. 공격 재현은 `test/fake-server.ts`, `demo/server.ts` 같은 직접 만든 테스트 서버에만 한다. 남의 서버를 대상으로 하지 않는다.
9. 공개 저장소다(github.com/vantgatehq/vantgate, 0.1.7부터 FSL-1.1-MIT). `.env`, 토큰, `secrets.env`, `.vantgate/` 폴더는 커밋하지 않는다. 정책·비밀값·로그는 상태 폴더(프로젝트 밖)에 둔다.
10. 새 MCP 메서드를 통과시키려면 `gate.ts`의 `CLIENT_REQUESTS`나 `policy.ts`의 서버 요청 목록에 일부러 추가한다. 모르는 메서드는 막는 것이 기본이다.

## 코드 규칙

- TypeScript는 지울 수 있는 문법만 쓴다(`enum`, 생성자 매개변수 속성 금지). Node가 `.ts`를 직접 실행하기 때문이다.
- 상대 경로 import에는 `.ts` 확장자를 붙인다.
- `test/` 폴더에서 테스트 파일 이름은 `*.test.ts`로 끝낸다. 그 외 파일은 테스트로 실행되지 않는다.
- 알려진 한계를 두고 넘어갈 때는 `// shortcut: <한계>, <언제 고칠지>` 형식의 주석을 남긴다.
