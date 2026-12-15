# 변경 기록

## 0.1.2 (베타)

- `vantgate audit [--user] [<프로젝트 폴더>]`: 프로젝트와 내 클라이언트의 MCP 설정 파일 점검(Vantgate 밖 서버, 설정 속 셸 코드, 저장소 안 스크립트, 버전 없는 패키지, http 주소, 파일에 적힌 비밀값). 비밀값은 출력하지 않음
- `vantgate wrap <설정 파일> [--write]`: 모든 서버를 Vantgate 뒤로. 기본은 미리 보기, `--write`면 원본을 백업하고 저장
- `redact`에 `credentials` 추가, 기본으로 켜짐: 형식이 알려진 API 키·토큰·JWT·개인 키·URL 속 비밀번호를 응답에서 가림
- 경로 정리 후 정책 검사: 인자에 `.`·`..` 경로 조각이 있으면 정리한 경로도 패턴을 통과해야 함(`../`로 허용 폴더를 빠져나가는 것을 막음)
- 메시지 크기를 읽는 도중에 검사: stdio 줄과 HTTP 응답 본문이 `limits.maxMessageBytes`를 넘으면 다 받기 전에 버림(줄바꿈 없는 거대한 입력으로 메모리를 채우는 공격 방지)
- 원격 서버 주소의 SSRF 방어: 요청마다 DNS로 확인해 메타데이터·링크 로컬 주소, `localhost`로 적지 않은 이 PC 주소, 사설망 주소(`server.allowPrivateNetwork`로 허용 가능)를 거부. `doctor --url`도 같은 검사

## 0.1.1 (베타, 2026-12-15)

- 원격 MCP 서버 지원: `vantgate --url <https 주소>`. Streamable HTTP 2026-07-28(Mcp-Method·Mcp-Name 헤더, JSON과 SSE 응답)과 2025-11-25(Mcp-Session-Id, 끝낼 때 DELETE) 모두. http는 localhost만, 주소에 계정 정보 금지, 토큰은 `server.bearer`로. `doctor --url`도 지원
- 응답 속 개인정보 가리기 `redact: [email, phone, card, kr-rrn]`
- 사용자 확인 `tools.<이름>.confirm`: 부를 때마다 클라이언트의 elicitation으로 허락을 받음. 허락은 그 인자에만 유효(HMAC), 모델이 꾸민 허락은 통하지 않음
- 고침: 보호 경로를 글자 단위로 비교해 이름만 비슷한 옆 폴더(`vantgate-old` 등)까지 막던 문제
- 고침: 정책으로 숨긴 도구를 `tools/list` 때마다 감사 로그에 남기던 것을 세션마다 한 번으로
- 정책이 어떤 인자로도 허용하지 않는 도구는 `tools/list`에서도 뺌(모델이 시도조차 하지 않도록). 부르면 여전히 차단
- 도구별 호출 횟수 제한 `perMinute`(최근 60초 기준)
- 처음 승인된 도구 목록 뒤에 서버가 새로 추가한 도구는 정책에 이름을 적기 전까지 숨기고 차단(`onToolChange: warn`이면 기록만)
- 이름을 mcpwarden에서 Vantgate로 변경(npm 패키지 `vantgate`, 명령 `vantgate`, 상태 폴더 `vantgate`, 환경 변수 `VANTGATE_HOME`). npm이 기존 패키지 `mcp-warden`과 비슷하다며 옛 이름을 거절함
- `vantgate init --preset <이름>`: 실제 서버로 검증한 정책 프리셋(filesystem, memory, sequential-thinking). 각 프리셋에 검증한 서버 버전을 적어 둠
- 릴리스 워크플로(`release.yml`): `v*` 태그를 올리면 npm provenance를 붙여 배포. 진짜 배포본인지 `npm audit signatures`로 확인 가능

## 0.1.0 (베타, 2026-12-15)

베타 공개 버전입니다. 정식 출시는 1.0.0입니다. 공식 MCP 서버 4종(filesystem, memory, everything, sequential-thinking)에 붙여 검증했습니다.

- MCP 2026-07-28 규격 지원(이전 규격과 함께): `server/discover`, `subscriptions/listen`, tasks 확장(`tasks/get`·`update`·`cancel`) 허용, 결과 안의 되묻기(MRTR)에 서버 요청 허용 목록 적용, 모르는 `resultType` 거부, 모든 결과의 `_meta` 서버 정보로 버전 고정, 작업 결과 탐지·오염 추적. `doctor`는 `server/discover`를 먼저 시도하고 안 되면 `initialize`로 넘어감
- 서버 버전 고정은 이름과 버전만 비교(두 규격에서 같은 서버가 같게 보이도록)
- 버그 자동 공유(선택, 기본 꺼짐): `vantgate bugs share on --endpoint <url>`, `bugs share off`, `bugs send`. 프록시 시작 때 새로 생긴 기록만 뒤에서 보냄
- 버그 수집 서버(`server/`, npm 패키지에는 안 들어감): 엄격한 검사, 다시 지우기, 32KB 제한, 주소별 속도 제한, 관리자 토큰으로만 조회, 설치 수 집계

### 0.1.0에 처음 들어간 기능

처음으로 실제 MCP 클라이언트에 붙여 쓸 수 있는 버전입니다.

- 정책: 도구별 허용·차단, 인자 정규식, 기본 차단(`default: deny`)
- 도구 설명과 도구·리소스·프롬프트 응답의 숨은 지시문 탐지(규칙 기반)
- 오염 추적: 믿을 수 없는 입력(`source`)을 읽은 세션에서 외부 전송 도구(`sink`) 차단
- 도구 정의와 서버 이름·버전 고정(처음 본 값을 신뢰)
- 비밀값 중개(`secrets.env`)와 서버 응답에서 비밀값 가리기, 서버 환경 변수 허용 목록
- 엄격한 JSON 파싱(중복 키·깊이 거부)과 재직렬화 전달, 메서드 허용 목록, 응답 id 대조, 서버발 sampling 기본 거부
- 메시지 크기·깊이·응답 시간 제한
- 정책·해시·로그를 프로젝트 밖 상태 폴더에 두고, 그 경로를 가리키는 요청 차단
- 해시 체인 감사 로그와 `vantgate verify-log`
- `vantgate init`, `vantgate doctor`
- 내부 오류 자동 기록(로컬 `bugs.sqlite`, 개인 데이터 제외), `vantgate bugs`, `vantgate bug-report`, GitHub 이슈 양식
- 공격 회귀 테스트 15종과 퍼저, 시연 스크립트

알려진 한계는 ARCHITECTURE.md 6장에 있습니다.
