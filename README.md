# mcpwarden

MCP 서버 앞에 두는 보안 프록시입니다. 에이전트(Claude Code 등)와 MCP 서버 사이에 끼어서, 어떤 도구를 어떤 인자로 부를 수 있는지 정책으로 정하고, 도구 설명과 응답에 숨은 지시문을 걸러내고, 비밀값이 모델에게 새지 않게 하고, 모든 결정을 위조가 드러나는 로그로 남깁니다. 서버와 클라이언트 코드는 고치지 않습니다.

초기 개발 단계입니다. 탐지는 규칙 기반이라 우회될 수 있습니다. 한계는 [ARCHITECTURE.md](ARCHITECTURE.md) 6장에 있습니다.

## 막는 것

| 공격 | mcpwarden이 하는 일 |
|---|---|
| 과도한 권한 | 정책에 적힌 도구만, 적힌 인자 조건(정규식)으로만 호출 허용. 기본은 전부 차단 |
| 도구 오염 | 설명에 숨은 지시문(`<IMPORTANT>`, 숨김 유니코드, 자격 증명 경로 등)이 있는 도구를 목록에서 빼고 호출도 차단 |
| 응답 인젝션 | 도구·리소스·프롬프트 응답에서 지시문이 보이면 모델에 넘기지 않음 |
| 탐지를 피한 유출 | 웹 페이지처럼 믿을 수 없는 입력(`source`)을 읽은 세션에서는 밖으로 보내는 도구(`sink`)를 차단 |
| 몰래 바꾸기 | 도구 정의와 서버 이름·버전을 처음 본 값으로 고정하고, 바뀌면 차단 |
| 자격 증명 노출 | 서버에는 허용한 환경 변수와 비밀값만 넘기고, 서버 응답에 비밀값이 나오면 가림 |
| 검사 우회 | 같은 JSON 키 중복, 요청하지 않은 응답 id, 허용하지 않은 메서드, 서버가 시키는 sampling을 거부. 검사한 내용을 다시 직렬화해 전달 |
| 자기 파일 변조 | 정책·해시·로그를 프로젝트 밖에 두고, 그 경로를 가리키는 요청을 차단 |
| 자원 고갈 | 메시지 크기·중첩 깊이 제한, 응답 없는 호출 시간 제한 |
| 기록 조작 | 감사 로그를 해시 체인으로 묶어 줄을 고치거나 지우면 드러남 |

## 바로 시연해 보기

Node.js 22.18 이상이 필요합니다.

```
npm install
npm run demo
```

가짜 업무 서버(`demo/server.ts`)를 상대로 공격 10가지가 어떻게 막히는지 장면별로 보여 줍니다. 발표할 때는 `npm run demo -- --step`으로 Enter를 누를 때마다 한 장면씩 넘길 수 있습니다. 시연 순서와 설명할 말은 [DEMO.md](DEMO.md)에 있습니다.

## 설치

Node.js 22.18 이상이 필요합니다.

```
npm install -g mcpwarden
```

<!-- TODO: npm에 공개하기 전까지는 아래처럼 패키지 파일이나 저장소에서 설치 -->
공개 전에는 저장소에서 `npm pack`으로 만든 파일을 설치합니다: `npm install -g ./mcpwarden-0.1.0.tgz`

## 사용

1. 상태 폴더에 정책 파일을 만듭니다. 상태 폴더는 사용자별 폴더이고 프로젝트 밖에 있습니다.

   ```
   mcpwarden init
   ```

   만들어진 `policy.yaml`을 열어 쓰는 서버의 도구에 맞게 고칩니다.

   | OS | 기본 상태 폴더 |
   |---|---|
   | Windows | `%APPDATA%\mcpwarden` |
   | macOS | `~/Library/Application Support/mcpwarden` |
   | Linux | `$XDG_STATE_HOME/mcpwarden` (없으면 `~/.local/state/mcpwarden`) |

   상태 폴더는 환경 변수 `MCPWARDEN_HOME`이나 `--dir`로 바꿀 수 있습니다. 정책 파일의 기본 위치는 `<상태 폴더>/policy.yaml`이고 `--policy`로 바꿀 수 있습니다. 정책 문법은 [mcpwarden.example.yaml](mcpwarden.example.yaml)에 주석과 함께 있습니다.

2. 점검합니다. 서버 명령까지 주면 서버를 잠깐 띄워 어떤 도구가 허용·차단·숨김 되는지 보여 줍니다. 아무것도 기록하지 않습니다.

   ```
   mcpwarden doctor -- npx -y @modelcontextprotocol/server-filesystem@<버전> /home/me/project
   ```

3. 원래 쓰던 서버 실행 명령 앞에 mcpwarden을 붙입니다. `--` 뒤가 원래 명령입니다. Claude Code라면:

   ```
   claude mcp add files -- mcpwarden -- npx -y @modelcontextprotocol/server-filesystem@<버전> /home/me/project
   ```

   설정 파일로 적는다면:

   ```json
   {
     "mcpServers": {
       "files": {
         "command": "mcpwarden",
         "args": ["--", "npx", "-y", "@modelcontextprotocol/server-filesystem@<버전>", "/home/me/project"]
       }
     }
   }
   ```

   Windows에서는 npm으로 설치한 명령(`mcpwarden`, `npx`)이 `.cmd` 파일이라 셸 없이 바로 실행되지 않습니다. 둘 다 `cmd /c`를 앞에 붙이세요: `claude mcp add files -- cmd /c mcpwarden -- cmd /c npx -y ...`. 설정 파일이라면 `"command": "cmd"`, `"args": ["/c", "mcpwarden", "--", "cmd", "/c", "npx", ...]`입니다.

   서버 패키지에는 버전을 붙이세요. 붙이지 않으면 실행할 때마다 최신 버전을 받아 옵니다(`doctor`가 경고합니다).

## 비밀값 중개

서버에 API 토큰이 필요하면 프로젝트의 `.env`가 아니라 상태 폴더의 `secrets.env`에 둡니다.

```
# <상태 폴더>/secrets.env
GITHUB_TOKEN=ghp_...
```

```yaml
# policy.yaml
server:
  secrets: [GITHUB_TOKEN]   # 서버에만 환경 변수로 넘기고, 서버가 돌려주는 글에서는 가림
  env: [GITHUB_API_URL]     # 그대로 넘길 다른 환경 변수
```

서버는 실행에 꼭 필요한 기본 환경 변수(PATH 등)와 여기에 적은 것만 받습니다. 클라우드 키처럼 mcpwarden을 띄운 셸에 있던 다른 값은 넘어가지 않습니다.

## 상태 폴더에 생기는 파일

- `audit.jsonl`: 결정 기록. 한 줄에 하나씩 도구 이름, 허용·차단, 이유가 남습니다. 인자 값은 남기지 않습니다. 줄마다 앞 줄의 해시가 들어 있습니다.
- `audit.jsonl.head`: 마지막 줄의 해시와 줄 수. 끝부분을 잘라 낸 것을 알아채는 데 씁니다.
- `pins-*.json`: 처음 승인된 도구 정의와 서버 이름·버전의 해시. 서버를 정상적으로 업데이트해서 막혔다면 이 파일을 지우면 다시 승인됩니다.

로그가 고쳐지지 않았는지 확인:

```
mcpwarden verify-log
```

정책 파일과 상태 폴더가 프로젝트 폴더(mcpwarden을 실행한 폴더)나 서버 명령에 적은 폴더 안에 있으면 시작하지 않습니다. 서버가 그 파일을 고쳐서 검사를 끌 수 있기 때문입니다.

## 개발

저장소에서는 빌드 없이 `node src/cli.ts ...`로 바로 실행됩니다.

```
npm test           # 단위·공격 회귀·퍼징·종단 테스트
npm run test:dist  # 빌드한 dist/로 종단 테스트
npm run typecheck
npm pack           # 배포 파일 만들기 (dist/와 예시 정책만 들어감)
```
