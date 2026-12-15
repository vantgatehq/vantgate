# mcpwarden

MCP 서버 앞에 두는 보안 프록시입니다. 도구 호출을 정책으로 제한하고, 도구 설명과 응답에 숨은 지시문을 걸러내고, 모든 결정을 기록합니다.

초기 개발 단계입니다. 탐지는 규칙 기반이라 우회될 수 있습니다. 한계는 [ARCHITECTURE.md](ARCHITECTURE.md) 6장에 있습니다.

## 준비

Node.js 22.18 이상이 필요합니다.

```
npm install
npm test
```

## 사용

1. 정책 파일을 상태 폴더에 만듭니다. 상태 폴더는 사용자별 폴더이고 프로젝트 밖에 있습니다.

   | OS | 기본 상태 폴더 |
   |---|---|
   | Windows | `%APPDATA%\mcpwarden` |
   | macOS | `~/Library/Application Support/mcpwarden` |
   | Linux | `$XDG_STATE_HOME/mcpwarden` (없으면 `~/.local/state/mcpwarden`) |

   환경 변수 `MCPWARDEN_HOME`이나 `--dir`로 바꿀 수 있습니다. 정책 파일의 기본 위치는 `<상태 폴더>/policy.yaml`입니다.

   ```
   mkdir -p ~/.local/state/mcpwarden
   cp mcpwarden.example.yaml ~/.local/state/mcpwarden/policy.yaml
   ```

2. 원래 쓰던 서버 실행 명령 앞에 mcpwarden을 붙입니다. `--` 뒤가 원래 명령입니다.

   ```
   node src/cli.ts -- npx -y @modelcontextprotocol/server-filesystem /home/me/project
   ```

3. MCP 클라이언트 설정에서도 같은 방식으로 바꿉니다. 클라이언트가 어느 폴더에서 실행할지 알 수 없으니 경로는 모두 절대 경로로 적습니다.

   ```json
   {
     "mcpServers": {
       "files": {
         "command": "node",
         "args": [
           "/절대경로/mcpwarden/src/cli.ts",
           "--",
           "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/project"
         ]
       }
     }
   }
   ```

Windows에서는 `npx`를 직접 실행할 수 없습니다. `--` 뒤를 `cmd /c npx ...`로 적으세요.

## 남는 파일

상태 폴더에 두 가지가 생깁니다.

정책 파일과 상태 폴더가 프로젝트 폴더(mcpwarden을 실행한 폴더) 안에 있거나, 서버 명령에 적은 폴더 안에 있으면 시작하지 않습니다. 서버가 그 파일을 고쳐서 검사를 끌 수 있기 때문입니다. 실행 중에도 이 경로를 가리키는 요청(도구 인자, `resources/read`의 URI 등)은 정책과 상관없이 차단합니다.

- `audit.jsonl`: 결정 기록. 한 줄에 하나씩, 도구 이름과 허용·차단 여부와 이유가 남습니다.
- `pins-*.json`: 처음 승인된 도구 정의의 해시. 서버가 도구를 정상적으로 업데이트해서 차단됐다면 이 파일을 지우면 다시 승인됩니다.
