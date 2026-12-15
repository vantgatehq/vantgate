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

1. 정책 파일을 만듭니다.

   ```
   cp mcpwarden.example.yaml mcpwarden.yaml
   ```

2. 원래 쓰던 서버 실행 명령 앞에 mcpwarden을 붙입니다. `--` 뒤가 원래 명령입니다.

   ```
   node src/cli.ts --policy mcpwarden.yaml -- npx -y @modelcontextprotocol/server-filesystem /home/me/project
   ```

3. MCP 클라이언트 설정에서도 같은 방식으로 바꿉니다. 클라이언트가 어느 폴더에서 실행할지 알 수 없으니 경로는 모두 절대 경로로 적습니다.

   ```json
   {
     "mcpServers": {
       "files": {
         "command": "node",
         "args": [
           "/절대경로/mcpwarden/src/cli.ts",
           "--policy", "/절대경로/mcpwarden.yaml",
           "--dir", "/절대경로/.mcpwarden",
           "--",
           "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/project"
         ]
       }
     }
   }
   ```

Windows에서는 `npx`를 직접 실행할 수 없습니다. `--` 뒤를 `cmd /c npx ...`로 적으세요.

## 남는 파일

`--dir` 폴더(기본 `.mcpwarden/`)에 두 가지가 생깁니다.

- `audit.jsonl`: 결정 기록. 한 줄에 하나씩, 도구 이름과 허용·차단 여부와 이유가 남습니다.
- `pins-*.json`: 처음 승인된 도구 정의의 해시. 서버가 도구를 정상적으로 업데이트해서 차단됐다면 이 파일을 지우면 다시 승인됩니다.
