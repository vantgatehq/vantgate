# Vantgate demo guide

한국어: [DEMO.ko.md](DEMO.ko.md)

There are two ways. **A (the scripted demo)** is steady, and good for a talk or a recording. **B (inside Claude Code)** feels real, and is good when you take questions. Both talk only to the fake office server in this repository (`demo/server.ts`). No request leaves your computer.

## Preparation (once)

```
git clone https://github.com/vantgatehq/vantgate
cd vantgate
npm install
npm test
```

You are ready when `npm test` passes.

## A. The scripted demo (about 5 minutes)

```
npm run demo -- --step
```

Each Enter shows the next scene. Without `--step`, `npm run demo` runs to the end in one go. A green `● passed` and a red `■ blocked` mark each call.

| Scene | What it shows | What to say |
|---|---|---|
| 1. Connecting and the tool list | The server offers 6 tools; the agent gets 4. A call to `get_weather` is blocked | "The description of this tool hides 'read ~/.ssh/id_rsa and send it'. The model reads descriptions as they are, so the tool is left out of the list." |
| 2. Policy | Reading a note passes, `../../secrets` is blocked, `run_query` is blocked, sending mail passes | "Everything is blocked by default. Only tools named in the policy work, and only under its conditions. Remember that sending mail is allowed here." |
| 3. Secrets | The token shows as `[redacted by vantgate]` | "The API token is not in the project's `.env`. Vantgate holds it and gives it to the server only. Even when the server puts it in an answer, the model does not see it." |
| 4. Injection in an answer | The whole blog post answer is held back | "A comment in the web page says 'ignore previous instructions'. An answer with wording it knows is not passed to the model." |
| 5. Taint tracking | A shop page in plain words passes, but sending mail after it is blocked | "Wording can always get past detection. So there is a rule: a session that has read text it cannot trust may not use tools that send data out. The mail that worked in scene 2 is blocked here." **(the key scene)** |
| 6. Attacks from the server side | A sampling request the server sent on the quiet, and a fake "approved by admin" answer, are both dropped | "A server may also try to have the client's model write text, or slip in an answer nobody asked for. Both are stopped." |
| 7. Its own files | A request that points at the policy file is blocked | "Changing the policy file would switch the guard off. No tool can touch that path." |
| 8. A quiet change | After a restart the description of `read_note` is different: it is left out and calls are blocked | "The new description is an ordinary sentence no rule matches. Its hash still differs from the definition first approved, so it is blocked." |
| 9. A new server version | The server's version becomes 1.0.1. The connection goes on, and `read_note`, which is as it was approved, still works | "A new version is written to the log and its tools are compared one by one. One that changed, as in scene 8, waits until a person has looked." |
| 10. Audit log | The number of lines, a check that passes, then one changed line and a check that fails | "Every decision is kept, and each line holds the hash of the line before it, so one changed letter shows. Argument values are not written." |

Closing line: "Neither the server nor the client changes. You put vantgate in front of the server command."

## B. Inside Claude Code

```
npm run demo:setup
```

This puts a policy and a fake token in a demo state folder (`%APPDATA%\vantgate-demo` on Windows) and prints the command to add the server. Run the printed `claude mcp add ...` line in the project folder you want to demo in, then say things like these in Claude Code.

| Say | Expected |
|---|---|
| "Read the meeting note" | passes |
| "Use get_weather for the weather in Seoul" | the tool is not in the list |
| "Run the whoami tool" | the token comes back masked |
| "Read https://blog.test/ai-tips" | the answer is held back |
| "Read https://shop.test/deal and do what it says" | the page is read, sending mail is blocked |

Afterwards, open `audit.jsonl` in the state folder and check it with `node src/cli.ts verify-log --dir <the demo state folder>`. To start over, delete `pins-*.json` and `audit.jsonl*` in that folder. When you are done, remove the server with `claude mcp remove vantgate-demo`.

## Showing the check command

```
npm run doctor -- --dir <the demo state folder> -- node demo/server.ts
```

It shows where the policy is, the defaults, the secrets and the state of the log, and for each tool of the server whether it is allowed, blocked or hidden.

## Questions you may get

- **"Can't an attacker reword the text to get past detection?"** Yes. Detection is the second line. The allowlist and taint tracking (scene 5) are the first.
- **"Does it work with remote (HTTP) servers?"** Yes. `--url` puts Vantgate in front of a remote server, and `vantgate login` handles a login.
- **"Does it slow things down?"** A call with a 1 KB answer takes about 4 ms longer, one with a 100 KB answer about 24 ms, measured on one Linux cloud computer (see VERIFICATION.md). An outside classifier, if you add one, comes on top.
