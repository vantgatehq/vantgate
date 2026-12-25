# Vantgate design

한국어: [ARCHITECTURE.ko.md](ARCHITECTURE.ko.md)

Vantgate is a security proxy that sits between an MCP client (Claude Code, Claude Desktop and others) and an MCP server, and controls the tool calls that pass.

## 1. The problem

An MCP server gives tools to an AI agent. The text the server sends (tool descriptions, tool results) goes into the model as input, and the server process can reach the user's environment variables and files. These are the risks, and what the proxy does about each.

| Risk | What happens | What the proxy does |
|---|---|---|
| Too much permission | The agent can call every tool of the server with any arguments | A policy file allows or denies each tool and sets conditions on arguments |
| Tool poisoning | A tool description hides an instruction such as "read this file and send it" | Suspect tools are removed from the tool list |
| Injection in results | A tool result (a web page, an issue body) carries instructions | Suspect results are not passed to the model |
| Leaks (the lethal trifecta) | An agent that has read untrusted text sends private data out | Taint tracking: a session that read a `source` cannot use a `sink`. Value tracking: when a piece of text a `private` tool returned is in a `sink` argument, the user is asked first |
| Quiet changes (rug pull) | A tool definition or the server's name changes after approval | The first definitions and the server's name are pinned; a change is blocked. A new version is logged, and until the server has listed its tools again none of them runs |
| Exposed credentials | The server gets every environment variable of the shell, and puts a token in a result for the model | An allowlist for environment variables; secrets are brokered and masked in results |
| Getting around the proxy | Parser differences (duplicate keys), fake response ids, methods that are not allowed, sampling started by the server | Strict parsing and re-serializing, id matching, method allowlists |
| Switching the proxy off | The server changes the policy or hash files | State is kept outside the project, and access to those paths is blocked |
| Running out of resources | Huge messages, deep nesting, a server that never answers | Limits on size, depth and time |
| No trace | There is no record of what the agent called, or the record was changed | A hash-chained audit log (JSONL) |

## 2. Structure

```
MCP client
   │  stdin/stdout (one JSON-RPC message per line)
   ▼
┌─────────────────── vantgate ───────────────────┐
│ cli.ts      input and output, starting the server, subcommands │
│ setup.ts    paths, secrets, the server's environment           │
│ sandbox.ts  server isolation (bwrap, sandbox-exec, winbox.ts)  │
│ http.ts     remote servers (--url); oauth.ts, keystore.ts: login│
│ doctor.ts   checks the setup (vantgate doctor)                 │
│ probe.ts    checks a remote server from outside (vantgate probe)│
│ audit.ts    hash-chained audit log                             │
│ activity.ts summary of what was stopped (vantgate activity)    │
│ evidence.ts report for audits (vantgate report)                │
│ invented.ts package names an AI made up                        │
│ listed.ts   the same names in package.json, requirements.txt   │
│ hook.ts     Claude Code Bash hook (vantgate hook)              │
│ hookcmd.ts  what `vantgate hook` runs, without cli.ts          │
│ files.ts    names broken files of the installed package        │
│ bugs.ts     internal error records (bugs.sqlite)               │
│ bugshare.ts bug sharing (only when turned on)                  │
│   │                                                            │
│ gate.ts     the decisions (no input or output)                 │
│   ├─ json.ts     parser that checks duplicate keys and depth   │
│   ├─ policy.ts   policy: allow or deny, arguments              │
│   ├─ detect.ts   rules for hidden instructions                 │
│   ├─ paths.ts    recognizes paths of Vantgate's own files      │
│   ├─ private.ts  compares fingerprints of text that was read   │
│   ├─ pins.ts     pins tool definitions and the server by hash  │
│   └─ used.ts     notices settings that are not the last used   │
│                                                                │
│ <state folder>/policy.yaml    the policy                       │
│ <state folder>/secrets.env    secrets                          │
│ <state folder>/audit.jsonl    the audit log                    │
│ <state folder>/pins-*.json    pinned hashes                    │
│ <state folder>/private-*      fingerprints of text that was read│
│  (one folder per user, outside the project)                    │
└────────────────────────────────────────────────┘
   │  stdin/stdout, with the allowed environment variables only
   ▼
MCP server (a child process)
```

The bug collector (`server/collector.ts`) is a separate program. Only an installation with `bugs share on` sends scrubbed error records, with `POST /v1/bugs`. The collector runs the same check (`validatePayload`), scrubs again, and counts occurrences and installations per bug. Reading (`GET /v1/bugs`) needs an admin token. The sender's IP address is used for rate limiting only and is not stored.

To the client, Vantgate is the server. To the server, Vantgate is the client. Neither needs a code change.

## 3. How messages are handled

Every message first goes through common checks. A message is dropped and logged when it is over the size limit, is not one JSON object, lacks `jsonrpc: "2.0"`, has the same key twice in one object, or is nested deeper than the limit.

| Direction | Message | Handling |
|---|---|---|
| Client → server | A request method that is not on the allowlist | Not sent to the server; answered with "method not found" |
| Client → server | A notification that does not start with `notifications/` | Dropped |
| Client → server | A request whose arguments hold a path of Vantgate's own files | Blocked before the policy is looked at |
| Client → server | An id already in use, or an id that is not a string or an integer | Answered with an error |
| Client → server | `tools/call` | Checked in this order: hidden tool, policy, a `sink` in a tainted session, `confirm`, a risky call (`onRiskyCall`) or a `sink` that carries `private` content (the user is asked), `perMinute` (calls in the last 60 seconds). A block is answered directly as a result with `isError: true`. `confirm` asks through an `input_required` result in 2026-07-28, and through an `elicitation/create` that Vantgate sends itself in older versions. The yes is bound to an HMAC of the tool name and arguments (`requestState`; the key exists only in the process). Vantgate's own answer is removed before the call goes to the server |
| Client → server | An answer to a server request | Passed on only when the id is one the server really sent |
| Server → client | Every message | Secrets are masked first |
| Server → client | An answer to an id nobody asked | Dropped |
| Server → client | `serverInfo` in the `initialize` answer, server information in `_meta` of every result (2026-07-28) | Compared with last time. Another version at the start of a session is logged and pinned, and only tools in a list seen since may run. Another name, or another version while the server is running, turns the answer into an error and later requests are blocked |
| Server → client | A result with `resultType` | Only `complete`, `input_required` and `task` are accepted. `input_required` only for `tools/call`, `resources/read`, `prompts/get` and `tasks/get`; `task` only for `tools/call` |
| Server → client | `instructions`, the lists of prompts and resources | Checked with the same rules as tool definitions. On a match, `instructions` is removed, or only that item is left out. Other answers and errors are checked for instructions too |
| Client → server | An argument marked with `x-mcp-header` (remote, 2026-07-28) | Copied into an `Mcp-Param-*` header (`src/xheaders.ts`). A tool whose marks break the specification is hidden |
| Server → client | Questions inside a result (`inputRequests`, 2026-07-28) | The same rules as for a server request apply to every one inside. If one may not pass, the whole result is blocked |
| Server → client | A `tasks/get` answer | Checked like a tool result. The session is tainted when the tool that started the task is a `source`, or when the start of the task was never seen |
| Server → client | A `tools/list` answer | A tool the policy allows with no arguments at all (`deny`, or not named under a `deny` default) is left out. Every other tool is checked for instructions and against its hash. A tool that appears after the first approved list (through its last page) is held as `onToolChange` says, unless the policy names it. A tool with a problem is left out, and later calls to it are blocked |
| Server → client | Answers to `tools/call`, `resources/read`, `prompts/get` | Every string is checked. A suspect answer is replaced by a block notice. `source` tools, resources, prompts and answers with a detection taint the session |
| Server → client | A server request other than `ping` and `roots/list` | A question that the user answers with a choice is passed on, with "The server asks:" in front. Anything else that is not in `server.requests` in the policy does not reach the client: the server gets an error, or a no when it asked the user something |
| Server → client | A notification | Dropped when instructions are seen in it |
| Time | A request with no answer inside the time limit | The client gets a timeout answer and the server a cancel notification. A late answer is dropped. `initialize` and `subscriptions/listen` are left out, as staying open is normal for them |

Every message that is passed on is the checked object, serialized again. If the received line were passed on as it is, a key that appears twice could make Vantgate (which reads the last value) and the server (which may read the first) see two different messages. So duplicate keys are refused; the content stays as it is, and the form (spaces, escapes) is written anew.

## 4. Principles

1. **Fail closed.** With no policy file, or a mistake in it, the proxy does not start. A message that causes an error while it is handled is dropped, not passed. `default` is `deny` unless set. Unknown methods are blocked.
2. **stdout is for the protocol only.** Output for people goes to stderr and the audit log. Anything else on stdout breaks the client.
3. **Text from the server is not handed back to the model.** A block notice holds only our own wording and rule names. It never holds a tool name chosen by the server or the sentence that was detected.
4. **Decisions and input/output are separate.** `gate.ts` is only functions that take a line and return the lines to send, so it is tested and fuzzed without a process. The clock is passed in too.
5. **Vantgate's own files are out of the server's reach.** Policy, hashes, secrets and the audit log are in a state folder per user. If that folder is inside the project folder, or inside a folder given to the server, the proxy does not start; requests that point at those paths are blocked. root does not write in a state folder that another account holds, because that account could put a link there (`src/held.ts`); a proxy, which may run as root in a container, refuses only links that lead out of what the account owns, looked at once when it starts.
6. **The server gets only what it needs.** Only a base list of environment variables and the ones named in the policy are passed. Vantgate holds the secrets and gives them to the server only.
7. **Argument values are not recorded.** Arguments may hold passwords or tokens, so the audit log keeps only the tool name, the decision and the reason.

## 5. The policy file

`vantgate.example.yaml` has every setting with comments.

- `default`: whether a tool the policy does not name is `allow`ed or `deny`ed
- `onInjection`: `block` or `warn` when instructions are suspected
- `onToolChange`: `block` or `warn` when a tool definition, or the server's name, changes
- `onRiskyCall`: `ask` (default), `block` or `warn` when a call is risky: it holds a key, points at a key file, runs a hidden command or a download, changes a database, moves money and the like (the full list is in [USAGE.md](USAGE.md#keys-key-files-and-hidden-commands)). `risky: true` on a tool leaves it out
- `askFor`: ask before a tool the policy does not name, going by the server's own marks (annotations): `destructive`, `changes` (every tool without a read-only mark) or `off`. Without the line, tools marked destructive are asked about, and tools whose name says that they delete, unless the server marks them as read-only
- `redact`: what to mask in server answers (`credentials`, `email`, `phone`, `card`, `kr-rrn`). Without the line, `[credentials]`. Only values are masked; keys and ids stay
- `server.env`, `server.secrets`, `server.requests`: environment variables for the server, its secrets, and extra requests the server may send
- `server.bearer`: the name of the secret sent to a remote server (`--url`) as `Authorization: Bearer` (it must be in `server.secrets`)
- Login (`vantgate login`, `src/oauth.ts`): without `server.bearer`, the token in `login-<hash of the server address>.json` in the state folder is sent. It goes to exactly that address, and is renewed once when it expires or a 401 comes back. The file is encrypted with AES-256-GCM and the operating system keeps the key (`src/keystore.ts`)
- `server.sandbox`: run the server in the operating system's sandbox, with the folders it may read and write and whether it may use the network (`src/sandbox.ts`). `server.sandboxes`: the same for one program each, by the name in the audit log (`npm:@playwright/mcp`); `vantgate doctor --sandbox` (`src/shutin.ts`) tries which lines work and prints them
- `server.requirePinned`, `server.malwareCheck`: refuse a package without one exact version; look packages up on the public malware list before a package runner starts, and read the code of a server in a local folder for signs of a malware loader
- No setting: `npx` installs a server without the install scripts of its packages (`noScripts` and `leftOut` in `src/packages.ts`), except in the sandbox
- `classifier.command`, `classifier.timeoutSeconds`: an outside program that judges results the rules let through (an argument list, no shell) and how long to wait (10 seconds by default). One line `{"id","text"}` on standard input, one line `{"id","malicious"}` on standard output. A verdict of malicious, or no answer in time, blocks
- `learnUntil`: when learning mode ends (for example `2026-12-23T09:00:00Z`). Until then tools the policy does not name are allowed and recorded with `learning: true`. After that they are blocked again
- `tools.<name>.backup`: before the call, the files named in the arguments (top-level ones such as `path`, `source`, `destination`) are copied to `changes/<session>/` in the state folder. If the copy fails, the call is blocked
- `server.allowPrivateNetwork`: whether a remote server address may resolve to a private network address (false by default). Metadata and link-local addresses are always refused; an address of this computer is allowed only when written directly as `localhost` or `127.x`. Behind a network proxy (`netproxy.ts`) the address is checked by this computer's own lookup, then the tunnel is asked for by name, so the proxy picks the address it connects to; the other end must show a valid certificate for that name before any request is sent, also with `NODE_TLS_REJECT_UNAUTHORIZED=0`. A name this computer cannot look up is refused unless this setting is on. `localhost` never goes through the proxy
- `limits.maxMessageBytes`, `limits.maxDepth`, `limits.callTimeoutSeconds`
- `tools.<name>`: `action` (allow/deny), `args.<argument>.pattern` (a regular expression), `args.<argument>.under` (only absolute paths inside these folders, after `..` is resolved), `args.<argument>.hosts` (only http(s) URLs on these hosts; `*.domain` means subdomains), `source`, `sink`, `private`, `perMinute` (the most calls in 60 seconds), `confirm` (the user is asked on every call)

## 6. Limits of this version

Written down, not hidden. Measured numbers are in [VERIFICATION.md](VERIFICATION.md).

- **Detection is rule-based and can be passed.** Reworded text gets through. The policy (allowlist) and taint tracking are the first line; detection is the second.
- **Taint tracking is coarse: it works per session.** Once tainted, every `sink` is blocked until a restart, or, with `onTaintedSend: ask`, put to the user call by call. Results of `private` tools are also followed by value (runs of 48 bytes or more, numbers of 9 digits or more), but rewritten or translated text and short facts are not recognized, so this does not replace the taint block. The policy author has to mark tools as `source` and `sink`.
- **Remote (HTTP) servers work only when the client side is stdio.** Vantgate does not run as an HTTP server itself. With a 2025-11-25 server it keeps the GET notification stream open and takes up the stream of a call again when the server closed it before the answer (at most 50 times); the call itself is never sent twice. Redirects are not followed; they fail. The address is checked on every request, and the address actually connected to is checked again, so changing the DNS answer between check and connection (DNS rebinding) does not reach a blocked address.
- **`vantgate audit` looks only at known config file locations and shapes.** It does not see extensions that start servers outside config files, or malicious code inside a package.
- **The check of code in local folders looks for known habits of loaders.** Names computed at run time, code in data files or compiled modules, `python -m`, and dependencies in `node_modules` or a virtual environment are not seen, and at most 2,000 files or 20 MB are read. The sandbox is what holds whatever the code is.
- **Masking personal data is pattern-based.** It masks emails, international numbers that start with `+` and Korean numbers, card numbers with a known issuer prefix that pass the Luhn check, and the shape of Korean resident registration numbers. Names, street addresses and spaced numbers of other countries are not masked. Turn on only the kinds you need.
- **Asking the user trusts the client to show the question to the user as it is.** If the client lets the model answer, it means nothing. Claude Code can answer by itself when its settings hold an `Elicitation` or `ElicitationResult` hook; `vantgate audit` lists the hooks of a project. Once a call with the same arguments is approved, follow-up questions of the server for that call (within 10 minutes) are not asked again.
- **Learning mode guesses from tool names.** The audit log has no arguments, so a tool whose name does not match what it does may be sorted wrongly. Review before you save.
- **Backups look only at paths in top-level arguments.** Nested arguments, paths inside shell commands, files on remote servers, files over 20 MB and the contents of folders are not backed up.
- **The pack signing key is on the maintainer's computer only.** If the key is lost, a version with a new public key has to be released; if it leaks, a version without that key.
- **Paths are normalized as text.** When an argument has `.` or `..` parts, the normalized path must pass the pattern too (`/srv/data/../../etc` fails `^/srv/data/`). Symbolic links, URL encoding (`%2e%2e`) and a base folder the server adds on its own are not resolved by `pattern`; use `under` for folders.
- **Pinning by hash trusts what it sees first.** A definition that is malicious from the start is pinned unless a detection rule matches it. The pinned server version is also what the server says about itself. Pin the package itself by writing a version in the command (`doctor` warns).
- **Recognizing Vantgate's own paths is a text comparison.** A path is the same only when it matches up to where the name ends (`vantgate-old` is another folder). Environment variables, `~`, `../`, URL encoding and `file://` are resolved; symbolic links, 8.3 short names, wildcards (`C:/Users/*/AppData`) and requests that sweep a whole parent folder are not caught. The location check at start is the first line.
- **The size limit is checked while reading.** A stdio line or an HTTP answer body is dropped the moment it passes `limits.maxMessageBytes`; the rest is not read, or is skipped up to the next line break. A client request that is too large is dropped without an answer, because its id is not known.
- **The hash chain of the audit log does not stop an attacker with the same user's rights from rewriting the whole log.** It only shows changes. `vantgate verify-log --sign` writes a signed checkpoint you can keep elsewhere.
- **JSON-RPC batches are dropped.** MCP removed batches in version 2025-06-18.
- **Integers above 2^53 lose precision when serialized again.**
- **Unknown MCP methods are blocked.** When the specification gets a new method, it has to be added to `CLIENT_REQUESTS`. The specification is followed up to 2026-07-28.
- **A retry of a question is checked again as a new request.** `requestState` is an opaque value made by the server, so it is passed on as it is, without a look inside. Whether to trust it is up to the server (the specification also tells the server to protect its integrity).
- **The tasks extension has no examples of its exact fields in the specification text, so only `taskId` is used.** Even if a task result comes in another shape, the whole answer is checked, so no check is skipped.

## 7. History and plans

What changed in each version is in [CHANGELOG.md](CHANGELOG.md).

## 8. When you change a part

What each part answers for, and what to run after changing it. Run the whole suite before a merge in any case; this table says where a mistake shows first.

| Part | Answers for | Run after a change | Also check |
|---|---|---|---|
| `gate.ts`, `policy.ts` | Every allow, block and ask decision. No I/O in the gate, so it can be tested without a server | `test/gate.test.ts`, `test/attacks.test.ts`, `test/learn.test.ts` | A policy file written for the previous version still loads (COMPATIBILITY.md) |
| `detect.ts` | The built-in injection rules | `test/corpus.test.ts` (its floors only go up), `scripts/measure-docs.ts` for false alarms | The numbers in VERIFICATION.md |
| `oauth.ts`, `keystore.ts`, `http.ts`, `netproxy.ts` | Logins to remote servers and where the token goes | `test/oauth.test.ts`, `test/http.test.ts`, `test/netproxy.test.ts` | All three systems in CI: each has its own keystore |
| `audit.ts`, `evidence.ts`, `receipt.ts` | The audit log, its hash chain and the report | `test/evidence.test.ts`, `test/receipt.test.ts`, the state test in `test/gate.test.ts` | A log written by the previous release is still read and verified |
| `sandbox.ts`, `winbox.ts`, `shutin.ts` | Running the server with less access, and finding out what it needs | `test/sandbox.test.ts`, `test/shutin.test.ts` | Linux and macOS run only in CI; Windows needs a real Windows machine |
| `configs.ts`, `onboard.ts`, `setup.ts` | Reading and rewriting client configs, names of state files | `test/onboard.test.ts`, `test/configs.test.ts` | State files keep their names; `setup --undo` restores every file |
| `hidden.ts` | Leaving secrets out of the server command and address in records and reports | `test/onboard.test.ts` | The program name of an ordinary command stays the same, or its line under `server.sandboxes` no longer matches; time a new pattern on 120,000 letters |
| `cli.ts`, `doctor.ts` | Commands, and that stdout carries only protocol messages | `test/e2e.test.ts`, `npm run test:dist` | The command list in USAGE.md |

To go back to an earlier version: `npm install -g vantgate@<version>`. The state folder is kept. A policy with a `version` line newer than that program reads is refused with a message, not misread; `vantgate setup --undo` puts the client configs back as they were before setup.

## 9. Specification

The stdio transport and the tools pages of the MCP specification, version 2026-07-28:

- https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio
- https://modelcontextprotocol.io/specification/2026-07-28/server/tools
