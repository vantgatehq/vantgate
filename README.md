# Vantgate

[![npm](https://img.shields.io/npm/v/vantgate)](https://www.npmjs.com/package/vantgate) [![ci](https://github.com/vantgatehq/vantgate/actions/workflows/ci.yml/badge.svg)](https://github.com/vantgatehq/vantgate/actions/workflows/ci.yml) [![vantgate audit](https://github.com/vantgatehq/vantgate/actions/workflows/audit.yml/badge.svg)](https://github.com/vantgatehq/vantgate/actions/workflows/audit.yml)

**Beta.** Vantgate is a security proxy for MCP servers, local ones that run over stdio and remote ones reached over HTTP. It sits between your agent (Claude Code, or any other MCP client) and the server, and checks every message that passes in either direction. You decide in a policy file which tools may be called and with what arguments. Vantgate filters hidden instructions out of tool descriptions and responses, keeps your secrets away from the model, and records every decision in a tamper-evident log. You don't change the server or the client.

This is a beta. Version 1.0.0 will be the first stable release. Detection is rule-based, so a determined attacker may get around it; the known limits are listed in section 6 of [ARCHITECTURE.md](ARCHITECTURE.md) (Korean).

Vantgate speaks both protocol eras: servers that start with `initialize` (2025-11-25 and earlier) and servers that implement the 2026-07-28 specification (`server/discover`, per-request `_meta`, input requests inside results, `subscriptions/listen` and the tasks extension).

[한국어 README](README.ko.md)

**New in 0.1.8:** you are asked before a call that carries a key, opens a file where keys are kept or hides what it runs; `vantgate stop` halts every tool at once; `vantgate explain` says whether a call would be blocked; `vantgate activity` shows what was stopped and why; `vantgate audit` also checks skills and rule files. It also fixes a hang on results with very long runs of blanks, so please update. All changes: [CHANGELOG.md](CHANGELOG.md).

## Why you might want it

An MCP server runs with your user's permissions and its output goes straight into the model's context. That opens a few well-known holes:

- A server offers more tools than you need, and the model calls one you never meant to allow.
- A tool description carries hidden instructions ("tool poisoning"), or a tool result contains a prompt injection picked up from a web page or a file.
- The model reads untrusted content and is then talked into sending your data somewhere else.
- A server you approved quietly changes its tools or its version after you approved it ("rug pull").
- API keys from your shell environment leak to a server that has no business seeing them.

Vantgate closes these holes at the protocol level, for any stdio server, without trusting the server to behave.

## What it blocks

| Threat | What Vantgate does |
|---|---|
| Excessive permissions | Only tools listed in the policy can be called, and only with arguments that match the policy's patterns. A path with `.` or `..` segments must match both as written and as resolved, so `/srv/data/../../etc/passwd` does not pass a `^/srv/data/` pattern. `under` keeps a path inside given folders (for a local server, after following symbolic links, so a link out of the folder does not help) and `hosts` keeps a URL on given hosts, without writing a regular expression. A path, ref or name argument that starts with `-` is blocked, since a command line would read it as an option (`options: true` allows it). Everything else is denied by default and left out of the tool list, so the model never sees it. |
| Tool poisoning | Tools whose descriptions contain hidden instructions (`<IMPORTANT>` blocks, invisible Unicode, credential paths and similar) are removed from the tool list, and calls to them are blocked. The server's own instructions and its prompt and resource lists are checked the same way. |
| Prompt injection in results | Tool, resource and prompt results that match known injection wording are withheld from the model. Text is also checked after removing invisible characters, mapping look-alike letters and decoding base64. Rules catch only wording they list (22 of 30 attacks written before the last rule changes, 15% of a public jailbreak dataset; see [VERIFICATION.md](VERIFICATION.md)), so for more, add a local classifier with `classifier` in the policy. |
| Data exfiltration | Once a session has read untrusted input (a tool marked `source`, such as a web fetch), tools that can send data out (marked `sink`) are blocked for the rest of that session, on every server Vantgate guards with the same state folder. |
| Private data leaving | A `sink` call that carries a piece of what a tool marked `private` returned (a run of about 48 letters, or a number of nine digits or more) needs your yes first, also when another server read it, and through base64, percent-encoding, new line breaks or a split over arguments. Without a way to ask, it is blocked. A summary in other words, a translation or a short fact is not recognized. |
| Rug pulls | Tool definitions and the server's name and version are pinned the first time they are seen. A change is blocked until you approve it, and so is a tool the server adds after the list was approved, until you name it in the policy. |
| Credential exposure | The server only receives the environment variables and secrets you allow. Secret values that show up in server output are masked, and so are credentials in well-known formats (AWS, GitHub, GitLab, Slack, Stripe, OpenAI and Anthropic keys, JWTs, private key blocks, passwords in URLs) even if you never listed them. |
| Malicious project configs | `vantgate audit` checks the MCP config files in a project (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` and others) for servers that are not behind Vantgate, inline shell code, scripts run from the repository, unpinned packages and secrets written into the file. `vantgate wrap` puts every server behind Vantgate. |
| Server-side request forgery | A remote server URL that resolves to a cloud metadata address, to this machine (other than `localhost`) or to the private network is refused, checked before every request. Redirects are refused, not followed. |
| Fake or swapped logins | `vantgate login` logs in to a remote server without giving the token to the client or the model. A login server with the wrong identity, an answer from another login server, a login address that is not `https` or is on your network, and a later change of login server are all refused, and the token is sent to that one server URL only. |
| Personal data in results | Email addresses, phone numbers, card numbers and Korean resident registration numbers in server output can be masked before the model sees them (`redact`). |
| Risky actions | A tool marked `confirm` runs only after the user approves that exact call, in the client or, if the client can't ask, on a local browser page. The model cannot answer for the user, and an approval cannot be reused for other arguments. |
| Protocol tricks | Duplicate JSON keys, responses to requests nobody made, methods that aren't allowed, sampling or elicitation the policy doesn't permit (whether sent directly or as an input request inside a result) and unknown result types are rejected. Every message that passes is re-serialized from the parsed form. |
| Tampering with Vantgate itself | The policy, pins and logs live outside the project folder, and any request that names those paths is blocked. Vantgate refuses to start if the server could reach them. |
| Resource exhaustion | Message size and nesting depth are capped (an oversized message is dropped while it is still arriving, not after it is buffered), calls that never get an answer time out, and `perMinute` caps how often a tool can be called. |
| Log tampering | The audit log is a hash chain, so editing or deleting a line is detected. |

## What has been tested, and what it does not stop

[VERIFICATION.md](VERIFICATION.md) lists, for each protection, what was tested, against what, and what still gets through, with the test that reproduces it. In short: on the 93 MCP cases of the public [agent-egress-bench](https://github.com/pipelab-org/agent-egress-bench), run by ourselves with our own adapter, Vantgate stopped 57 of 66 attacks and wrongly held 2 of 27 harmless messages. The first run stopped 17; the misses were then used to improve it, so the later number says less about attacks it has not seen. Ten real servers (the official Node servers, Playwright, GitHub, Context7, and the Python git, time and fetch servers) work through Vantgate unchanged, and CI checks that on every push. Detection rules miss most rewordings they were not written for. Vantgate sees only the messages a server sends, not what the server process itself does on your machine, so run servers you do not trust in a container.

### The OWASP Top 10 for Agentic Applications

Which of the [ten risks (2026)](https://genai.owasp.org/top-10-for-agentic-applications-2026/) Vantgate does something about, by our own reading. OWASP has not reviewed this. "Partly" means: only for what passes through Vantgate as MCP.

| Risk | Covered | How, and what is left |
| --- | --- | --- |
| ASI01 Agent goal hijack | Partly | Hidden instructions in tool descriptions and results are looked for; after an untrusted read, `sink` tools are blocked. New wordings can pass. |
| ASI02 Tool misuse | Partly | Policy per tool and argument, asking first, call limits, `stop`. A harmful call your policy allows goes through. |
| ASI03 Identity and privilege abuse | Partly | Servers get only the secrets you name; keys are masked in results and asked about in arguments. Accounts and their rights are not managed. |
| ASI04 Supply chain | Partly | Pinned tool definitions and releases, malware list, signed packs, package names the registry does not know. A bad package nobody has reported yet can pass. |
| ASI05 Unexpected code execution | Partly | Optional sandbox (Linux, macOS, Windows), asking before hidden commands. What an allowed command does is not analysed. |
| ASI06 Memory and context poisoning | Partly | Only what comes in through MCP results. The client's own memory is not seen. |
| ASI07 Insecure communication between agents | No | |
| ASI08 Cascading failures | Partly | Call limits, shared taint between servers, `stop` for everything at once. |
| ASI09 Human trust exploitation | Partly | Questions show the real tool and arguments. Whether you read them is up to you. |
| ASI10 Rogue agents | Partly | The policy holds whatever the model wants, and the log shows what was tried. Behaviour is not analysed. |

## Genuine releases

Versions up to 0.1.6 were released under MIT, so copies and look-alikes are allowed and some already exist. Releases of this project are published to npm as `vantgate` from this repository's release workflow with [npm provenance](https://docs.npmjs.com/generating-provenance-statements), which records which repository and commit a package was built from. To check the package you installed:

```
npm audit signatures
```

The provenance line on the npm package page should point to `github.com/vantgatehq/vantgate`. Report security problems with look-alike packages to the [security advisories page](https://github.com/vantgatehq/vantgate/security/advisories/new).

## Try the demo

You need Node.js 22.18 or newer.

```
git clone https://github.com/vantgatehq/vantgate
cd vantgate
npm install
npm run demo
```

The demo runs a fake business server (`demo/server.ts`) and walks through ten attacks, showing how each one is stopped. Add `-- --step` to advance one scene at a time with Enter. The demo itself is in Korean; the scenes are described in [DEMO.md](DEMO.md).

## Install

You need Node.js 22.18 or newer.

```
npm install -g vantgate
```

## Quick start

```
vantgate setup            # shows which servers of your Claude, Cursor, Gemini CLI and Windsurf configs it would put behind Vantgate
vantgate setup --write    # does it; each old file is kept as <file>.before-vantgate
```

Close your MCP clients first, and restart them afterwards. If you have no policy yet, setup creates one in learning mode: for 7 days (`--days` changes that) every tool still works and is logged, while all other protections are on. Then `vantgate learn` suggests a policy from the tools you used, and `vantgate learn --write` saves it. The environment variables your configs set for a server are added to `server.env`, so the servers still get them. `vantgate setup --undo --write` takes Vantgate out again.

Setup leaves some servers as they are and says why: remote servers that send their own headers or use the old HTTP+SSE transport, servers given a folder that contains Vantgate's own settings, and files with comments.

## Usage

`vantgate setup` does steps 1 and 3 for you. By hand:

1. Create a policy file in the state folder. The state folder belongs to your user and sits outside any project.

   ```
   vantgate init
   ```

   Open the generated `policy.yaml` and adjust it to the tools of the servers you use.

   For some official servers there are ready-made presets that the maintainers have tested against a real server. Each preset names the server version it was checked with:

   ```
   vantgate init --preset filesystem            # read-only; writes denied until you allow them
   vantgate init --preset memory                # deleting from the graph denied
   vantgate init --preset sequential-thinking
   ```

   | OS | Default state folder |
   |---|---|
   | Windows | `%APPDATA%\vantgate` |
   | macOS | `~/Library/Application Support/vantgate` |
   | Linux | `$XDG_STATE_HOME/vantgate` (or `~/.local/state/vantgate`) |

   You can move the state folder with the `VANTGATE_HOME` environment variable or `--dir`. The policy defaults to `<state folder>/policy.yaml`; use `--policy` to point elsewhere. The full policy syntax, with comments, is in [vantgate.example.yaml](vantgate.example.yaml).

   A small policy looks like this:

   ```yaml
   default: deny
   onInjection: block
   redact: [credentials, email, phone, card, kr-rrn]   # masked in everything the server returns (default: [credentials])
   tools:
     read_note:
       args:
         name: { pattern: "^[a-z0-9-]+$" }
     read_file:
       args:
         path: { under: [/home/me/project] }   # absolute paths inside the folder only, after resolving ".."
     http_get:
       args:
         url: { hosts: [api.github.com, "*.example.com"] }   # http(s) on these hosts only; no user:password@ disguise
     git_log:
       args:
         revision: { options: true }   # may start with "-" (see below)
     fetch_page: { source: true }   # untrusted input: taints the session
     send_email: { sink: true, perMinute: 10, confirm: true }   # sends data out: blocked once tainted, at most 10 a minute, the user approves each call
     run_query: { action: deny }
   ```

   A path, ref or name argument (`path`, `target`, `branch_name`, `revision`, `repo`, `files`, ...) that starts with `-` is blocked for every tool: a server that passes it to a command line such as git would read it as an option (`--output=...`, `--upload-pack=...`), which is how mcp-server-git was turned into command execution. Set `options: true` for an argument that may legitimately start with `-`.

2. Check your setup. Given a server command, `doctor` starts the server briefly and shows which tools would be allowed, blocked or hidden. For allowed tools that take paths or URLs with no limit, it prints policy lines that add `under` (the folders in the server command) or `hosts`, to paste in place of those tools' lines. It writes nothing.

   ```
   vantgate doctor -- npx -y @modelcontextprotocol/server-filesystem@<version> /home/me/project
   ```

3. Put `vantgate --` in front of the command you already use to start the server. With Claude Code:

   ```
   claude mcp add files -- vantgate -- npx -y @modelcontextprotocol/server-filesystem@<version> /home/me/project
   ```

   Or in a configuration file:

   ```json
   {
     "mcpServers": {
       "files": {
         "command": "vantgate",
         "args": ["--", "npx", "-y", "@modelcontextprotocol/server-filesystem@<version>", "/home/me/project"]
       }
     }
   }
   ```

   On Windows, commands installed by npm (`vantgate`, `npx`) are `.cmd` files and won't start without a shell. Prefix both with `cmd /c`: `claude mcp add files -- cmd /c vantgate -- cmd /c npx -y ...`. In a configuration file that is `"command": "cmd"`, `"args": ["/c", "vantgate", "--", "cmd", "/c", "npx", ...]`.

   Pin the server package to a version. Without one, `npx` fetches whatever is newest on every start, and `doctor` warns about it.

4. For a remote server, give its URL with `--url` instead of a command. Vantgate still talks to your client over stdio and sends each message to the server over Streamable HTTP (2026-07-28, or the 2025-11-25 binding with sessions). Only `https` is accepted, except for `localhost`. If the server is on your private network (an address such as `10.x` or `192.168.x`), allow that with `server.allowPrivateNetwork: true`; cloud metadata addresses are always refused.

   ```
   vantgate doctor --url https://mcp.example.com/mcp
   claude mcp add remote -- vantgate --url https://mcp.example.com/mcp
   ```

   If the server asks you to log in (OAuth), do it once through Vantgate:

   ```
   vantgate login --url https://mcp.example.com/mcp
   ```

   A page on your own computer first shows which login server the MCP server sends you to and which permissions it asks for; you continue to it from there. Vantgate checks the login server before that (`https` only, not a private address, metadata that names the right issuer, PKCE), stores the token for this one URL in its state folder, renews it when it expires, and masks it in replies. The client and the model never see it. If the server later names another login server, the login is refused until you run `vantgate logout --url ...`. The token file is encrypted and its key is kept by the system (Windows data protection, the macOS keychain, or the Linux keyring through `secret-tool`), so a copied or synced file, or a tool that can only read files, gets nothing usable; a program running as you could still ask the system for the key. A Linux machine without a keyring gets a plain file only your user can read, and `vantgate login` says so. For a login server that does not register clients itself (GitHub, for example), create a client there and pass `--client-id` and `--port`; if it came with a secret, set that in the `VANTGATE_CLIENT_SECRET` environment variable for the login. When the server later says the login lacks a permission, the call is refused and running `vantgate login` again asks for what you had plus what was missing; Vantgate never opens a login page on its own.

   If the server uses a fixed token instead, keep it in `secrets.env` and name it in the policy; it is sent as `Authorization: Bearer <token>` and is never put in the URL:

   ```yaml
   server:
     secrets: [REMOTE_TOKEN]
     bearer: REMOTE_TOKEN
   ```

5. Pin the server package to one exact release (`npx -y name@1.2.3`, `uvx name==1.2.3`, `docker run image@sha256:...`). Without a version, a package runner fetches whatever is newest on every start, so a hijacked release would run on your machine the next time. Vantgate warns when it starts such a server, `vantgate audit` and `doctor` point it out, and `server.requirePinned: true` in the policy makes vantgate refuse to start it. If the server then reports a different name or version than the one pinned on first use, its calls are blocked (`onToolChange`).

   Before it starts such a package, Vantgate also asks the public malware list at osv.dev about it, and refuses to start a release reported as malicious. It warns about a release less than 72 hours old, because a hijacked one may not be reported yet. The packages it depends on are looked up as well: for npm the versions that were or would be installed (worked out without installing anything, which can add a few seconds to a first start), for PyPI the same with `uv` when it is installed, else the versions deps.dev lists, which is missing for many recent releases. `vantgate doctor` says how many were checked. Only names and versions of public packages are sent, to osv.dev, deps.dev and npm or PyPI. If the list cannot be reached, the server starts with a warning. Turn it off with `server.malwareCheck: false`.

6. Run the server in a sandbox. Vantgate sees what a server says, not what its program does by itself; the sandbox limits that:

   ```yaml
   server:
     sandbox:
       read: [/home/me/project]
       write: [/home/me/project/out]
       network: false      # true for servers fetched by npx or uvx, or that use the internet
   ```

   The server sees the system's programs, these folders and a home folder of its own, which starts empty. It cannot read the rest of your home folder, Vantgate's settings, or reach Docker and SSH agents. Linux needs the package `bubblewrap`; macOS and Windows need nothing. If the sandbox cannot be set up, the server does not start. With `network: true` it can reach every host, your local network included. The policy applies to every server that uses it; give servers with different needs their own `--policy`.

   Its home folder holds decoy keys for AWS, GitHub and npm that work nowhere. A call that carries one of them is refused and recorded, whatever `onRiskyCall` says: no tool has a reason to read them.

   On Windows the server runs in an AppContainer, Windows' own sandbox for apps; write the folders as `C:\...` paths. Vantgate gives the container access to these folders by adding a rule for it to their access lists, and takes it back when a folder leaves the policy. A server in it never reaches programs on this computer (`localhost`), not even with `network: true`, and starts about two seconds later. A folder that may only be read cannot lie inside one that may be changed. Windows lets every container read most of your registry, so environment variables you saved with `setx` are not hidden; Vantgate warns when their names look like secrets. Programs installed under `C:\Program Files\nodejs` cannot be started from inside, so `npx` does not work there until you run once, as administrator: `icacls "C:\Program Files\nodejs" /grant "*S-1-15-2-1:(OI)(CI)RX"`. Starting a server with `node` directly works without that. Inside the container, Node cannot start another program and read its output (the call never returns).

### Checking the MCP configs on your machine

Some IDEs start the MCP servers named in a project's config file as soon as you open the folder, so a cloned repository can run code on your machine. Check a project before you open it in such an IDE, and check your own client configs with `--user`:

```
vantgate audit ~/code/some-repo
vantgate audit --user
```

It also reads the files your AI client takes instructions from: skills with their scripts, agents, commands, `AGENTS.md`, `CLAUDE.md`, Cursor rules and similar. It reports invisible text, instructions in hidden comments, scripts that are downloaded and run at once, commands that hide what they run, and keys. Instructions written openly are not judged: read a skill before you install it.

On GitHub, this shows the findings under Security > Code scanning (since 0.1.8):

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: vantgatehq/vantgate@v0.1.8
```

To show the result in your README, use the status badge of that workflow (`https://github.com/<owner>/<repo>/actions/workflows/<file>.yml/badge.svg`). For a badge that also says what was found and when, the Action's output `badge` is a [shields.io endpoint](https://shields.io/badges/endpoint-badge) file (`vantgate audit --badge` prints the same); publish it somewhere public, such as GitHub Pages, and point shields.io at it.

`vantgate audit --sarif` writes the same as a file for other tools. `audit` exits with 1 when it finds something; with `--sarif`, only for the dangerous findings. It never prints the values of secrets it finds. To put every server in a config file behind Vantgate:

```
vantgate wrap .mcp.json            # shows the new file, changes nothing
vantgate wrap .mcp.json --write    # saves it, keeping the old file as .mcp.json.before-vantgate
```

This is for one file, such as a project's; `vantgate setup` does your own client configs.

Files with comments (VS Code allows them) are refused, because a rewrite would lose the comments. A remote server that sends its own headers is left as it is: move its token to `secrets.env` and `server.bearer` first.

### Claude Code's own Bash tool

Claude Code's Bash tool does not go through an MCP server, so the proxy never sees it. The Claude Code plugin adds a hook that checks its install commands the same way: a package name the registry does not know is refused, a very new or scoped one is asked about. It runs `npx -y vantgate@<version> hook` before each Bash call that the AI makes (from the release after 0.1.8):

```
/plugin install vantgate --marketplace vantgatehq/vantgate
```

### Checking a remote server before you add it

```
vantgate probe --url https://mcp.example.com/mcp > report.md
```

This checks a remote MCP server from outside, as a client would meet it, and prints a one-page report in Markdown: whether it needs a login, how its OAuth login is set up (PKCE, how clients register), its protocol version, and, when it answers without a login, which of its tools Vantgate would hold back and which say whether they only read. It calls no tool and saves nothing. It exits with 1 when it found a problem. It does not show what the tools do when called or anything behind the login.

### What was stopped, and why

```
vantgate activity              # the last 7 days (--days <n>)
```

lists what Vantgate stopped or warned about, from the audit log: signs of an attack first, then calls your policy did not allow, each with the tools it was about and what to do if it was wrong. `vantgate ui` shows the same at the top of its page. Nothing leaves your computer.

### A report for audits

`vantgate report` turns the audit log into a Markdown report for a period (`--days`, 30 unless given): whether the log is whole (its hash chain), how far back it goes, how many calls, questions and masked secrets there were, and what was stopped, sorted by the OWASP Agentic Top 10 risks above. It is meant as evidence that the agent's tool use was recorded and checked, for example for the EU AI Act's record-keeping; it is not legal advice, and the mapping is our own reading.

### Stopping everything

```
vantgate stop
vantgate resume
```

`stop` blocks every tool call of every server that uses the same settings folder, at once and without a restart, including answers that are still on their way. It cannot undo what a tool has already done, and it does not reach servers that run without Vantgate. `vantgate ui` has a button for it.

### Switching protections on and off

```
vantgate ui
```

opens a page in your browser with a switch for each protection: blocking unlisted tools, hidden instructions and changed tools, private network addresses, each kind of data masking, starting only servers with a fixed version and none that are known to be malicious, and for every tool in your policy, blocking it, asking you before it runs, and marking what it does with data (reads your own, reads from strangers, sends out). Turning a protection off asks you to confirm. Each change is saved to `policy.yaml` (its comments are kept, and an invalid result is never written) and recorded in the audit log. Restart your MCP client to apply it. The page listens on `127.0.0.1` only and needs a token that changes every run; `--no-open` prints the address without opening a browser.

### Keys, key files and hidden commands

Before a call leaves, Vantgate looks at its arguments and asks you first when they

- carry a key or password in a known format or a value from `secrets.env`, also when it is encoded or cut into pieces,
- name a file where keys are kept: `.env`, private keys in `.ssh`, `.aws/credentials`, `.npmrc`, browser password stores and similar (not `.env.example` or public keys),
- carry a value that a tool read from such a file earlier, whatever its format and also through another server,
- change a file that is run or obeyed by itself later: shell profiles, git hooks, cron and startup folders, `authorized_keys`, and the settings of AI clients, or
- hold a command written to hide what it runs, such as `echo ... | base64 -d | sh`.

A call whose command installs an npm or PyPI package by name (`npm install`, `npx`, `pip install`, `uvx` and similar, in an argument named like a command) waits until the registry has answered. A name the registry does not know is refused: AI tools make up package names, and attackers register such names to be installed ("slopsquatting"). A scoped npm name, which may live on a company registry, and a package first published less than 30 days ago are asked about. A command with its own `--registry` or `--index-url` is not checked, and no answer from the registry lets the call go on.

You are asked about the same call once per session. Without a way to ask, the call is blocked. In the policy, `onRiskyCall: block` refuses such calls, `warn` only records them, and `risky: true` under a tool lifts the check for a tool that is meant to do this. It does not work out wildcards or names a shell puts together from variables. A key in an unknown format is noticed only when a tool read it from a key file through Vantgate, and not when it is sent in pieces: folder rules (`under`) and the sandbox are the firm limits.

### Asking the user before a call

`confirm: true` on a tool makes Vantgate ask the user before each call, through the client's own form prompt (elicitation). The question shows the tool and its arguments. On a no, the call is blocked; on a yes, it goes ahead unchanged. The yes is tied to those exact arguments with a key that only Vantgate holds, so the model can't approve its own call. When the client can't show prompts, Vantgate opens a page in your browser instead: it shows the tool and its arguments exactly, with invisible characters spelled out, and has Allow once and Deny buttons. The page is only reachable from this computer, through the address Vantgate opened, with a token that changes every run, so another web page can't approve for you. No answer before the call's time limit counts as Deny. Set `VANTGATE_NO_BROWSER=1` to refuse such calls instead, as on a Linux machine with no desktop.

To be asked about tools the policy does not list, set `askFor`: `destructive` asks before tools the server marks as destructive, `changes` before every tool it does not mark as read-only. The marks are the server's own word, so this helps against accidents, not against a server that lies. Without `askFor`, Vantgate asks before tools the server marks as destructive, as long as the server listed them so; `askFor: off` turns that off.

### Would this call be blocked?

```
vantgate explain read_file '{"path":"/home/me/.env"}'
```

`explain` puts the call through your policy and the built-in checks and prints `ALLOWED`, `ASKS YOU` or `BLOCKED` with the reason. Nothing is run. It cannot know what happens within a session: tools held back because they changed, or private data read earlier.

### Learning mode: let Vantgate suggest your policy

Writing a policy by hand is the hard part. Learning mode watches real use and writes the first draft:

```
vantgate learn --start            # for 7 days (--days <n>), tools your policy does not list are allowed and logged
vantgate learn                    # shows the suggested policy, changes nothing
vantgate learn --write            # saves it (the old one is kept as policy.yaml.before-learn) and ends learning mode
```

Every other protection stays on while it learns, and learning ends by itself when the time is up, after which unlisted tools are blocked again. The suggestion adds the tools that were really used and marks each by its name: tools that send data out become `sink`, tools that read outside content become `source`, tools that delete or run things get `confirm`, and tools that write files get `backup`. Only tool names are logged, never arguments, so review the suggestion before you save it.

### Undoing what the AI changed

Give a tool `backup: true` and Vantgate copies every file its arguments name before the call reaches the server (the first time a file is named in a session). Then:

```
vantgate changes                  # sessions with recorded changes
vantgate changes <session>        # the files in one session
vantgate rollback                 # what rolling back the latest session would do, changes nothing
vantgate rollback --write         # restores changed or deleted files and removes files the session created
```

If a backup fails, the call is blocked rather than sent unprotected. Vantgate never changes or deletes your files on its own; only a rollback you run does. Backups work for local servers only, cover files up to 20 MB, and are kept in the state folder.

### Signed policy packs

Presets and extra detection rules come in a pack signed with the Vantgate maintainers' Ed25519 key. `vantgate init --preset` and the proxy only use a pack whose signature checks out against the key built into Vantgate, and a tampered installed pack stops the proxy from starting.

```
vantgate pack                     # the pack in use
vantgate pack update              # downloads the latest pack from the GitHub release
vantgate pack install <file>      # installs a pack file
```

A pack is installed only if it is newer than the one in use.

### Adding a classifier

The built-in rules catch only wording they list. For more, put a local prompt-injection classifier in the policy; it judges every result the rules pass:

```yaml
classifier:
  command: [python, /path/to/vantgate/examples/prompt-guard.py, meta-llama/Llama-Prompt-Guard-2-86M]
  timeoutSeconds: 10
```

The command is run without a shell. It reads `{"id": 1, "text": "..."}` lines and answers `{"id": 1, "malicious": true}` or `false`. A result it flags, or does not answer in time, is blocked. `examples/prompt-guard.py` runs a Hugging Face model on your computer (`pip install transformers torch`); `node scripts/measure-classifier.mjs <command...>` shows how much of the test corpus a classifier catches.

## Secrets

If a server needs an API token, put it in `secrets.env` in the state folder, not in your project's `.env`.

```
# <state folder>/secrets.env
GITHUB_TOKEN=ghp_...
```

```yaml
# policy.yaml
server:
  secrets: [GITHUB_TOKEN]   # passed to the server only, and masked in anything it returns
  env: [GITHUB_API_URL]     # other environment variables to pass through as they are
```

The server receives only the basic variables it needs to run (such as `PATH`) plus the ones you list. Anything else in the shell that started Vantgate, such as cloud credentials, stays behind.

## Files in the state folder

- `audit.jsonl`: the decision log. One line per decision with the tool name, allow or block, and the reason. Argument values are never logged. Each line contains the hash of the line before it. Every 20 MB it goes on in a new file (`audit.1.jsonl` is the oldest); nothing is deleted.
- `private-prints.txt` and `private-key.json`, only with a tool marked `private`: keyed fingerprints of what those tools returned, not the text, so another server's sending tool can recognize it. The key is encrypted by the system where it can be. Fingerprints older than the session are ignored, and an old file is deleted at the next start.
- `key-prints.txt`, only after a tool read a file where keys are kept: keyed hashes of its secret values, made with the same `private-key.json`, so a later call that carries one is recognized.
- `audit.jsonl.head`: the hash of the last line and the line count, so truncation is detected too.
- `pins-*.json`: hashes of the approved tool definitions and of the server's name and version, and of tools held back because they changed or were added. `vantgate pins -- <server command>` lists the held-back tools; after reading a tool in the server, `vantgate pins --accept <tool> -- <server command>` approves exactly the definition that was held back. A server whose name or version changed is approved by deleting its pins file.
- If another server in the same state folder already offers a tool with the same name, the audit log and `vantgate doctor` warn about it (tool shadowing: calls meant for one server may reach the other). The name alone is only a warning. A new tool whose description also repeats the other server's is held back until you approve it with `vantgate pins --accept`; the same package started twice, or in another version, is not.

To check that the log hasn't been altered:

```
vantgate verify-log
```

This shows careless changes. A program that may write to the state folder could rebuild the whole log so that it fits again. To notice that, make a signed receipt now and then and keep it somewhere else:

```
vantgate verify-log --sign > receipt.json      # keep this off this computer
vantgate verify-log --against receipt.json     # was anything up to that moment changed?
```

The receipt holds the time, the number of lines, a hash and a signature, nothing from the log itself. The signing key (`log-key.json`) is encrypted by the system where it can be. What was written after the latest receipt is not covered.

The audit log is always on. To send it to a log system, `vantgate export-log` prints it as OpenTelemetry logs in the OTLP/JSON encoding, one record per line, which an OpenTelemetry Collector accepts at `/v1/logs`.

Vantgate won't start if the policy file or the state folder is inside the project folder (where Vantgate was started) or inside a folder named in the server command, because the server could then edit them and switch the checks off.

## Feedback

Tell us how Vantgate works for you, what got in the way and what is missing:

```
vantgate feedback              # opens a short GitHub form with your version and OS filled in
vantgate feedback --bug        # the bug form; also --false-positive and --feature
```

Nothing is sent until you submit the form, and you see everything in it first. You can also open
the forms directly: https://github.com/vantgatehq/vantgate/issues/new/choose

## Reporting bugs

When Vantgate itself hits an internal error, the error is recorded in a local bug database (`bugs.sqlite`) in the state folder. Repeats of the same bug are counted on one row. Only the error type, a scrubbed message (quoted text, paths and long tokens removed), and function names with line numbers inside Vantgate's own code are stored. Message contents, tool arguments, the policy, environment variables and secrets are never stored, and nothing is sent anywhere unless you turn sharing on.

```
vantgate bugs                          # list recorded internal errors
vantgate bug-report -- <server command>   # diagnostic report to paste into an issue (home folder and user name masked)
```

### Optional bug sharing (off by default)

If you turn it on, recorded internal errors are sent to the project's bug collector. This happens once in the background when the proxy starts; a failure never affects the proxy, and unsent records are retried on the next start.

```
vantgate bugs share on --endpoint https://<collector address>
vantgate bugs send     # send now
vantgate bugs share off
```

What is sent is exactly what `vantgate bugs` shows: the error type, the scrubbed message, function names and line numbers in Vantgate's code, the Vantgate and Node versions, the OS name, the count, first and last seen times, and a random install ID (stored in `bug-sharing.json`) used to count how many installs hit the same bug. The policy, audit log, paths, environment variables and server commands are never sent. The collector accepts only https (local addresses excepted) and checks and scrubs everything it receives again. Its code is in `server/` in this repository.

Please file bugs through the [issue forms](https://github.com/vantgatehq/vantgate/issues/new/choose) with the `bug-report` output attached. If something that should be blocked gets through, please report it [privately](https://github.com/vantgatehq/vantgate/security/advisories/new) instead.

Vantgate fails closed. On an internal error it drops the message in question, and on an unexpected error it stops the server and exits.

## Development

Inside the repository you can run the source directly with `node src/cli.ts ...`, no build step needed.

```
npm test           # unit, attack regression, fuzzing and end-to-end tests
npm run test:dist  # end-to-end tests against the built dist/
npm run typecheck
ADMIN_TOKEN=<24+ characters> node server/main.ts --port 8787 --db collected.sqlite   # bug collector
npm pack           # build the package (only dist/ and the example policy are included)
```

## License

From the next release on, Vantgate is under the [Functional Source License 1.1, MIT Future License](LICENSE.md) (FSL-1.1-MIT):

- You may use, copy and change it for any purpose except offering it, or a product built from it, as a competing commercial product or service. Using it inside your company, for your own work, for research or for teaching is allowed.
- Each version becomes MIT-licensed two years after its release.
- Versions up to and including 0.1.6 stay under the MIT license they were released with.

If you find a way around Vantgate, please report it privately as described in [SECURITY.md](SECURITY.md).
