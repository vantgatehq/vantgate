# What Vantgate does with your data

Vantgate runs on your computer, between your MCP client and one MCP server. It has no account, no usage statistics and no server of its own that it reports to. This page lists every place where data is stored or leaves the computer, so you can check it against the code (`src/`).

"State folder" below means `%APPDATA%\vantgate` on Windows, `~/Library/Application Support/vantgate` on macOS and `~/.local/state/vantgate` on Linux (or `$XDG_STATE_HOME/vantgate`), or the folder you set with `--dir` or `VANTGATE_HOME`.

## What stays on your computer

| What | Where | What it holds | What it does not hold | How long |
|---|---|---|---|---|
| Audit log | `audit.jsonl` (older parts: `audit.1.jsonl`, ...) | Time, event, method, tool name, the decision, the reason, the names of the rules that matched, the names of environment variables passed to the server, the server command with secrets replaced by `[hidden]` | Tool arguments, tool results, values of environment variables, policy patterns | Until you delete it. A new part starts at 20 MB; old parts are not removed |
| Tool list | `pins-<hash>.json` | A hash of each tool's definition, the words and the first 600 characters of its description, its parameter names, the server command without secrets | Parameter types and the rest of the definition | Until you delete it |
| Policy last used | `used-<hash>.yaml` | A copy of your policy file, to show what changed in it | | Replaced when you agree to a change; delete it when you like |
| Login to a remote server | `login-<hash>.json` | The access and refresh token for one server address | Your password | Until `vantgate logout`. Encrypted with a key the system keeps; a plain file only with `--plain-file` |
| Secrets you pass to the server | `secrets.env` | What you wrote there | | Until you delete it. Vantgate only reads it |
| File backups | `changes/<session>/` | A copy of each file (up to 20 MB) that a tool marked `backup: true` was about to change, and its path | Files of tools without `backup: true` | Until you delete the folder. Vantgate does not remove old backups by itself |
| Known packages | `known-packages.txt` | Names of public packages that calls installed and a registry knew, to go by when it does not answer, and which of them npm's counter was asked about | Names the registry did not know, versions, when or by which call | Until you delete it |
| Questions about installs | `asked-packages.jsonl` | Package names the plugin's hook asked you about; for a project that runs code of its own, a hash of its folder and of what would run; for another command it asked you about, the kind of risk and a hash of the command. With the time, the ids of the Claude Code session and call, and whether the call ran | The command itself, the project's folder or scripts in readable form | A package name counts for one day, a project until something else would run; the file is emptied at 1 MB |
| Notices about projects | `opened/` | With the Claude Code plugin, a file for each project folder that has something to tell or has servers in `.mcp.json`: hashes of what you were told and of how each server is started. No paths, names or text. |
| Memory of private data | `private-prints.txt`, `key-prints.txt`, `address-prints.txt`, `address-trusted.txt`, `private-key.json` | Keyed hashes of pieces of what `private` tools and key files returned, and of the e-mail addresses, links and bank accounts in tool results | The text or the keys themselves; the hashes cannot be turned back into them | Until you delete them |
| Session marks | `taint.json`, `stopped`, `warned-<number>` | A time and the server command without secrets; the last one is empty | | Replaced on the next session |
| Bug records | `bugs.sqlite` | When Vantgate itself fails: the error type, the message with quoted text and long tokens removed, shortened stack lines, a count | Paths, arguments, results, environment | Until you delete it |
| Your choice about bug sharing | `bug-sharing.json` | On or off, the address you gave, a random install id | | Until you delete it |
| Key for log receipts | `log-key.json` | The key `vantgate verify-log --sign` signs with, encrypted with a key the system keeps where it can be | | Until you delete it |
| Decoy keys | `sandbox/<name>/` | Random keys that work nowhere, placed in the sandbox's home folder | Any real key | Until you delete the folder |

The state folder is created for your user only (mode `0700`; on Windows it is under your profile). A folder you made yourself is closed to other accounts at the next `vantgate` command, and refused when something in it belongs to another account; on Windows, a folder outside your profile (`--dir`) is closed when vantgate makes it, and one that was there before is only reported. Another program that runs as you can read it. A proxy cannot protect against that.

## What leaves your computer

| When | Goes to | What is sent | How to turn it off |
|---|---|---|---|
| Every message | The MCP server you configured | What your client sends, after the policy allowed it | It is the server you chose; remove it from the client config |
| At start, for a server run with `npx`, `uvx` or `docker` | `api.deps.dev`, `api.osv.dev`, `registry.npmjs.org`, `pypi.org` | The server package's name and version, and those of the packages it depends on. Nothing is sent for a package that your own settings or the command itself take from another registry (`.npmrc`, `--registry`, `pip.conf`, `--index-url` and the like, as below), unless its name is one that is known to be public. What only a file of the project says does not count here, or a project could turn the malware check off | `server.malwareCheck: false` in the policy |
| When a call installs a package | `registry.npmjs.org`, `api.npmjs.org`, `pypi.org`, `crates.io` | The package names in that call, and the names in the file it installs from (`package.json`, a requirements file, `pyproject.toml`) that no lock file holds yet; when a release is less than a day old, also the version before it, to see whether that one is still there and has a known security hole. npm is also asked whether it lists the release as malware, with the name and the version, and npm's download counter `api.npmjs.org` how often a package that is not widely known was downloaded last week, with the name. A name is not sent when the project, your settings or the environment name another registry for it (`.npmrc`, `npm_config_registry`, `npm_config_@scope:registry`, the settings of pnpm, Yarn and bun, `pip.conf`, `PIP_INDEX_URL`, `uv.toml`, the sources in `pyproject.toml` and `Pipfile`, `.cargo/config.toml`, an index in the file itself other than those of PyPI and PyTorch). A private name with no such setting is sent, as `npm install` itself would send it | `server.packageCheck: false` in the policy |
| `vantgate login` | The login server that the MCP server names | The login itself, in your browser | Do not log in; use `server.bearer` |
| `vantgate pack update` | `github.com` (this project's releases) | A plain download, nothing about you | Do not run it |
| `vantgate bugs share on --endpoint ...`, then `vantgate bugs send` or the next start | The address you give | The bug records above and a random install id | It is off until you run that command; `vantgate bugs share off` |
| A `classifier.command` you set | The program you named, on your computer | The text of tool results | Remove `classifier` from the policy. If that program calls an outside service, the text goes there: that is the program's doing, so check it |
| `vantgate probe --url ...` | The address you give | Ordinary MCP requests, to check that server from outside | Do not run it |
| `vantgate hook` (a Claude Code hook you install yourself) | `registry.npmjs.org`, `api.npmjs.org`, `pypi.org`, `crates.io` | The package names in an install command, and for npm the version, to see whether npm lists it as malware | Do not install the hook |
| `vantgate report`, `vantgate export-log`, `vantgate bug-report`, `vantgate bugs`, `vantgate feedback`, and the link shown after an internal error | Nowhere | They print text or a link. You decide what to paste or send | |

Nothing else is sent. There is no update check and no usage count. The number of installs we know is the public download count of the npm registry. Behind a company proxy (`HTTPS_PROXY`) these connections go through it; it sees the host names, not the content.

## What we cannot see

We, the maintainers, receive nothing from your installation unless you turn on bug sharing with an address of ours or paste a report into an issue. We cannot see your policy, your audit log, your tool calls or your files.

## Personal data in tool results

A server may return personal data (an email address, a phone number, a card number, a Korean resident registration number). With `redact:` in the policy Vantgate masks the listed kinds before the model sees them. This is pattern matching: a kind you did not list, or a format the patterns do not know, passes. It is a help, not a guarantee, and it does not make a deployment compliant with a privacy law by itself.

## To remove everything

Run `vantgate setup --undo --write` to restore your client configs, `vantgate logout --url ...` for each login, then delete the state folder.
