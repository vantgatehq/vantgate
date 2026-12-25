# What stays the same between versions

This is a draft for 1.0. Until 1.0.0 is released, anything may still change; the CHANGELOG says what did.

## From 1.0.0 on

These do not change in a way that breaks you without a new major version (2.0.0):

- **The policy file.** A policy file that loads today loads in every later 1.x version and means the same. New settings may be added; they are off or keep today's behavior unless you write them. The `version` line goes up only when an older program would read a file wrongly, and that is a major version. A test reads the policy files of earlier releases on every run and compares every setting, and which sample calls pass, with what the last release made of them. A file with a setting that is newer than the program is refused, not half applied: the program says which setting it does not know.
- **The stable commands and their options**: the proxy itself (`vantgate -- <server command>` and `vantgate --url <url>`), `setup`, `doctor`, `learn`, `ui`, `activity`, `pins`, `audit`, `stop` and `resume`. `vantgate` alone prints the list, with the stable ones first.
- **Files in the state folder.** A newer 1.x version reads the pins, logins and audit log an older 1.x version wrote. You do not have to approve your tools again after an update. A test reads the pins and the audit log that release 0.1.10 wrote, on every run; stored logins are not covered by it, because they are encrypted for one computer.
- **The audit log.** Events and fields are added, never removed or given a new meaning; the table below lists them. Skip an event or a field you do not know. The text in `reason` is for people and may be reworded. `vantgate verify-log` checks logs written by any 1.x version.
- **What programs read on stdout**: `vantgate --version` (the version alone), `vantgate audit --sarif` (SARIF 2.1.0, with the rule ids `vantgate/dangerous`, `vantgate/risky` and, since 0.1.19 and only as a note, `vantgate/runs-by-itself`), `vantgate audit --badge` (a shields.io endpoint badge) and `vantgate learn` (a policy file; what it says to you goes to stderr).
- **Exit codes of the stable commands**, in the table below.

| Exit code | When |
| --- | --- |
| 0 | Success. `audit`: nothing found. `audit --sarif`: nothing dangerous found. `audit --badge`: always. |
| 1 | `doctor` found a failure. `audit` found something. `setup` could not change a file. The proxy could not find the server's program, or stopped a running server whose package turned out to be malicious. |
| 2 | The command line is wrong, or the proxy does not start: a policy that does not load, a server package known to be malicious, server code that looks like a malware loader. |
| 70 | The proxy stopped because of an error of its own. |

Otherwise the proxy ends with the exit code of the server.

### Audit log events

`audit.jsonl` has one JSON object per line. Every line has `ts` (UTC time), `event` and `prev` (the hash of the line before). Lines written by the proxy also have `program` (the server they are about). `decision` is `allow`, `warn`, `ask` or `block`. A field that does not apply is left out. `notRecorded` counts the lines that could not be written before this one, and `halfLineRemoved` the bytes of an unfinished line taken out before it.

| Event | When | Fields |
| --- | --- | --- |
| `start` | The proxy starts | `version`, `policy` (start of the file's SHA-256), `server`, `env` (names), `learning`, `sandbox`, `policyId` and `pinsId` (hashes of the names of the policy file and the pins file), `pins` (a hash of the approved tools), `unconfirmed` (the settings are not the ones used last, and the user has not said yes to them) |
| `pins` | The approved tools changed: a first list, a tool the policy names | `pinsId`, `pins` |
| `server` | Something about the server itself: its package, its code, its name or version, its instructions | `decision`, `reason`, `package`, `reports`, `signs`, `rules` |
| `tools` | The server listed its tools | `names`, `reads` (those the server says only read) |
| `list` | A tool, or another list entry, was held back or warned about | `tool`, `method`, `decision`, `reason`, `rules` |
| `call` | A tool call was let through, warned about or blocked | `tool`, `method`, `decision`, `reason`, `learning`, `via` (`hook`: a shell command the hook of the Claude Code plugin looked at) |
| `confirm` | The user was asked about a call, or answered | `tool`, `decision`, `reason`, `via` |
| `project` | The user let a tool change the other files of a project until the app closes | `tool`, `decision` |
| `result` | An answer set off detection | `tool`, `method`, `decision`, `rules` |
| `redact` | Secrets or personal data were masked in an answer | `from`, `kind`, `count` |
| `timeout` | The server did not answer in time | `tool`, `method` |
| `request` | A request of the client was blocked | `method`, `decision`, `reason` |
| `server-request` | A request of the server was blocked | `method`, `decision`, `reason` |
| `notification` | A notification of the server set off detection | `decision`, `rules` |
| `drop` | A message was thrown away | `from`, `method`, `reason` |
| `decoy` | A call carried a planted decoy key | `tool` |
| `backup` | Files were copied before a call | `tool`, `files`, `notCopied`, `session`, `skipped`, `decision`, `reason` |
| `rollback` | `vantgate rollback` put files back | `session`, `files` |
| `stop` | `vantgate stop` or the settings page stopped all calls | `via` |
| `resume` | Calls work again | `via` |
| `stopped` | A call was blocked because of `vantgate stop` | `tool`, `method`, `decision` |
| `policy-change` | Vantgate changed the policy or the pins for you | `via`, and what changed |
| `pack` | A rule pack was installed | `version`, `key` |
| `crash` | An error inside Vantgate | `where`, `reason` |
| `log-changed` | The log did not end where the last write left it; `verify-log` reports it from then on | `reason` |
| `unreadable` | Only in `export-log`: a damaged line stands here | |

## What may change in any version

- **What detection catches.** Rules are added and fixed. A text that passed may be held back after an update, and a false alarm may go away. If a rule gets in your way, `onInjection: warn` lets text through and still logs it.
- **The wording of messages** for people, on stderr and in block notices. Do not parse them; read the audit log.
- **Experimental commands**, listed as such by `vantgate`. They may change or go away in a minor version, and the CHANGELOG says so.
- **Defaults that make things safer.** A default may get stricter in a minor version when leaving it would keep a known attack open. The CHANGELOG names the setting that brings the old behavior back.

## Versions of other things

- **Node.js**: the versions in `engines` in `package.json` (22.18 or later today). Support for a Node.js version ends only in a major version, or after Node.js itself stops supporting it.
- **MCP**: protocol versions 2025-06-18, 2025-11-25 and 2026-07-28. Methods Vantgate does not know are blocked, so a newer protocol version needs a newer Vantgate.
- **Systems**: Windows, macOS and Linux. Each release is tested on all three.
