# What stays the same between versions

This is a draft for 1.0. Until 1.0.0 is released, anything may still change; the CHANGELOG says what did.

## From 1.0.0 on

These do not change in a way that breaks you without a new major version (2.0.0):

- **The policy file.** A policy file that loads today loads in every later 1.x version and means the same. New settings may be added; they are off or keep today's behavior unless you write them. The `version` line goes up only when an older program would read a file wrongly, and that is a major version. A test loads the policy files of earlier releases on every run.
- **The stable commands and their options**: the proxy itself (`vantgate -- <server command>` and `vantgate --url <url>`), `setup`, `doctor`, `learn`, `ui`, `activity`, `pins`, `audit`, `stop` and `resume`. `vantgate` with no known command prints the list, with the stable ones first.
- **Files in the state folder.** A newer 1.x version reads the pins, logins and audit log an older 1.x version wrote. You do not have to approve your tools again after an update. A test reads the pins and the audit log that release 0.1.10 wrote, on every run; stored logins are not covered by it, because they are encrypted for one computer.
- **The audit log.** Fields are added, never removed or given a new meaning. `vantgate verify-log` checks logs written by any 1.x version.
- **Exit codes of the stable commands**: 0 for success; 2 when the command line is wrong or the proxy cannot start (a policy that does not load, for one); 1 when `vantgate doctor` finds a failure.

## What may change in any version

- **What detection catches.** Rules are added and fixed. A text that passed may be held back after an update, and a false alarm may go away. If a rule gets in your way, `onInjection: warn` lets text through and still logs it.
- **The wording of messages** for people, on stderr and in block notices. Do not parse them; read the audit log.
- **Experimental commands**, listed as such by `vantgate`. They may change or go away in a minor version, and the CHANGELOG says so.
- **Defaults that make things safer.** A default may get stricter in a minor version when leaving it would keep a known attack open. The CHANGELOG names the setting that brings the old behavior back.

## Versions of other things

- **Node.js**: the versions in `engines` in `package.json` (22.18 or later today). Support for a Node.js version ends only in a major version, or after Node.js itself stops supporting it.
- **MCP**: protocol versions 2025-06-18, 2025-11-25 and 2026-07-28. Methods Vantgate does not know are blocked, so a newer protocol version needs a newer Vantgate.
- **Systems**: Windows, macOS and Linux. Each release is tested on all three.
