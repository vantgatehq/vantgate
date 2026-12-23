# Security policy

한국어: [SECURITY.ko.md](SECURITY.ko.md)

## Supported versions

| Version | Security fixes |
|---|---|
| The newest 0.1.x release | Yes |
| Older ones | No, please update |

## Reporting a vulnerability

If you found a way around Vantgate, tell us privately before you open a public issue. A way around means one of these:

- a call that should be blocked reaches the server
- text that should be hidden reaches the model
- a secret leaks
- the audit log can be changed without the change being noticed

Report it with GitHub's private security reporting: https://github.com/vantgatehq/vantgate/security/advisories/new

It helps if the report has:

- the Vantgate version and the policy file, with secrets removed
- how to reproduce it, if possible in a form that fits `ATTACKS` in `test/attacks.test.ts`
- the effect: what leaks or what is bypassed

What Vantgate stores and what leaves your computer is listed in [PRIVACY.md](https://github.com/vantgatehq/vantgate/blob/main/PRIVACY.md).

## Out of scope

- Getting past the rule-based detection by rewording text. This is a known limit (see VERIFICATION.md). Wordings that are common in real attacks are still welcome as rule proposals.
- A user account that is already taken over, when Vantgate runs as that user.
