---
description: Put the MCP servers of this computer's AI clients (Claude Code, Claude Desktop, Cursor, Gemini CLI, Windsurf, VS Code, GitHub Copilot, Cline, Codex) behind Vantgate, so their tool calls are checked and logged. Use when the user asks to set up or install Vantgate, or to take it out again.
disable-model-invocation: true
argument-hint: "[undo]"
---

# Set up Vantgate

Vantgate is a security proxy that runs in front of MCP servers. `vantgate setup` rewrites the user's own MCP client
config files so that every server starts behind it, and keeps each old file next to the new one. This changes how the
user's tools start, so nothing is written before the user has seen the plan and said yes.

If the user's argument is `undo`, do the same steps with `--undo` added to every `setup` command and skip step 4.

1. Show the plan. This changes nothing:

   ```
   node "${CLAUDE_PLUGIN_ROOT}/run.mjs" setup
   ```

   Give the user its output as it is: which servers would be put behind Vantgate, which are left alone and why, and
   where the policy file would be created. If it says there is nothing to change or that no server was found, say so
   and stop.

2. Ask the user whether to go on. Do not go on without a clear yes.

3. Install the command the clients will start, then write:

   ```
   npm install -g vantgate@0.1.19
   vantgate setup --write
   ```

   Claude Code is running while you do this and rewrites its own config file from time to time. Run
   `vantgate setup` once more without `--write`. If it still lists a server that "would be put behind vantgate",
   the change did not hold: tell the user to quit Claude Code and run `vantgate setup --write` in a terminal.

4. Check that every server still starts:

   ```
   vantgate doctor
   ```

   Report its `[warn]` and `[FAIL]` lines and what each asks for. Lines about servers that are "not behind vantgate"
   matter most: those servers are not checked.

5. Tell the user, in this order:
   - Restart Claude Code and the other clients. Until then the servers that are already running are not behind Vantgate.
   - The new policy is in learning mode for 7 days: tools are allowed and logged, every other protection is on. After a
     few days of normal use, `vantgate learn` suggests which tools to allow.
   - To go back: `/vantgate:setup undo`, or `vantgate setup --undo --write`. Turning off or uninstalling this plugin does
     not take the servers out, and removing the `vantgate` command before the undo leaves them unable to start.

   After an undo, tell the user instead to restart the clients, and that `npm uninstall -g vantgate` and
   `/plugin uninstall vantgate` remove the rest if they want that.

Rules:
- Never edit an MCP config file or the policy file yourself. Only `vantgate setup` changes them.
- Never print or copy the contents of `secrets.env` or of a config file's `env` values.
- This covers the user's own config files. A project's `.mcp.json` is not touched; for that, show
  `vantgate wrap .mcp.json` and let the user decide.
