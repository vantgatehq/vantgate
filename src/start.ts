#!/usr/bin/env node
// What npm installs as `vantgate`. An old Node stops while it loads cli.ts, before any line of it runs, so only a
// file with no imports can say why. A Node that is a little too old still gets through; `vantgate doctor` names it.
const [major = 0, minor = 0] = process.versions.node.split('.').map(Number);
const old = major < 22 || (major === 22 && minor < 18);
const hook = !old && process.argv.length === 3 && process.argv[2] === 'hook';
let call = '';
try {
  if (hook) {
    const parts: Buffer[] = [];
    let size = 0;
    // As in hookcmd.ts, which is not loaded yet: whatever is wrong with it, the call must be known here.
    for await (const c of process.stdin) if ((size += c.length) <= 32e6) parts.push(c);
    call = Buffer.concat(parts).toString();
    await (await import('./hookcmd.ts')).hookCommand(call);
  } else {
    // Before cli.ts, which may not load, or may load without the broken file and say that all is well.
    if (process.argv[2] === 'doctor') await sayBroken();
    await import('./cli.ts');
  }
} catch (e) {
  if (old) {
    console.error(`vantgate: needs Node.js 22.18 or newer, and this is ${process.versions.node}. Install the current version from https://nodejs.org, open a new terminal, then run: npm install -g vantgate`);
    process.exit(2);
  }
  // hookCommand sets the code when it has answered.
  if (hook && process.exitCode === undefined) await answerBroken(call);
  await sayBroken();
  throw e;
}

async function sayBroken() {
  const files: string[] = await import('./files.ts').then((m) => m.brokenFiles()).catch(() => ['files.js']);
  if (!files.length) return;
  console.error(`vantgate: ${files.length} of its own files missing or broken (${files.slice(0, 5).join(', ')}${files.length > 5 ? ', ...' : ''}). To repair it: npm install -g vantgate`);
  process.exit(1);
}

/** A client lets a command run when its hook fails, so when files of this package are missing or broken the question comes from here. */
async function answerBroken(text: string) {
  let input: any;
  try {
    input = JSON.parse(text);
  } catch {}
  // Of the other events the hook is only told, and what it prints there reaches the model.
  if ((input && !/^(Bash|PowerShell)$/.test(input.tool_name)) || /^(UserPromptSubmit|PostToolUse)/.test(input?.hook_event_name)) return;
  // Codex, whose input has a turn_id, runs the command when a hook answers "ask" (see hook.ts).
  const permissionDecision = input?.turn_id === undefined ? 'ask' : 'deny';
  const next = permissionDecision === 'ask' ? '' : ' Codex cannot ask the user about it, so it was stopped. Show the user the command: if they want it, they can run it in their own terminal.';
  const permissionDecisionReason = `${next ? '' : 'Vantgate: allow this command? Say no if unsure.\n'}Vantgate could not check this command (its own files are missing or broken; to repair it: npm install -g vantgate).${next}`;
  // An answer that nobody got must not end as if it was given: with 2 a client does not run the command.
  await new Promise<void>(() => process.stdout.write(`${JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision, permissionDecisionReason } })}\n`, (e) => process.exit(e ? 2 : 0)));
}
