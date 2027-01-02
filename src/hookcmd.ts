// What `vantgate hook` runs. start.ts loads this file alone: it runs before shell commands, and all of cli.ts takes a third longer to load.
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { openAudit } from './audit.ts';
import { openCrashNotes } from './feedback.ts';
import { hookAnswer, logged, typed } from './hook.ts';
import { openAsked } from './listed.ts';
import { allowTyped, chatOf, logTo, outputAnswer, stateFolder } from './output.ts';
import { openAddressMemory } from './private.ts';

// What no code expected, as in cli.ts, which has its own handlers in place before these when it loads this file.
const crashNote = openCrashNotes((() => {
  try {
    return JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8')).version;
  } catch {
    return 'unknown';
  }
})());
// Whether a shell command waits for the answer; of the other events the hook is only told.
let waiting = false;
const crashed = (where: string) => (error: unknown) => {
  console.error(error);
  const note = crashNote(error, `hook.${where}`);
  if (note) console.error(`\nvantgate: this is an error in vantgate itself. ${note}`);
  if (!waiting) process.exit(1);
  // A client lets a command run when its hook ends with any other code. With this one it does not, and shows the text.
  console.error('Vantgate could not check this command (an error in Vantgate).');
  process.exit(2);
};
process.on('uncaughtException', crashed('uncaughtException'));
process.on('unhandledRejection', crashed('unhandledRejection'));

async function stdin() {
  const parts: Buffer[] = [];
  let size = 0;
  // What is longer than any command is cut off, so it cannot be read and the user is asked.
  for await (const c of process.stdin) if ((size += c.length) <= 32e6) parts.push(c);
  return Buffer.concat(parts).toString();
}

/** One call as the client sends it on stdin; start.ts has read it already, so that it can answer when this file fails. Ends the program. */
export async function hookCommand(given?: string) {
  const text = given ?? (await stdin());
  const dir = stateFolder();
  let prompt = false;
  let ran = false;
  let input: any;
  // For `vantgate activity`. A log that cannot be written changes nothing about the answer.
  const log = (entry: Record<string, unknown>) => {
    if (dir === undefined) return;
    try {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      // The id is the client's own text, so only a hash of it is kept.
      const ask = entry.event === 'confirm' ? createHash('sha256').update(String(input.tool_use_id)).digest('hex').slice(0, 12) : undefined;
      openAudit(join(dir, 'audit.jsonl'))({ tool: input.tool_name, ...entry, ask, via: 'hook' });
    } catch {}
  };
  try {
    input = JSON.parse(text);
    if (/^(UserPromptSubmit|BeforeAgent|beforeSubmitPrompt)$/.test(input?.hook_event_name)) prompt = true;
    ran = /^PostToolUse(Failure)?$/.test(input?.hook_event_name);
    const shell = /^(Bash|PowerShell)$/.test(input?.tool_name);
    // The call ran, so the user said yes if there was a question about it. Not when the user stopped it.
    if (ran && shell && input.is_interrupt !== true) log({ event: dir !== undefined && openAsked(dir, input)?.ran() ? 'confirm' : 'call', decision: 'allow' });
    // What the user typed: an address in it is the user's own, so sending to it is not asked about. Prints nothing: output would reach the model.
    const own = prompt ? typed(input) : undefined;
    if (own && dir !== undefined) {
      // Nobody types in "claude -p", in which the AI could go on with this very chat: claude -p -c < file.
      if (process.env.CLAUDE_CODE_ENTRYPOINT !== 'sdk-cli') allowTyped(own, dir, chatOf(input));
      openAddressMemory(dir, 0).trust?.(own);
    }
  } catch {
    // an address not remembered is asked about; a call that cannot be read is answered below
  }
  if (input?.hook_event_name === 'SessionStart') {
    // systemMessage is shown to the user and does not reach the model.
    const systemMessage = typeof input.cwd === 'string' ? (await import('./opened.ts')).openedText(input.cwd, dir) : undefined;
    if (systemMessage) await new Promise<void>((done) => process.stdout.write(JSON.stringify({ systemMessage }) + '\n', () => done()));
    process.exit(0);
  }
  const after = ran || /^(AfterTool|beforeReadFile|postToolUse(Failure)?)$/.test(input?.hook_event_name);
  waiting = !prompt && !after;
  const out = after ? await outputAnswer(input, logTo(dir, input), dir) : prompt ? undefined : await hookAnswer(text, undefined, dir);
  // Half an answer would let the call go on, so exit only when all of it is written.
  if (out) await new Promise<void>((done) => process.stdout.write(JSON.stringify(out) + '\n', (e) => (e ? crashed('answer')(e) : done()))); // an error: nobody got it
  waiting = false;
  process.exitCode = 0; // answered, for start.ts
  if (out && input && !after) {
    const entry = logged(out);
    // Also what was asked for want of an answer in time, so that the user's yes to it is known.
    if (entry.decision === 'ask' && dir !== undefined) openAsked(dir, input)?.asked([]);
    log(entry);
  }
  process.exit(0);
}
