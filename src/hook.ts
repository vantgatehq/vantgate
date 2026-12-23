// `vantgate hook`: a PreToolUse hook for the shell of Claude Code (Bash, and PowerShell on Windows) and Codex, which never passes through an MCP proxy.
// It refuses installs of package names the registry does not know and asks about very new ones (see invented.ts).
// Prints the hook's JSON answer, or nothing to let the call go on.

import { lookUp, type Fact } from './invented.ts';
import { allNames, MOST } from './listed.ts';
import { netFetch } from './netproxy.ts';

export async function bashHook(input: unknown, doFetch: typeof fetch = netFetch): Promise<object | undefined> {
  const i = input as { cwd?: unknown; turn_id?: unknown; tool_name?: unknown; tool_input?: { command?: unknown } } | null;
  if ((i?.tool_name !== 'Bash' && i?.tool_name !== 'PowerShell') || typeof i.tool_input?.command !== 'string') return undefined;
  // Not vantgate itself: this hook is that package already running, and its own skills (/vantgate:setup) would be asked about for its first 30 days.
  const wanted = allNames({ command: i.tool_input.command }, typeof i.cwd === 'string' ? i.cwd : process.cwd()).filter((w) => !(w.ecosystem === 'npm' && w.name === 'vantgate')).slice(0, MOST);
  const facts: Fact[] = await Promise.all(wanted.map(async (w) => {
    const f = await lookUp(doFetch, w);
    // A scoped npm name may live on a company's own registry.
    return f === 'missing' && w.name.startsWith('@') ? 'new' : f;
  }));
  const named = (f: Fact) => wanted.filter((_, k) => facts[k] === f).map((w) => `${w.name} (${w.ecosystem})`).join(', ');
  const answer = (permissionDecision: 'deny' | 'ask', permissionDecisionReason: string) => ({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision, permissionDecisionReason } });
  if (facts.includes('missing')) return answer('deny', `Vantgate: ${named('missing')} does not exist in its registry. AI tools make up package names, and attackers register them. Check the right name before installing.`);
  // Codex, whose hook input has a turn_id, runs the command when a hook answers "ask" (seen in 0.179.0), so there it is refused.
  if (facts.includes('new')) return answer(i.turn_id === undefined ? 'ask' : 'deny', `Vantgate: ${named('new')} was first published less than 30 days ago, or is a scoped name the public registry does not know. Install it only if you know it${i.turn_id === undefined ? '' : ': the user can run the command in their own terminal'}.`);
  return undefined;
}
