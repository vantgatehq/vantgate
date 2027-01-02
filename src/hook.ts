// `vantgate hook`: a PreToolUse hook for the shell of Claude Code (Bash, and PowerShell on Windows) and Codex, which never passes through an MCP proxy.
// It refuses installs of package names the registry does not know and asks about very new ones (see invented.ts).
// It asks about the gravest commands (see gravest in outgoing.ts), once for each in a session.
// While a proxy runs that let a flagged text through (see warned.ts), it also asks about commands that send something out or show a key.
// Prints the hook's JSON answer, or nothing to let the call go on. Claude Code lets a call go on when a hook fails or
// takes too long, so whatever goes wrong here is answered with a question to the user.

import { createHash } from 'node:crypto';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { ownCode } from './inrun.ts';
import { runs, type Fact, type Wanted } from './invented.ts';
import { allNames, askRegistries, fileAt, factKey, fromDisk, MOST, openAnswers, openAsked, upward, type Answers, type Asked } from './listed.ts';
import { mayRisk } from './mayrisk.ts';
import { netFetch } from './netproxy.ts';
import { allGravest, comesFrom, fetched, gravest, isShared, leaks, NEEDS_WAY_OUT, readsSecretEnv, rewrites, type Risk } from './outgoing.ts';
import { elsewhere } from './paths.ts';
import { switchesOff } from './switchoff.ts';
import { runsNewSender, warnedSince } from './warned.ts';
import { wasStopped, within } from './within.ts';
import { askYoung, stopYoung } from './young.ts';

const answer = (permissionDecision: 'deny' | 'ask', permissionDecisionReason: string) => ({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision, permissionDecisionReason } });
/** The first line of every question here, as in askText of gate.ts: what is allowed. Why it is asked follows from the second line on. */
const ALLOW = 'Vantgate: allow this command? Say no if unsure.\n';
const uncheckedText = (why: string) => `Vantgate could not check this command (${why}).`;
const unchecked = (why: string) => answer('ask', ALLOW + uncheckedText(why));
/** What the log says for a reason that was shown (see logged). */
const REASONS = new Map<string, string>();
// Codex, whose hook input has a turn_id, runs the command when a hook answers "ask" (seen in 0.180.0), so there it is refused. The AI reads this text.
const refused = (text: string, more = '') => answer('deny', `Vantgate: this command needs the user's yes. ${text.replace(ALLOW, '').replaceAll('\n', ' ')} Codex cannot ask the user about it, so it was stopped. Show the user the command: if they want it, they can run it in their own terminal.${more}`);

// gh is given its own login: export GH_TOKEN="$(gh auth token)".
const OWN_LOGIN = /\b(?:export )?(GH_TOKEN|GITHUB_TOKEN)=(["']?)\$\(gh auth token(?: --(?:user|hostname) [\w.-]{1,100}){0,2}\)\2(?=\s|$)/g;
/** The same command does something else the next time, when a file, the variables or the branch have changed: a yes counts for one run. */
const EACH_TIME = new Set<Risk>(['hidden-command', 'whole-repo', 'deletes-all', 'sends-file', 'sends-env', 'rewrites-branch', 'makes-public', 'discards-work']);

/**
 * What the user's yes counts for: this very command, in this folder. With gh's own login it counts for that login, as long as the rest of the command
 * is nothing to ask about and does not touch the variable or the environment: whoever works that way starts nearly every gh command so.
 */
function riskKey(risk: Risk, command: string, cwd: string): string {
  const rest = command.replace(OWN_LOGIN, ' ');
  const own = risk === 'shows-login' && rest !== command && !/env|GH_|GITHUB_TOKEN|declare|export|\bset\b/i.test(rest) && !gravest(rest) && !readsSecretEnv({ command: rest });
  return `risk ${risk} ${createHash('sha256').update(own ? command.match(OWN_LOGIN)!.join('\n') : command).digest('hex').slice(0, 32)}${own ? '' : ` ${createHash('sha256').update(cwd).digest('hex').slice(0, 32)}`}`;
}

// What makes git push another branch than the one of the same name that is checked out now.
const ELSEWHERE = /\b(?:cd|pushd|popd|chdir|set-location|checkout|switch|worktree|symbolic-ref|config|alias)\b|\sbranch\s+-\w*[mMcC]|GIT_\w|\s-[cC]\s|--(?:git-dir|work-tree|config-env)/i;
// The settings with which a push of one's own branch reaches another one, main for example.
const PUSHES_OTHERS = /(?:^|\])\s*(?:push\s*=|mirror\s*=|default\s*=\s*"?(?:upstream|tracking|matching))/im;
/**
 * Whether a forced push that names no branch goes to one of the user's own: the branch checked out where the command starts, or after a plain
 * `cd folder &&`, has another name than main. In doubt it does not.
 * shortcut: of git's settings those of the repository and ~/.gitconfig are read, without the files they include.
 */
function ownBranch(command: string, cwd: string): boolean {
  if (rewrites(command) !== 'current') return false;
  const cd = /^\s*cd\s+(["']?)([\w./:\\@+-]+)\1\s*&&/.exec(command);
  const rest = command.slice(cd?.[0].length ?? 0).replace(/\$\(git (?:branch --show-current|rev-parse --abbrev-ref HEAD)\)/g, 'HEAD');
  if (ELSEWHERE.test(rest) || /[$`*?[{%]|\b(?:xargs|parallel|eval|source)\b/.test(rest)) return false; // the shell may put main there
  const root = upward(resolve(cwd, cd?.[2] ?? '.')).find((d) => fromDisk(join(d, '.git/HEAD')) || fromDisk(join(d, '.git')));
  if (!root) return false;
  // In a worktree .git is a file that names the folder, and the settings lie two folders above that.
  const linked = /^gitdir: (.+)/.exec(fromDisk(join(root, '.git')))?.[1]!.trim();
  const git = linked ? resolve(root, linked) : join(root, '.git');
  const branch = /^ref: refs\/heads\/(\S+)\s*$/.exec(fromDisk(join(git, 'HEAD')))?.[1];
  const settings = fromDisk(join(git, 'config')) || fromDisk(join(git, '../../config'));
  return !!branch && !!settings && !isShared(branch) && !PUSHES_OTHERS.test(settings) && !PUSHES_OTHERS.test(fromDisk(join(homedir(), '.gitconfig')));
}

export async function bashHook(input: unknown, doFetch: typeof fetch = netFetch, answers?: Answers, asked?: Asked, warned = 0, ms = 30_000): Promise<object | undefined> {
  const until = performance.now() + ms;
  const inTime = <T>(work: () => T) => within(until - performance.now(), work);
  const i = input as { cwd?: unknown; turn_id?: unknown; tool_name?: unknown; tool_input?: { command?: unknown } } | null;
  if ((i?.tool_name !== 'Bash' && i?.tool_name !== 'PowerShell') || typeof i.tool_input?.command !== 'string') return undefined;
  // Not vantgate itself: this hook is that package already running, and its own skills (/vantgate:setup) would be asked about for its first 30 days.
  const args = { command: i.tool_input.command };
  const cwd = typeof i.cwd === 'string' ? i.cwd : process.cwd();
  const all = inTime(() => allNames(args, cwd)).filter((w) => !(w.ecosystem === 'npm' && w.name === 'vantgate'));
  const wanted = all.slice(0, MOST);
  // A scoped npm name may live on a company's own registry.
  const facts: Fact[] = (await askRegistries(wanted, { answers, doFetch })).map((f, k) => (f === 'missing' && wanted[k]!.name.startsWith('@') ? 'new' : f));
  // The user's yes counts for what was asked: a name allowed while no registry answered is still refused when one says it does not exist.
  const code = inTime(() => ownCode(args, cwd));
  // All of them: a key file in the command must not hide that it also overwrites main.
  const risks = inTime(() => (mayRisk(args.command) ? allGravest(args.command) : [])).filter((r) => r !== 'rewrites-branch' || !inTime(() => ownBranch(args.command, cwd)));
  const from = risks.includes('runs-download') ? inTime(() => fetched(args)) : undefined;
  const keyOf = (r: Risk) => (r === 'runs-download' && from ? from.key : inTime(() => riskKey(r, args.command, cwd)));
  const ends = inTime(() => switchesOff(args.command)); // asked each time: `vantgate resume` after another stop, `cp a.json ~/.claude/settings.json` with another a.json
  const allowed = code || risks.length || facts.some((f) => f !== 'ok') ? asked?.allowed() : undefined;
  facts.forEach((f, k) => allowed?.has(factKey(f, wanted[k]!)) && (facts[k] = 'ok'));
  const list = (ws: Wanted[]) => ws.slice(0, 20).map((w) => `${w.name} (${w.ecosystem})`).join(', ') + (ws.length > 20 ? ` and ${ws.length - 20} more` : '');
  const named = (f: Fact) => list(wanted.filter((_, k) => facts[k] === f));
  if (facts.includes('missing')) return answer('deny', `Vantgate: ${named('missing')} does not exist in its registry. AI tools make up package names, and attackers register them. Check the right name before installing.`);
  if (facts.includes('malware')) return answer('deny', `Vantgate: npm lists the release of ${named('malware')} that this installs as malware. Do not install it; look for a release that is not listed, or for another package.`);
  const young = wanted.filter((_, k) => facts[k] === 'young');
  if (young.some((w) => w.release?.older)) return answer('deny', `Vantgate: ${stopYoung(young.filter((w) => w.release?.older))}.`);
  const why: string[] = [];
  if (facts.includes('new')) why.push(`It installs ${named('new')}: less than 30 days old, or a scoped name the public registry does not know. Fake packages often are.`);
  if (facts.includes('rare')) why.push(`It installs ${named('rare')}: hardly anyone downloaded it last week, so few people would notice if it were malicious.`);
  if (young.length) why.push(askYoung(young));
  if (facts.includes('unknown')) why.push(uncheckedText(`the registry did not answer about ${named('unknown')}`));
  if (all.length > MOST) why.push(uncheckedText(`it installs ${all.length} packages without a lock file, and ${MOST} were looked up`));
  const newCode = code && !allowed?.has(`code ${code.key}`) ? code : undefined;
  if (newCode?.what.length) why.push(runs(newCode));
  const newRisks = risks.some((r) => EACH_TIME.has(r) || !allowed?.has(keyOf(r))) ? risks : [];
  const { riskWhy, inFiles } = newRisks.length || ends || newCode?.lines ? await import('./gate.ts') : {};
  const does = (r: Risk) => {
    const { note, reason } = inTime(() => riskWhy!(r, args));
    REASONS.set(note, reason);
    return note;
  };
  if (ends) why.push(does('switches-off'));
  for (const r of newRisks) why.push(does(r) + (r === 'runs-download' ? comesFrom(from?.addresses ?? []) : ''));
  // Last: the project wrote the names in it, and an app may cut a long question.
  if (newCode?.lines) why.push(inFiles!(newCode.lines));
  if (warned && inTime(() => leaks(args.command) || runsNewSender(args.command, cwd, warned))) why.push('It sends something out or shows a key, itself or by a new script, and the AI has read a text with signs of hidden instructions. `vantgate activity` names the text; the questions stop when you restart the app.');
  if (!why.length) return undefined;
  // One question about everything, so the user's yes counts for all of it.
  asked?.asked([...wanted.flatMap((w, k) => (facts[k] === 'ok' ? [] : [factKey(facts[k]!, w)])), ...(newCode ? [`code ${newCode.key}`] : []), ...newRisks.map(keyOf)]);
  if (i.turn_id === undefined) return answer('ask', ALLOW + why.join('\n'));
  // A command that uses a key or a login is nearly always the user's own work, so refusing it would stop Codex for nothing: the user is told, once.
  if (newRisks.length && why.length === newRisks.length && newRisks.every((r) => NEEDS_WAY_OUT.has(r))) {
    asked?.ran();
    return { systemMessage: `Vantgate: this command ${newRisks.map((r) => riskWhy!(r, undefined).reason).join(' and ')}. It was not stopped. If you did not ask for it, replace that key or login.` };
  }
  return refused(why.join('\n'), newCode?.what.some((w) => /package\.json: \S+ runs /.test(w)) ? ' With --ignore-scripts no script runs.' : newRisks.length === 1 && from ? ' Or download it to a file, read it, and run that file with another command.' : '');
}

/**
 * The text of a UserPromptSubmit when the user typed it. Claude Code (seen in 2.1.357) sends that event for texts of the AI too, with nothing in it that
 * says so: a finished background task, whose name the AI wrote, comes in tags; a prompt the AI scheduled looks just like a typed one,
 * but the call that scheduled it is in the transcript, or in the project's scheduled_tasks.json. In doubt it is not the user's.
 */
export function typed(input: { prompt?: unknown; transcript_path?: unknown; cwd?: unknown; agent_id?: unknown }): string | undefined {
  // Codex and Copilot CLI run this hook on what the AI tells a helper of its own too.
  if (input.agent_id !== undefined) return undefined;
  const { prompt, transcript_path: path, cwd } = input;
  if (typeof prompt !== 'string' || /<\/?[a-z][\w-]*[\s>]/i.test(prompt)) return undefined;
  const transcript = typeof path === 'string' ? fromDisk(path) : '';
  if (typeof path === 'string' && !transcript && (elsewhere(path) || fileAt(path))) return undefined; // too large, or not readable
  for (const text of [transcript, typeof cwd === 'string' ? fromDisk(join(cwd, '.claude/scheduled_tasks.json')) : ''])
    for (const [, written] of text.matchAll(/"prompt"\s*:\s*("(?:[^"\\]|\\.)*")/g)) {
      const own = (JSON.parse(written!) as string).trim();
      if (own && prompt.includes(own)) return undefined;
    }
  return prompt;
}

/** What the audit log says of an answer of this hook: why, never the command or a name out of it. */
export function logged(out: object) {
  const told = (out as { systemMessage?: string }).systemMessage;
  const { permissionDecision: decision, permissionDecisionReason: text } = (told ? answer('deny', told) : (out as ReturnType<typeof answer>)).hookSpecificOutput;
  const known = [...REASONS].flatMap(([note, reason]) => (text.includes(note) ? [reason] : [])).join('; ');
  const [, reason] = (known ? [, known] : null) ?? (told ? /Vantgate: this command ([\w ,'-]{1,100})\./.exec(text) : null) ?? ([
    [/does not exist in its registry/, 'installs a package that its registry does not know'],
    [/less than 30 days old, or a scoped name/, 'installs a package first published less than 30 days ago'],
    [/hardly anyone downloaded it last week/, 'installs a package that hardly anyone uses'],
    [/(?:bad release is|Bad releases are) mostly found within a day/, 'installs a release that came out less than a day ago'],
    [/could not check this command/, 'installs a package that could not be looked up'],
    [/^It runs a project file with a risky line/m, 'runs a project file with a risky line in it'],
    [/signs of hidden instructions/, 'may send something out or show a key after the AI read untrusted content'],
  ] as const).find(([words]) => words.test(text)) ?? [, 'installs with code of the project itself'];
  if (told) return { event: 'call', decision: 'warn', reason };
  return decision === 'ask' ? { event: 'confirm', decision, reason } : { event: 'call', decision: 'block', reason };
}

/** The answer to one call as Claude Code sends it, within `ms`: also when a command, or a file of the project it installs from, is made to be slow. */
export function hookAnswer(text: string, ms = 30_000, dir?: string): Promise<object | undefined> {
  let input: { tool_name?: unknown; turn_id?: unknown } | null;
  try {
    input = JSON.parse(text);
  } catch {
    return Promise.resolve(unchecked('the call could not be read'));
  }
  if (input?.tool_name !== 'Bash' && input?.tool_name !== 'PowerShell') return Promise.resolve(undefined);
  return new Promise((done) => {
    const late = () => end(unchecked(`no result within ${ms / 1000} seconds`));
    const timer = setTimeout(late, ms);
    const end = (out: object | undefined) => {
      clearTimeout(timer);
      // Codex runs the command when a hook answers "ask" (see bashHook), so what could not be checked is refused there.
      const o = (out as Partial<ReturnType<typeof answer>> | undefined)?.hookSpecificOutput;
      done(input?.turn_id !== undefined && o?.permissionDecision === 'ask' ? refused(o.permissionDecisionReason) : out);
    };
    bashHook(input, netFetch, dir ? openAnswers(dir) : undefined, dir ? openAsked(dir, input) : undefined, dir === undefined ? 0 : warnedSince(dir, (input as { session_id?: unknown }).session_id), ms).then(end, (e) => (wasStopped(e) ? late() : end(unchecked('an error in Vantgate'))));
  });
}
