// Links to a GitHub issue form with some fields already filled in: `vantgate feedback`, and the one shown when vantgate itself fails.
// Nothing is sent: the user reads the form in their browser and decides what to submit.
import { anonymize, asError, fingerprint, osName, scrubMessage, scrubStack, type BugRow } from './bugs.ts';
import { homeDir } from './paths.ts';
import { maskPersonal, PERSONAL_KINDS } from './privacy.ts';

const FORM = 'https://github.com/vantgatehq/vantgate/issues/new';
/** GitHub answers "URI too long" at about 8,000 characters; this also fits a terminal, a log line and the Windows command line. */
export const MAX_LINK = 2000;

const formUrl = (kind: string, version: string, os: string, node: string, more: Record<string, string> = {}) =>
  `${FORM}?${new URLSearchParams({ template: `${kind}.yml`, version, environment: `${os}, Node ${node}`, ...more })}`;

export const feedbackUrl = (version: string, kind: 'feedback' | 'bug' | 'false-positive' | 'feature' = 'feedback') => formUrl(kind, version, osName(), process.versions.node);

/**
 * An error message for a public page. The local record may keep a short word it does not know; here only plain English
 * words stay, so a key in a format nobody listed, a host name or a file name goes too. The stack says where the error is.
 */
export function publicMessage(message: string, secrets: readonly string[] = [], home = homeDir()): string {
  for (const s of secrets) if (s) message = message.split(s).join(' ... ');
  // Cut, the text may end inside quotes: closing them all makes scrubMessage drop that part.
  if (message.length > 20_000) message = message.slice(0, 20_000) + '"\'`';
  message = anonymize(maskPersonal(message, PERSONAL_KINDS).text.replace(/\[[\w-]+ hidden by vantgate\]/g, ' ... '), home);
  // A path may hold spaces, so nothing after its start is kept.
  message = scrubMessage(message.replace(/(?:(?<![A-Za-z])[A-Za-z]:[\\/]|\\\\|~[\\/]|(?<![^\s"'`(=])\/)[^]*/, (path) => ` ...${path.replace(/[^"'`]/g, '')}`));
  return message
    .split(/\s+/)
    .map((w) => (/^\(?(?:[A-Za-z]{2,20}|[aAI])(?:'[a-z]{1,2})?[).,:;]*$/.test(w) ? w : '...'))
    .join(' ')
    .replace(/\.\.\.(?: \.\.\.)+/g, '...');
}

/** True for a failure of the computer (disk full, reader gone), which is no bug to report. */
const computerTrouble = (e: unknown) => ['EPIPE', 'ENOSPC', 'EDQUOT', 'EIO', 'EMFILE', 'ENFILE'].includes((e as NodeJS.ErrnoException | null)?.code ?? '');

/** True for the errors that only a mistake in the program makes; Node's own about a value (a bad URL, a failed fetch) carry a code or a cause. */
export const isMistake = (e: unknown) => (e instanceof TypeError || e instanceof RangeError || e instanceof ReferenceError) && !('code' in e) && e.cause === undefined;

type Failure = Pick<BugRow, 'kind' | 'where_' | 'message' | 'stack' | 'version' | 'node' | 'os'> & { count?: number };

/** What the form is filled in with, and the link that does it. */
export function crashReport(f: Failure, secrets?: readonly string[], home?: string): { id: string; text: string; url: string } {
  const kind = /^[A-Za-z_$][\w$]{0,63}$/.test(f.kind) ? f.kind : 'Error';
  // Without the message: a hash of it would let anyone test guesses of what was taken out.
  const id = fingerprint(kind, f.where_, f.stack, '');
  const frames = f.stack.split('\n', 12).filter(Boolean).map((l) => l.replace(/[^\w$.<>:# -]/g, '').replace(/^(.{80}).*(?= )/, '$1'));
  let message = publicMessage(f.message, secrets, home);
  for (;;) {
    const text = [`internal error ${id} in ${f.where_}${f.count ? `, seen ${f.count} time(s)` : ''}`, `${kind}: ${message}`, ...frames.map((l) => `  at ${l}`)].join('\n');
    const url = formUrl('bug', f.version, f.os, f.node, { title: `Internal error ${id}: ${kind} in ${f.where_}`, report: text });
    if (url.length <= MAX_LINK || (!frames.length && !message)) return { id, text, url };
    // The first frames say most, so the last go first.
    if (frames.length) frames.pop();
    else message = message.slice(0, message.length >> 1);
  }
}

export const linkNote = (r: { text: string; url: string }) =>
  `To report it, open this link. It fills in a public GitHub form with the lines below; nothing is sent until you submit it.\n${r.url}\n${r.text.replace(/^/gm, '  | ')}`;

/**
 * Makes the note for a failure of this run: the same failure gets it once, and a run at most three, so a server that
 * keeps causing failures cannot fill the log. Never throws: it runs while the program is already failing.
 */
export function openCrashNotes(version: string, secrets: readonly string[] = []): (error: unknown, where: string) => string | undefined {
  const shown = new Set<string>();
  return (error, where) => {
    try {
      if (computerTrouble(error) || shown.size >= 3) return undefined;
      const e = asError(error);
      const r = crashReport({ kind: e.name, where_: where, message: e.message, stack: scrubStack(e.stack), version, node: process.versions.node, os: osName() }, secrets);
      if (shown.has(r.id)) return undefined;
      shown.add(r.id);
      return linkNote(r);
    } catch {
      return undefined;
    }
  };
}
