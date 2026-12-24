// Notices that the policy or the approved tools are not the ones last used. An AI with a shell of its own can edit the
// state folder without going through the proxy, in more ways than a check of its commands could list; what comes out is
// the same each time: other settings at the next start. The audit log names the settings of every start, so they are
// compared with that, and the user is asked about a difference in the first tool call (gate.ts).
// shortcut: whoever runs as the user can also write the log, delete the whole folder, or take vantgate out of the client's
// config. Only a sandbox around the AI's shell stops that (see the guide, USAGE.md in the repository); this makes a quiet edit a visible one.

import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { newestFirst } from './audit.ts';
import { visible } from './detect.ts';
import { replaceFile } from './lock.ts';
import { parsePolicy } from './policy.ts';

export const short = (s: string) => createHash('sha256').update(s).digest('hex').slice(0, 12);

export interface Settings {
  auditFile: string;
  /** The path and the text of the policy this proxy runs with. */
  policyFile: string;
  policy: string;
  /** Which server, the digest of its approved tools as read at the start, and whether there were any. */
  server: string;
  pinsId: string;
  pins: string;
  hadPins: boolean;
  /** When they were read, as the log writes times. */
  since?: string;
}

const copyOf = (s: Settings) => join(dirname(s.auditFile), `used-${short(s.policyFile)}.yaml`);
const read = (file: string) => (existsSync(file) ? readFileSync(file, 'utf8') : undefined);

/** The lines that differ, without comments. The text goes into a question, so characters that hide something are written out. */
function lines(before: string, now: string): string {
  const of = (t: string) => t.split(/\r?\n/).map((l) => l.trimEnd()).filter((l) => l && !/^\s*#/.test(l));
  const [a, b] = [of(before), of(now)];
  const diff = [...a.filter((l) => !b.includes(l)).map((l) => `- ${l}`), ...b.filter((l) => !a.includes(l)).map((l) => `+ ${l}`)].map((l) => visible(l).slice(0, 120));
  return diff.length ? `\n${diff.slice(0, 12).join('\n')}${diff.length > 12 ? `\n(and ${diff.length - 12} more lines)` : ''}\n` : ' (the same lines in another order) ';
}

/** What changed since the last start, in a sentence for the user; undefined when nothing did, or this is the first use. */
export function changedSettings(s: Settings): string | undefined {
  const [policyId, policy] = [short(s.policyFile), short(s.policy)];
  let known: string | undefined;
  let pins: string | undefined;
  let settled = false; // whether older entries can still say anything about the pins
  let traces = false; // of a proxy that ran here before
  let started = false; // with settings nobody doubted
  let doubted = false;
  const old: { policy?: unknown; server?: unknown }[] = []; // starts of releases that did not say which file they used
  for (const e of newestFirst(s.auditFile)) {
    traces ||= e.program !== undefined;
    if (e.unconfirmed) {
      doubted ||= e.policyId === policyId;
      continue;
    }
    started ||= e.event === 'start';
    if (e.policyId === policyId) known ??= String(e.policy);
    if (e.pinsId === s.pinsId && e.pins !== undefined && !settled) {
      // Another proxy of this server may approve tools while this one starts: what was read is then the last entry before that, or one since.
      if (pins === undefined || e.pins === s.pins) pins = String(e.pins);
      settled = pins === s.pins || s.since === undefined || String(e.ts) < s.since;
    }
    if (e.event === 'start' && e.policyId === undefined) old.push(e);
    if (known && settled) break;
  }
  const kept = read(copyOf(s));
  const differs = () => {
    if (known !== undefined) return known !== policy;
    if (doubted) return true;
    // No start in the log, yet something ran here: the log was deleted or cut.
    if (!started) return traces || s.hadPins || kept !== undefined;
    // A policy file not used before is fine for a server not used before.
    if (pins === undefined && !old.some((e) => e.server === s.server)) return false;
    return !old.some((e) => e.policy === policy || e.policy === undefined);
  };
  const out: string[] = [];
  if (differs()) {
    // The copy counts only when it is the text the log names.
    const before = kept !== undefined && short(kept) === known ? kept : undefined;
    if (before === undefined) out.push('The policy file is not the one used before.');
    else if (!isDeepStrictEqual(parsePolicy(before), parsePolicy(s.policy))) out.push(`The policy file was changed:${lines(before, s.policy)}`);
  }
  if (pins !== undefined && pins !== s.pins) out.push(s.hadPins ? 'The list of approved tools of this server was changed outside vantgate, or with "vantgate pins".' : 'The list of approved tools of this server was deleted.');
  return out.length ? out.join(' ') : undefined;
}

/** Keeps the text of the policy in use, to show what differs next time. */
export function keepUsed(s: Settings): void {
  if (read(copyOf(s)) !== s.policy) replaceFile(copyOf(s), s.policy);
}
