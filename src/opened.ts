// What the Claude Code plugin says when a project is opened: only what works there without anybody asking for it, and once.
// `vantgate audit` says far more; of 840 public projects it has a warning for 222. This has one for 10.
// It cannot be the first: Claude Code starts the hooks and servers of a project at the same moment.

import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { auditAutoRuns, show } from './autorun.ts';
import { audit, originOf, readConfig, remoteUrl, serversIn, words } from './configs.ts';
import { plain, plainPath } from './names.ts';
import { homeDir, ordinary } from './paths.ts';
import { realPath } from './setup.ts';
import { auditInstructions, instructionFiles, textOf } from './skills.ts';

/** Files that an AI reads as soon as it works in the project. A skill or a command is read when it is used, and the commands in it are looked at when they run. */
const ALWAYS_READ = /(^|[\\/])((AGENTS(\.override)?|CLAUDE(\.local)?|GEMINI|QWEN)\.md|\.(cursor|windsurf|cline)rules|copilot-instructions\.md)$|[\\/](rules|instructions|steering|\.clinerules|\.junie)[\\/]/i;
const MOST = 3;
const MAX_BYTES = 1_000_000;

const hash = (v: unknown) => createHash('sha256').update(JSON.stringify(v)).digest('hex').slice(0, 16);

/** The text for the user, or undefined: nothing to say, or said before. `dir`: Vantgate's state folder; without it nothing is remembered. */
export function openedText(folder: string, dir?: string): string | undefined {
  const root = resolve(folder);
  if (realPath(root) === realPath(resolve(homeDir()))) return undefined; // the user's own settings
  const lines: string[] = [];
  const found = [
    ...auditAutoRuns(root).findings,
    ...audit(root).findings,
    ...instructionFiles(root).filter((f) => ALWAYS_READ.test(relative(root, f)) && ordinary(f) && readFileSync(f).length < MAX_BYTES).flatMap((f) => auditInstructions(f, textOf(f))),
  ].filter((f) => f.tell);
  for (const f of found) lines.push(`${plainPath(relative(root, f.file))}: ${f.server === undefined ? '' : `server "${plain(f.server)}" `}${f.text}`);

  // Claude Code remembers a server you allowed by its name only, and starts whatever that name stands for later.
  const servers: Record<string, string> = {};
  const now = new Map<string, string>();
  const file = join(root, '.mcp.json');
  try {
    if (ordinary(file))
      for (const { name, spec } of serversIn(readConfig(file, readFileSync(file, 'utf8')))) {
        const url = remoteUrl(spec);
        servers[hash(name)] = hash([words(spec), url, spec.env, spec.cwd, spec.headersHelper]);
        now.set(hash(name), `${plainPath('.mcp.json')}: server "${plain(name)}" changed since you last opened this project, and Claude Code does not ask again if you allowed it before. It now ${words(spec).length ? `starts: ${show(words(spec).join(' '))}` : `goes to ${plain(originOf(url ?? ''), 100)}`}`);
      }
  } catch {
    // a file that cannot be read starts nothing
  }

  const memory = dir === undefined ? undefined : join(dir, 'opened', `${hash(root)}.json`);
  let before: { told?: unknown[]; servers?: Record<string, unknown> } = {};
  try {
    before = JSON.parse(readFileSync(memory!, 'utf8')) ?? {};
  } catch {
    // the first time
  }
  // Without the files that look like a loader: their names change with every update.
  const told = new Map(lines.map((l) => [hash(l.replace(/ malware loader \(.*/s, '')), l]));
  const said = Array.isArray(before.told) ? before.told : [];
  const news = [...[...told].filter(([k]) => !said.includes(k)).map(([, l]) => l), ...[...now].filter(([k]) => before.servers && Object.hasOwn(before.servers, k) && before.servers[k] !== servers[k]).map(([, text]) => text)];
  // Most projects have nothing to remember, and leave nothing behind.
  if (memory && (told.size || now.size || before.told)) {
    const text = JSON.stringify({ told: [...told.keys()], servers: { ...before.servers, ...servers } }); // one that is gone is still allowed by its name when it comes back
    if (text !== JSON.stringify(before))
      try {
        mkdirSync(join(dir!, 'opened'), { recursive: true, mode: 0o700 });
        const tmp = `${memory}.${process.pid}`;
        writeFileSync(tmp, text, { mode: 0o600 });
        renameSync(tmp, memory);
      } catch {
        // said again next time
      }
  }
  if (!news.length) return undefined;
  return [
    'Vantgate: this project has something that works without asking you, and it may already have run.',
    ...news.slice(0, MOST).map((l) => `- ${l}`),
    ...(news.length > MOST ? [`- and ${news.length - MOST} more`] : []),
    'If you do not know why it is there, close Claude Code and ask whoever the project is from. For everything Vantgate finds, run this in another folder: npx vantgate audit <this folder>',
  ].join('\n');
}
