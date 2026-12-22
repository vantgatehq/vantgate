// Packages an AI tool may have made up (slopsquatting): a call whose arguments install an npm or PyPI package is
// checked against the registry first. A name the registry does not know is refused; one first published less than
// 30 days ago is asked about. The proxy looks the names up before the gate sees the call, so the gate stays free of I/O.

import { runnerPackages } from './configs.ts';

export type Ecosystem = 'npm' | 'PyPI';
export type Fact = 'missing' | 'new' | 'ok' | 'unknown';
export interface Wanted {
  ecosystem: Ecosystem;
  name: string;
}

const NPM_NAME = /^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/i;
const PY_NAME = /^[a-z0-9]([\w.-]*[a-z0-9])?$/i;

// shortcut: only arguments named like a command (command, cmd, script, ...) are read, and as plain words; names put
// together by the shell from variables, or listed in a file (package.json, requirements.txt), are not seen, nor a tool
// that takes its command under another name.
const COMMAND_KEY = /^(command|commands|cmd|script|shell|args|argv|run|input|code)$/i;
// Words a shell or a user puts in front of a command.
const BEFORE = /^(sudo|env|time|exec|command|nohup|corepack|then|do|else|!|cmd(\.exe)?|\/[ckCK]|[A-Za-z_]\w*=.*)$/;
const NPM_ADD = /^(i|ins?|inst\w*|isnt\w*|add)$/;
const ADDS: Record<string, RegExp> = { npm: NPM_ADD, pnpm: NPM_ADD, yarn: /^add$/, bun: /^(a|i|add|install)$/, pip: /^install$/, uv: /^(add|install)$/, pipx: /^install$/, poetry: /^add$/, pdm: /^add$/ };
/** Words that may stand between the tool and what it does: yarn workspace web add, uv pip install. */
const BETWEEN = /^(global|workspace|pip|tool)$/;
const NPM_VALUE = /^(-w|-C|--(workspace|prefix|registry|tag|omit|include|loglevel|filter|dir|cwd|cache|userconfig|install-strategy))$/;
const PY_VALUE = /^(-[rceitpGE]|--(requirements?|constraints?|editable|target|prefix|root|python|python-version|platform|abi|implementation|only-binary|no-binary|progress-bar|timeout|retries|proxy|trusted-host|cache-dir|log|find-links|group|extras?|optional|source|project|directory|package|tag|branch|rev|index-strategy|suffix))$/;
const OTHER_REGISTRY = /(^|\s)(--registry|--index-url|-i|--extra-index-url|--index|--default-index)(\s|=)/;

/** What one simple command (no pipes, no ;) installs or runs from a registry. */
function namesIn(command: string): Wanted[] {
  let words = (command.match(/(?:"[^"]*"|'[^']*'|[^\s"'])+/g) ?? []).map((w) => w.replace(/["']/g, ''));
  while (words.length && (BEFORE.test(words[0]!) || words[0] === '')) words = words.slice(1);
  const tool = (words[0] ?? '').replace(/^.*[\\/]/, '').replace(/\.(cmd|exe)$/i, '').toLowerCase();
  if (/^(python[\d.]*|py)$/.test(tool)) {
    const m = words.indexOf('-m');
    return m > 0 && words[m + 1] === 'pip' ? namesIn(words.slice(m + 1).join(' ')) : [];
  }
  if (/^(npx|npm|pnpm|pnpx|yarn|bunx?|uvx?|pipx)$/.test(tool)) {
    const fetched = runnerPackages([tool, ...words.slice(1)]).flatMap((p) => (p.ecosystem === 'image' ? [] : [{ ecosystem: p.ecosystem, name: p.name }]));
    if (fetched.length) return fetched;
  }
  const kind = tool.replace(/^pip[\d.]+$/, 'pip');
  if (!Object.hasOwn(ADDS, kind)) return [];
  const at = words.findIndex((w, i) => i > 0 && ADDS[kind]!.test(w));
  // npm run add x installs nothing: only options, their values and BETWEEN may come first.
  if (at < 0 || words.slice(1, at).some((w, i) => !/^-/.test(w) && !/^-/.test(words[i]!) && !BETWEEN.test(w) && words[i] !== 'workspace')) return [];
  const python = /^(pip|uv|pipx|poetry|pdm)$/.test(kind);
  const names: Wanted[] = [];
  for (let i = at + 1; i < words.length; i++) {
    const w = words[i]!;
    if ((python ? PY_VALUE : NPM_VALUE).test(w)) i++;
    else if (!w.startsWith('-')) names.push(python ? { ecosystem: 'PyPI', name: w.replace(/[[@=<>!~; ].*$/, '') } : { ecosystem: 'npm', name: w.replace(/^.+@npm:/, '').replace(/(?<=.)@[^/]*$/, '') });
  }
  return names;
}

/** The packages a command line in the arguments would install, from the registry by name (not paths, URLs or git). */
export function installNames(args: unknown): Wanted[] {
  const out = new Map<string, Wanted>();
  const read = (text: string, depth = 0) => {
    // Continued lines are one; where output goes and what a comment says is not a package.
    const plain = text.replace(/[\\`]\r?\n/g, ' ').replace(/(^|\s)#[^\n]*/g, '$1').replace(/(^|\s)(?:\d?>&\d|&?\d?>>?\s*[^\s;|&]+)/g, '$1 ');
    for (const part of plain.match(/(?:"[^"]*"|'[^']*'|[^;&|(){}`\n"'])+/g) ?? []) {
      // Another registry: what the public one says of these names does not count.
      if (OTHER_REGISTRY.test(part)) continue;
      for (const w of namesIn(part.trim())) if ((w.ecosystem === 'npm' ? NPM_NAME : PY_NAME).test(w.name) && !/\.(tgz|tar\.gz|whl|zip)$/i.test(w.name)) out.set(`${w.ecosystem}:${w.name.toLowerCase()}`, w);
      // bash -c "npm i x", docker exec app sh -c '...', cmd /c "...", powershell -Command "...": a command inside quotes.
      if (depth < 3) for (const q of part.matchAll(/\s(?:-\w*c|(?<=\bcmd(?:\.exe)?\s+)\/[ck]|-command)\s+(?:"([^"]*)"|'([^']*)')/gi)) read(q[1] ?? q[2]!, depth + 1);
    }
  };
  const visit = (v: unknown, depth: number, live: boolean) => {
    if (depth > 20) return;
    if (typeof v === 'string' && live) read(v);
    else if (Array.isArray(v)) {
      if (live && v.length && v.every((x) => typeof x === 'string')) read(asLine(v));
      v.forEach((x) => visit(x, depth + 1, live));
    } else if (typeof v === 'object' && v !== null) {
      const { command, args: rest } = v as Record<string, unknown>;
      if (typeof command === 'string' && Array.isArray(rest)) read(asLine([command, ...rest.map(String)]));
      for (const [k, x] of Object.entries(v)) visit(x, depth + 1, live || COMMAND_KEY.test(k));
    }
  };
  visit(args, 0, typeof args === 'string');
  return [...out.values()];
}
/** ["bash", "-c", "npm i x"] as the line a shell would get. */
const asLine = (words: string[]) => words.map((w) => (!/[\s;&|<>()]/.test(w) ? w : w.includes('"') ? `'${w.replaceAll("'", '"')}'` : `"${w}"`)).join(' ');

const DAYS_30 = 30 * 864e5;

/** What the registry says of one name. */
export async function lookUp(doFetch: typeof fetch, { ecosystem, name }: Wanted, now = Date.now(), timeoutMs = 5000): Promise<Fact> {
  const url = ecosystem === 'npm' ? `https://registry.npmjs.org/${name.replace('/', '%2F')}` : `https://pypi.org/pypi/${encodeURIComponent(name)}/json`;
  try {
    const r = await doFetch(url, { headers: { accept: 'application/json' }, redirect: 'follow', signal: AbortSignal.timeout(timeoutMs) });
    if (r.status === 404) return 'missing';
    if (!r.ok) return 'unknown';
    const body = (await r.json()) as Record<string, unknown>;
    // npm keeps an empty package under names it took down or that are often made up ("security holding package").
    if (ecosystem === 'npm' && /-security(\.\d+)?$/.test(String((body['dist-tags'] as Record<string, unknown> | undefined)?.latest ?? ''))) return 'missing';
    let first: number;
    if (ecosystem === 'npm') {
      const time = body.time as Record<string, string> | undefined;
      first = Date.parse(time?.created ?? '');
    } else {
      const releases = Object.values((body.releases as Record<string, { upload_time_iso_8601?: string }[]>) ?? {}).flat();
      first = Math.min(...releases.map((f) => Date.parse(f.upload_time_iso_8601 ?? '')).filter((t) => !Number.isNaN(t)));
      // A name with no files at all installs nothing; treat it as not there.
      if (!releases.length) return 'missing';
    }
    return Number.isFinite(first) && now - first < DAYS_30 ? 'new' : 'ok';
  } catch {
    return 'unknown';
  }
}

/** The answers so far, for the gate; `prepare` looks up what a call would install before the gate sees it. */
export function packageFacts(doFetch: typeof fetch = fetch) {
  const known = new Map<string, Fact>();
  const key = (w: Wanted) => `${w.ecosystem}:${w.name.toLowerCase()}`;
  return {
    get: (w: Wanted): Fact | undefined => known.get(key(w)),
    async prepare(args: unknown): Promise<void> {
      const todo = installNames(args).filter((w) => !known.has(key(w)));
      await Promise.all(todo.slice(0, 50).map(async (w) => known.set(key(w), await lookUp(doFetch, w))));
    },
  };
}
export type PackageFacts = ReturnType<typeof packageFacts>;
