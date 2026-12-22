// Packages an AI tool may have made up (slopsquatting): a call whose arguments install an npm or PyPI package is
// checked against the registry first. A name the registry does not know is refused; one first published less than
// 30 days ago is asked about. The proxy looks the names up before the gate sees the call, so the gate stays free of I/O.

export type Ecosystem = 'npm' | 'PyPI';
export type Fact = 'missing' | 'new' | 'ok' | 'unknown';
export interface Wanted {
  ecosystem: Ecosystem;
  name: string;
}

const NPM_NAME = /^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/i;
const PY_NAME = /^[a-z0-9]([\w.-]*[a-z0-9])?$/i;

// shortcut: only arguments named like a command (command, cmd, script, ...) are read, and as plain words; names put
// together by the shell from variables or files are not seen, nor a tool that takes its command under another name.
const COMMAND_KEY = /^(command|commands|cmd|script|shell|args|argv|run|input|code)$/i;
const INSTALL = /(?:^|[;&|(`'"\n]|\bsudo)[ \t]*(npm\s+(?:install|i|add)|pnpm\s+(?:add|install|i)|yarn\s+(?:global\s+)?add|bun\s+(?:add|install|i)|npx|pnpm\s+dlx|bunx|pip3?\s+install|python3?\s+-m\s+pip\s+install|uv\s+(?:add|pip\s+install)|uvx|pipx\s+(?:install|run))\s+([^;&|`\n]*)/g;

/** The packages a command line in the arguments would install, from the registry by name (not paths, URLs or git). */
export function installNames(args: unknown): Wanted[] {
  const out = new Map<string, Wanted>();
  const visit = (v: unknown, depth: number, live: boolean) => {
    if (depth > 20) return;
    if (typeof v === 'string' && live) {
      for (const m of v.matchAll(INSTALL)) {
        // Another registry: what the public one says of these names does not count.
        if (/(^|\s)(--registry|--index-url|-i|--extra-index-url|--index|--default-index)(\s|=)/.test(m[2]!)) continue;
        const runner = m[1]!.split(/\s+/)[0]!;
        const ecosystem: Ecosystem = /^(pip|python|uv|pipx)/.test(runner) ? 'PyPI' : 'npm';
        const one = /^(npx|uvx|bunx|pnpm\s+dlx|pipx\s+run)/.test(m[1]!);
        const words = m[2]!.split(/\s+/).map((w) => w.replace(/^['"]|['"]$/g, ''));
        for (let i = 0; i < words.length; i++) {
          const w = words[i]!;
          if (!w) continue;
          // An option that takes a value hides the next word too.
          if (/^-(r|c|e|i|t|-index-url|-extra-index-url|-registry|-prefix|-requirement|-constraint|-editable|-target|-from|-with|p|-package)$/.test(w)) {
            i++;
            continue;
          }
          if (w.startsWith('-')) continue;
          const name = ecosystem === 'npm' ? w.replace(/(?<=.)@[^/]*$/, '') : w.replace(/\[.*$/, '').replace(/[=<>!~;].*$/, '');
          if ((ecosystem === 'npm' ? NPM_NAME : PY_NAME).test(name) && !/^\.|\//.test(name.replace(/^@[^/]+\//, ''))) out.set(`${ecosystem}:${name.toLowerCase()}`, { ecosystem, name });
          if (one) break; // npx runs the first name; the rest are its arguments
        }
      }
    } else if (Array.isArray(v)) v.forEach((x) => visit(x, depth + 1, live));
    else if (typeof v === 'object' && v !== null) for (const [k, x] of Object.entries(v)) visit(x, depth + 1, live || COMMAND_KEY.test(k));
  };
  visit(args, 0, typeof args === 'string');
  return [...out.values()];
}

const DAYS_30 = 30 * 864e5;

/** What the registry says of one name. */
export async function lookUp(doFetch: typeof fetch, { ecosystem, name }: Wanted, now = Date.now(), timeoutMs = 5000): Promise<Fact> {
  const url = ecosystem === 'npm' ? `https://registry.npmjs.org/${name.replace('/', '%2F')}` : `https://pypi.org/pypi/${encodeURIComponent(name)}/json`;
  try {
    const r = await doFetch(url, { headers: { accept: 'application/json' }, redirect: 'follow', signal: AbortSignal.timeout(timeoutMs) });
    if (r.status === 404) return 'missing';
    if (!r.ok) return 'unknown';
    const body = (await r.json()) as Record<string, unknown>;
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
      await Promise.all(todo.slice(0, 10).map(async (w) => known.set(key(w), await lookUp(doFetch, w))));
    },
  };
}
export type PackageFacts = ReturnType<typeof packageFacts>;
