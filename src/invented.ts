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
// together by the shell from variables are not seen, nor a tool that takes its command under another name.
// Names listed in a file (package.json, requirements.txt) are read by listed.ts.
const COMMAND_KEY = /^(command|commands|cmd|script|shell|args|argv|run|input|code)$/i;
const CWD_KEY = /^(cwd|workdir|working_?dir(ectory)?)$/i;
// Words a shell or a user puts in front of a command.
const BEFORE = /^(sudo|env|time|exec|command|nohup|corepack|then|do|else|!|cmd(\.exe)?|\/[ckCK]|[A-Za-z_]\w*=.*)$/;
const THROUGH = /^(docker(-compose)?|podman|conda|mamba|micromamba|poetry|pdm|pipenv|hatch|uv)$/;
const NPM_ADD = /^(i|ins?|inst\w*|isnt\w*|add)$/;
const ADDS: Record<string, RegExp> = { npm: NPM_ADD, pnpm: NPM_ADD, yarn: /^add$/, bun: /^(a|i|add|install)$/, pip: /^install$/, uv: /^(add|install)$/, pipx: /^install$/, poetry: /^add$/, pdm: /^add$/ };
/** Words that may stand between the tool and what it does: yarn workspace web add, uv pip install. */
const BETWEEN = /^(global|workspace|pip|tool)$/;
const NPM_VALUE = /^(-w|-C|--(workspace|prefix|registry|tag|omit|include|loglevel|filter|dir|cwd|cache|userconfig|install-strategy))$/;
const PY_VALUE = /^(-[ceitpGE]|-[a-zA-Z]*r|--(requirements?|constraints?|editable|target|prefix|root|python|python-version|platform|abi|implementation|only-binary|no-binary|progress-bar|timeout|retries|proxy|trusted-host|cache-dir|log|find-links|group|extras?|optional|source|script|project|directory|package|tag|branch|rev|index-strategy|suffix))$/;
const OTHER_REGISTRY = /(^|\s)(--registry|--index-url|-i|--extra-index-url|--index|--default-index)(\s|=)/;

/** A file of package names that a command installs from, and the folder the command had changed to. */
interface List {
  ecosystem: Ecosystem;
  /** Folders gone to, one after the other. */
  dir: string[];
  file: string;
}
/** Commands that install what the project's own file lists. */
const PROJECT: Record<string, RegExp> = { npm: /^(i|ins?|inst\w*|isnt\w*|add|update|up)$/, pnpm: /^(i|install|update|up)$/, yarn: /^(install|up|upgrade)$/, bun: /^(i|install|update)$/, uv: /^(sync|lock|run)$/, poetry: /^(install|sync|lock|update)$/, pdm: /^(install|sync|lock|update)$/ };

/** The files one simple command installs from. */
function listsIn(command: string, dir: string[]): List[] {
  const words = wordsOf(command, false);
  let tool = toolOf(words);
  if (/^(python[\d.]*|py)$/.test(tool)) {
    const m = words.indexOf('-m');
    if (m < 0 || words[m + 1] !== 'pip') return [];
    words.splice(0, m + 1);
    tool = 'pip';
  }
  tool = tool.replace(/^pip[\d.]+$/, 'pip');
  // Where the tool is told to work: npm --prefix web, yarn --cwd web, uv --directory api.
  const at = words.findIndex((w) => /^(-C|--(prefix|dir|cwd|directory|project))(=|$)/.test(w));
  const to = at < 0 || tool === 'pip' ? '' : words[at]!.includes('=') ? words[at]!.slice(words[at]!.indexOf('=') + 1) : (words[at + 1] ?? '');
  if (to) dir = [...dir, to];
  const plain = words.slice(1).filter((w, i, all) => !w.startsWith('-') && !(at >= 0 && !words[at]!.includes('=') && all[i - 1] === words[at]));
  if (tool === 'pip' || (tool === 'uv' && plain[0] === 'pip')) {
    if (!plain.some((w) => /^(install|sync|download|wheel)$/.test(w))) return [];
    return words.flatMap((w, i) => {
      const file = /^(?:-[a-zA-Z]*r|--requirements?)$/.test(w) ? words[i + 1] : (/^(?:-r|--requirements?=)(.+)$/.exec(w)?.[1] ?? (words[i - 1] === 'sync' ? w : undefined));
      if (file) return [{ ecosystem: 'PyPI' as const, dir, file }];
      // pip install . and -e ".[dev]": the project here.
      const project = i > 0 && /^(\.{1,2}(?:[\\/][\w./\\-]*)?)(\[.*\])?$/.exec(w)?.[1];
      return project && !/\.\w+$/.test(project) ? [{ ecosystem: 'PyPI' as const, dir, file: `${project}/pyproject.toml` }] : [];
    });
  }
  const extra = /^uvx?$/.test(tool) ? words.flatMap((w, i) => (/^(--with-requirements|-r|--requirements)$/.test(w) && words[i + 1] ? [{ ecosystem: 'PyPI' as const, dir, file: words[i + 1]! }] : [])) : [];
  if (extra.length || !Object.hasOwn(PROJECT, tool) || !(PROJECT[tool]!.test(plain[0] ?? '') || (tool === 'yarn' && !plain.length && !words.some((w) => /^(-v|--version|-h|--help)$/.test(w))))) return extra;
  const python = !/^(npm|pnpm|yarn|bun)$/.test(tool);
  return [{ ecosystem: python ? 'PyPI' : 'npm', dir, file: python ? 'pyproject.toml' : 'package.json' }];
}

/** The words of a simple command, without what stands in front of it. */
function wordsOf(command: string, inContainer = true): string[] {
  let words = (command.match(/(?:"[^"]*"|'[^']*'|[^\s"'])+/g) ?? []).map((w) => w.replace(/["']/g, ''));
  while (words.length && (BEFORE.test(words[0]!) || /^(-|$)/.test(words[0]!))) words = words.slice(1);
  // conda run -n x pip install y, docker compose exec web npm install y
  if (THROUGH.test(toolOf(words)) && (inContainer || !/^(docker|podman)/.test(toolOf(words)))) {
    const run = words.findIndex((w) => /^(exec|run)$/.test(w));
    const at = run < 1 ? -1 : words.findIndex((w, i) => i > run && /^(npm|npx|pnpm|yarn|bunx?|pip[\d.]*|python[\d.]*|uvx?|pipx|poetry)$/.test(w));
    if (at > 0) return words.slice(at);
  }
  return words;
}
const toolOf = (words: string[]) => (words[0] ?? '').replace(/^.*[\\/]/, '').replace(/\.(cmd|exe)$/i, '').toLowerCase();

/** cat > file <<EOF, its lines, EOF. */
const HEREDOC = /^([^\n]*?)<<-?\s*(['"]?)([A-Za-z_]\w*)\2([^\n]*)\n([\s\S]*?)\n\s*\3(?=\s|$)/gm;

/** What one simple command (no pipes, no ;) installs or runs from a registry. */
function namesIn(command: string): Wanted[] {
  const words = wordsOf(command);
  const tool = toolOf(words);
  if (/^(python[\d.]*|py)$/.test(tool)) {
    const m = words.indexOf('-m');
    return m > 0 && words[m + 1] === 'pip' ? namesIn(words.slice(m + 1).join(' ')) : [];
  }
  if (/^(npx|npm|pnpm|pnpx|yarn|bunx?|uvx?|pipx|deno)$/.test(tool)) {
    const fetched = runnerPackages([tool, ...words.slice(1)]).flatMap((p) => (p.ecosystem === 'image' ? [] : [{ ecosystem: p.ecosystem, name: p.name }]));
    if (fetched.length) return fetched;
  }
  // npm pkg set dependencies.x=1 writes a name into package.json for the next install.
  if (tool === 'npm' && words[1] === 'pkg') return words.flatMap((w) => /^\w*[dD]ependencies\.([^=]+)=/.exec(w)?.[1] ?? []).map((name) => ({ ecosystem: 'npm', name }));
  const kind = tool.replace(/^pip[\d.]+$/, 'pip');
  if (!Object.hasOwn(ADDS, kind)) {
    // claude mcp add x -- npx -y pkg: another program's command after --.
    const rest = words.indexOf('--');
    return rest > 0 ? namesIn(words.slice(rest + 1).join(' ')) : [];
  }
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
export const installNames = (args: unknown): Wanted[] => installsIn(args).names;

/** The same, with the files the commands install from, files they write first, and the folder the call names. */
export function installsIn(args: unknown): { names: Wanted[]; lists: List[]; written: (Omit<List, 'ecosystem'> & { text: string; more?: boolean })[]; dir: string } {
  const out = new Map<string, Wanted>();
  const lists: List[] = [];
  const written: ReturnType<typeof installsIn>['written'] = [];
  let base = '';
  const read = (whole: string, depth = 0) => {
    let dir: string[] = [];
    // cat > requirements.txt <<EOF: what is written to such a file is a list or a text, not commands.
    // shortcut: more than 50 are left as they are; matching each to its end would take too long.
    const text = whole.split('<<', 52).length > 51 ? whole : whole.replace(HEREDOC, (all, first: string, _q, _end, second: string, body: string) => {
      const file = /(?:>|\btee\s)\s*["']?([^\s"'<>|&;]+\.(?:json|txt|in|toml|md|rst|ya?ml))\b/.exec(`${first} ${second}`)?.[1];
      if (!file) return all;
      written.push({ dir: [/(?:^|[\n;&])\s*cd\s+["']?([^\s"';&]+)/.exec(whole)?.[1] ?? ''], file, text: body });
      return `${first} ${second}\n`;
    });
    const wentTo = [/(?:^|[\n;&])\s*cd\s+["']?([^\s"';&]+)/.exec(whole)?.[1] ?? ''];
    // echo x >> requirements.txt
    for (const m of text.matchAll(/\b(?:echo|printf)\s+(?:-\w+\s+)?("[^"]*"|'[^']*'|[^\s"'<>|;&]+)\s*(>>?)\s*["']?([^\s"'<>|;&]+\.(?:txt|in|json))\b/g)) written.push({ dir: wentTo, file: m[3]!, text: `\n${m[1]!.replace(/^["']|["']$/g, '').replaceAll('\\n', '\n')}\n`, more: m[2] === '>>' });
    // pip install $(cat list.txt), xargs pip install < list.txt
    if (/\bpip[\d.]*\s+install\b/.test(text)) for (const m of text.matchAll(/(?:\bcat\s+|<\s*)([^\s"'<>|;&()]+\.(?:txt|in))\b/g)) lists.push({ ecosystem: 'PyPI', dir: wentTo, file: m[1]! });
    // Continued lines are one; where output goes and what a comment says is not a package.
    const plain = text.replace(/[\\`]\r?\n/g, ' ').replace(/(^|\s)#[^\n]*/g, '$1').replace(/(^|\s)(?:\d?>&\d|&?\d?>>?\s*[^\s;|&]+|<\s*[^\s;|&<>()]+)/g, '$1 ');
    for (const part of plain.match(/(?:"[^"]*"|'[^']*'|[^;&|(){}`\n"'])+/g) ?? []) {
      const to = /^\s*(?:cd|pushd)\s+["']?([^"']+?)["']?\s*$/.exec(part)?.[1];
      if (to && dir.length < 20) dir = [...dir, to];
      // Another registry: what the public one says of these names does not count.
      if (OTHER_REGISTRY.test(part)) continue;
      lists.push(...listsIn(part, dir));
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
      for (const [k, x] of Object.entries(v)) if (typeof x === 'string' && CWD_KEY.test(k)) base ||= x;
      for (const [k, x] of Object.entries(v)) visit(x, depth + 1, live || COMMAND_KEY.test(k));
    }
  };
  visit(args, 0, typeof args === 'string');
  return { names: [...out.values()], lists: lists.slice(0, 20), written, dir: base };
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
