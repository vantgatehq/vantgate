// The release an install would fetch, when it came out less than a day ago. Whoever takes over a known package publishes
// a bad release under its good name; most are reported within a day (2,038 of 2,452 on npm since 2025), and until then no list has them.
// pnpm, Yarn and Deno wait a day by themselves; npm, pip and uv only when told to.

export interface Release {
  version: string;
  /** Hours since it came out. */
  hours: number;
  /** The one before it that is old enough, when the command left the choice to the tool. */
  older?: string;
  /** Instead of `older`: the one before it, which has a published security hole (its id in `closes`) that this release closes. */
  unsafe?: string;
  closes?: string;
}

export const YOUNG = 24 * 36e5;
type Registry = 'npm' | 'PyPI' | 'crates.io';
interface Version {
  numbers: number[];
  /** What stands after the numbers, in parts: beta, 1. */
  rest: string[];
  /** Before the release of these numbers (a beta), or after it (post1 on PyPI). */
  side: -1 | 0 | 1;
}
/** A version as its registry reads it: on PyPI 2.0.0-beta.1 and 2.0b1 are one release, and so are 2 and 2.0. */
function parse(text: string): Version {
  const [, numbers = '', after = ''] = /^v?(\d+(?:\.\d+)*)([^+]*)/i.exec(text) ?? [];
  const names: Record<string, string> = { alpha: 'a', beta: 'b', c: 'rc', pre: 'rc', preview: 'rc', dev: '-', r: 'post', rev: 'post' };
  const rest = (after.toLowerCase().match(/\d+|[a-z]+/g) ?? []).map((x) => (Object.hasOwn(names, x) ? names[x]! : x));
  return { numbers: numbers.split('.').map(Number), rest, side: !rest.length ? 0 : rest[0] === 'post' ? 1 : -1 };
}
const byNumbers = (a: number[], b: number[]) => {
  for (let i = 0; i < Math.max(a.length, b.length); i++) if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) - (b[i] ?? 0);
  return 0;
};
function compare(a: Version, b: Version): number {
  const first = byNumbers(a.numbers, b.numbers) || a.side - b.side;
  if (first) return first;
  for (let i = 0; i < Math.max(a.rest.length, b.rest.length); i++) {
    const [x = '', y = ''] = [a.rest[i], b.rest[i]];
    if (x !== y) return /^\d/.test(x) && /^\d/.test(y) ? Number(x) - Number(y) : x < y ? -1 : 1;
  }
  return 0;
}

/**
 * Whether a range of npm, pip or cargo takes this version. What is not understood counts as yes: the user is asked rather than not.
 * `pre`: a beta is taken by any range. Otherwise only by one that names a beta itself, on npm and crates.io one of the same numbers.
 */
export function allows(range: string, version: string, registry: Registry = 'npm', pre = false): boolean {
  const v = parse(version);
  const python = registry === 'PyPI';
  return range.replace(/(\S+)\s+-\s+(\S+)/g, '>=$1 <=$2').split('||').some((part) => {
    const clauses = part.replace(/([\^~<>=!])\s+/g, '$1').split(/[\s,]+/).filter((c) => c && !/^[x*]$/i.test(c)).map((c) => /^(\^|~=|~|>=|<=|===?|=|!=|>|<|)(v?\d+(?:\.\d+)*(?:[-.]?(?!x\b)[a-z][\w.-]*|-[\w.-]+)?)((?:\.[x*])*)/i.exec(c));
    if (v.side < 0 && !pre && !clauses.some((m) => m && parse(m[2]!).side < 0 && (python || !byNumbers(parse(m[2]!).numbers, v.numbers)))) return false;
    return clauses.every((m) => {
      if (!m) return true;
      const [, op, text, any] = m;
      const n = parse(text!);
      const c = compare(v, n);
      const same = (count: number) => c >= 0 && n.numbers.slice(0, count).every((x, i) => (v.numbers[i] ?? 0) === x);
      // For npm and cargo 1.2 is each 1.2.x, for pip it is 1.2.0.
      const group = any || (!python && n.numbers.length < 3) ? same(n.numbers.length) : c === 0;
      if (op === '>=') return c >= 0;
      if (op === '>') return c > 0 && (python || !group);
      if (op === '<=') return c <= 0 || (!python && group);
      if (op === '<') return c < 0;
      if (op === '!=') return !group;
      if (op === '^') return same(n.numbers.findIndex((x) => x > 0) + 1 || n.numbers.length);
      if (op === '~') return same(Math.min(2, n.numbers.length));
      if (op === '~=') return same(n.numbers.length - 1);
      return group;
    });
  });
}

/** The release npx or uvx takes for a range, of those that came out until `by`. `poor` ones only when there is no other; `latest` first when it fits. */
export function newestOf(range: string, out: Record<string, number>, { by = Infinity, poor = () => false, latest, registry = 'npm' }: { by?: number; poor?: (version: string) => boolean; latest?: string; registry?: Registry } = {}): string | undefined {
  const old = Object.keys(out).filter((v) => /^v?\d/i.test(v) && !(out[v]! > by));
  if (latest !== undefined && old.includes(latest) && !poor(latest) && allows(range, latest, registry, !range)) return latest;
  const pre = registry === 'PyPI' && old.every((v) => parse(v).side < 0);
  const all = old.filter((v) => allows(range, v, registry, pre)).map((v) => ({ v, poor: poor(v), parsed: parse(v) }));
  return all.sort((a, b) => Number(a.poor) - Number(b.poor) || compare(b.parsed, a.parsed))[0]?.v;
}

export interface Known {
  /** When each release came out. */
  out: Record<string, number>;
  /** Taken back (PyPI): installed only when asked for by its number, and never named as the one to take. */
  yanked?: string[];
  /** These ask the registry again, and only when there is a young release: which one a tag stands for, */
  tags(): Promise<Record<string, unknown>>;
  /** whether a release is still to be had, */
  there(version: string): Promise<boolean>;
  /** and the published security hole that `older` has and `version` closes. */
  hole?(older: string, version: string): Promise<string | undefined>;
}

/** The release that `spec` (what stands after the name: 1.2.3, ^1, latest, ==2.0, or nothing) picks, and what it was picked from. */
export async function pick(spec: string, { out, yanked = [], tags }: Known, registry: Registry = 'npm') {
  const wanted = spec.trim();
  const tag = /^[a-z]/i.test(wanted) && !/^[vx][\d.x*]*$/i.test(wanted);
  // One this long is not read: it may come from a project's own package.json.
  const range = tag || wanted.length > 1000 ? '' : wanted;
  // The newest first.
  const parsed = new Map(Object.keys(out).filter((v) => /^v?\d/i.test(v)).map((v) => [v, parse(v)]));
  const all = [...parsed.keys()].filter((v) => !yanked.includes(v) || /^(===?)?[^=<>~^!,*]+$/.test(range)).sort((a, b) => compare(parsed.get(b)!, parsed.get(a)!));
  // A beta is taken when there is nothing else.
  const pre = all.every((v) => parsed.get(v)!.side < 0);
  // Without an answer about the tags the newest that fits counts: a young one must not get by because the second question failed.
  const named = await tags().catch(() => undefined);
  const latest = String(named?.latest);
  let version: string | undefined;
  if (tag && wanted !== 'latest') version = named ? String(named[wanted]) : all[0];
  else if (/^\d/.test(latest) && allows(range, latest, registry, true)) version = latest;
  version ??= all.find((v) => allows(range, v, registry, pre));
  return { version, all, parsed, range, other: tag && wanted !== 'latest' };
}

/** That release when it is a young one. */
export async function youngRelease(spec: string, known: Known, now: number, registry: Registry = 'npm'): Promise<Release | undefined> {
  const { out, yanked = [], there, hole } = known;
  const isYoung = (v: string) => now - out[v]! < YOUNG;
  if (!Object.keys(out).some(isYoung)) return undefined;
  const { version, all, parsed, range, other } = await pick(spec, known, registry);
  // A tag may already stand for a release that has no date yet: that one is minutes old.
  if (version === undefined || !/^\d/.test(version) || (version in out && !isYoung(version))) return undefined;
  const release: Release = { version, hours: Math.max(0, Math.floor((now - (out[version] ?? now)) / 36e5)) };
  // A tag other than latest may stand for anything, so no other release is named for it.
  if (other) return release;
  const before = all.filter((v) => !isYoung(v) && !yanked.includes(v) && compare(parsed.get(v)!, parse(version)) < 0 && allows(range, v, registry));
  for (const older of before.slice(0, 3)) {
    if (!(await there(older).catch(() => false))) continue;
    const closes = await hole?.(older, version).catch(() => undefined);
    return { ...release, ...(closes ? { closes, unsafe: older } : { older }) };
  }
  return release;
}

/** How the tools these names are installed with can be told to wait a day. */
export function howToWait(what: { tool?: string }[], now = Date.now()): string {
  const tools = new Set(what.map((w) => w.tool));
  return [
    tools.has('npm') && `\`--before=${new Date(now - YOUNG).toISOString().slice(0, 10)}\` for one install or \`npm config set min-release-age 1\` for all (npm 11.10 or later)`,
    tools.has('pip') && '`--uploaded-prior-to P1D` for one install or `pip config set global.uploaded-prior-to P1D` for all (pip 26.1 or later)',
    tools.has('uv') && '`--exclude-newer "1 day"` for one install or `exclude-newer = "1 day"` in uv.toml for all',
  ].filter(Boolean).join('; ');
}

type Found = { name: string; ecosystem?: string; tool?: string; release?: Release };
const list = (what: Found[], one: (w: Found) => string) => {
  const all = [...new Set(what.map(one))]; // the proxy knows a name from the command and from the files it reads
  return all.slice(0, 5).join(', ') + (all.length > 5 ? ` and ${all.length - 5} more` : '');
};
const out = ({ name, release: r }: Found) => `${name} ${r!.version} (out for ${r!.hours < 1 ? 'less than an hour' : r!.hours === 1 ? '1 hour' : `${r!.hours} hours`}${r!.closes ? `; it closes the security hole ${r!.closes}, which ${r!.unsafe} has` : ''})`;
const WHY = 'When somebody takes over a known package, the bad release is mostly found within a day';

/** For the question about releases that the command itself names, or that have none before them. */
export const askYoung = (what: Found[]): string => `It installs ${list(what, out)}.\nBad releases are mostly found within a day. Do you need this one today?`;

/** For the AI: the command left the choice to the tool, so nobody asked for this release, and an older one does. */
export function stopYoung(what: Found[]): string {
  const how = howToWait(what);
  return `this would install ${list(what, out)}. ${WHY}, so install the release before it: ${list(what, (w) => `${w.name}${w.ecosystem === 'PyPI' ? '==' : '@'}${w.release!.older}`)}.${how && ` The tool can leave out such new releases by itself, also among the packages these depend on: ${how}.`} If the user needs the new one, name its version in the command; the user is asked then`;
}

const TOOL: Record<string, string> = { npx: 'npm', pnpx: 'pnpm', bunx: 'bun', uvx: 'uv', pipx: 'pip' };
/** The tool whose settings count. */
export const settingsOf = (tool: string) => (Object.hasOwn(TOOL, tool) ? TOOL[tool]! : tool);

/** The setting that makes each tool wait, as an option, in the environment and in its files. */
const KEYS: Record<string, string> = { npm: 'min[-_]release[-_]age', pnpm: 'minimum[-_]?release[-_]?age', yarn: 'npm[-_]?minimal[-_]?age[-_]?gate', bun: 'minimum[-_]?release[-_]?age', uv: 'exclude[-_]newer', pdm: 'exclude[-_]newer', pip: 'uploaded[-_]prior[-_]to', poetry: 'min[-_]release[-_]age', cargo: 'min[-_]publish[-_]age' };
/** Names left out of the waiting. */
const EXCEPT = /(?:release[-_]?age[-_]?exclu\w*|npm[-_]?preapproved[-_]?packages|exclude[-_]newer[-_]package)([^]{0,20000})/gi;
/** What a bare number counts, in milliseconds. */
const UNIT: Record<string, number> = { npm: 864e5, poetry: 864e5, pnpm: 6e4, yarn: 6e4, bun: 1e3 };
const SPAN: Record<string, number> = { w: 7 * 864e5, d: 864e5, h: 36e5, m: 6e4, s: 1e3 };
/** How long each setting of this name makes the tool wait, in milliseconds: 0 for one nothing here can read, Infinity for one the shell fills in. */
const agesIn = (key: string, text: string, unit = 0): number[] => [...text.matchAll(new RegExp(String.raw`^[^\S\n]{0,40}(?:--(?:config\.)?|["']|(?:p?npm|yarn|bun|uv|pip|pdm|poetry|cargo)_(?:config_)?)?(?:registry_)?(?:global[-_])?(?:${key})["']?(?:[^\S\n]{0,9}[=:][^\S\n]{0,9}|[^\S\n]{1,9})["']?([\w$][\w:.+-]{0,40}(?:[^\S\n][a-z]{1,9})?)`, 'gim'))].map(([, value]) => {
  if (value!.startsWith('$')) return Infinity;
  if (/^\d{4}-\d/.test(value!)) return Date.now() - Date.parse(value!) || 0;
  if (/^[\d.]+$/.test(value!)) return Number(value) * unit || 0;
  let time = false; // P1M is a month, PT1M a minute
  let span = 0;
  for (const [, t, n, u] of value!.toLowerCase().matchAll(/(t)?(\d+(?:\.\d+)?)\s?([a-z])/g)) {
    time ||= t !== undefined;
    span += Number(n) * (/^p/i.test(value!) && u === 'm' && !time ? 30 * 864e5 : (SPAN[u!] ?? 0));
  }
  return span;
});
/** 'on' when each of them waits a day (which one of two counts is up to the tool), undefined when it is not set. */
function setTo(key: string, text: string, unit?: number): 'on' | 'off' | undefined {
  const ages = agesIn(key, text, unit);
  return ages.length ? (ages.every((a) => a >= YOUNG) ? 'on' : 'off') : undefined;
}
/** The options of a command, one on a line. */
const optionsOf = (line: string) => (line.match(/(?<![^\s])(?:--[\w.-]+(?:[=\s]\s?(?:"[^"]*"|'[^']*'|\S+))?|(?:p?npm|yarn|bun|uv|pip|pdm|poetry|cargo)_\w+=(?:"[^"]*"|'[^']*'|\S+))/gi) ?? []).join('\n');
/** How long npm or uv is told to wait, by a command (`line`) or by a settings file. */
export const waitsSaid = (tool: string, text: string, line = false): number[] => (tool === 'npm' ? [KEYS.npm!, 'before'] : [KEYS[tool]!]).flatMap((key) => agesIn(key, line ? optionsOf(text) : text, UNIT[tool]));
/**
 * An .npmrc the way npm reads it, one `key=value` on a line: quotes and variables also in the names, and nothing from the first [section] on.
 * Otherwise `"\u0072egistry"=...` names a registry that only npm sees.
 */
export function npmrc(text: string, env: NodeJS.ProcessEnv): string {
  const plain = (raw: string) => {
    let t = raw.trim();
    if (/^(".*"|'.*')$/.test(t)) {
      if (t.startsWith("'")) t = t.slice(1, -1);
      try {
        t = String(JSON.parse(t));
      } catch {
        // stays as it is written
      }
    } else t = t.replace(/(?<!\\)[;#].*$/, '').replace(/\\([;#\\])/g, '$1').trim();
    return t.replace(/\$\{([^}?]{1,200})(\?)?\}/g, (all, name: string, none?: string) => env[name] ?? (none ? '' : all)).replace(/\s+/g, ' ');
  };
  const out: string[] = [];
  for (const line of text.split(/[\r\n]+/)) {
    if (/^\[[^\]]*\]\s*$/.test(line)) break;
    const at = line.indexOf('=');
    if (!/^\s*([;#]|$)/.test(line)) out.push(at < 0 ? `${plain(line)}=true` : `${plain(line.slice(0, at))}=${plain(line.slice(at + 1))}`);
  }
  return out.join('\n');
}
const FILES: Record<string, string[]> = { npm: ['.npmrc'], pnpm: ['pnpm-workspace.yaml', '.npmrc'], yarn: ['.yarnrc.yml'], bun: ['bunfig.toml'], uv: ['uv.toml', 'pyproject.toml'], poetry: ['poetry.toml'], cargo: ['.cargo/config.toml'] };
const HOME_FILES: Record<string, string[]> = { npm: ['.npmrc'], pnpm: ['.config/pnpm/config.yaml', '.config/pnpm/rc', '.npmrc'], yarn: ['.yarnrc.yml'], bun: ['.bunfig.toml'], uv: ['.config/uv/uv.toml', 'AppData/Roaming/uv/uv.toml'], pip: ['.config/pip/pip.conf', '.pip/pip.conf', 'Library/Application Support/pip/pip.conf', 'AppData/Roaming/pip/pip.ini'], poetry: ['.config/pypoetry/config.toml', 'Library/Application Support/pypoetry/config.toml', 'AppData/Roaming/pypoetry/config.toml'], cargo: ['.cargo/config.toml'] };

/**
 * Whether the tool waits by itself, for one command at a time: the settings are read once. `npm` gives npm's version: before 11.10 it takes the
 * setting without a word and does not wait.
 * shortcut: of the other tools the version is not looked at, so one too old for the setting it was given is not asked about.
 */
export function waits(tool: string, dirs: string[], home: string, read: (path: string) => string, env: NodeJS.ProcessEnv, npm: () => string | undefined): (line: string, name?: string) => boolean {
  const key = KEYS[tool];
  if (!key) return () => false;
  const fromEnv = Object.entries(env).filter(([k]) => (tool === 'npm' || tool === 'pnpm' ? /^(npm|pnpm)_config_/i : new RegExp(`^${tool}_`, 'i')).test(k)).map(([k, v]) => `${k}=${v}`);
  const files = [...dirs.flatMap((d) => (FILES[tool] ?? []).map((f) => `${d}/${f}`)), ...(HOME_FILES[tool] ?? []).map((f) => `${home}/${f}`), ...(tool === 'npm' && env.npm_config_userconfig ? [env.npm_config_userconfig] : []), ...(tool === 'pip' ? [env.PIP_CONFIG_FILE ?? '/etc/pip.conf'] : [])];
  const knows = () => byNumbers(parse(npm() ?? '').numbers, [11, 10]) >= 0;
  const says = (text: string) => {
    const set = setTo(key, text, UNIT[tool]);
    // In one file `before` wins.
    return (tool === 'npm' ? setTo('before', text) : undefined) ?? (tool === 'npm' && set === 'on' && !knows() ? undefined : set);
  };
  // The first that says something counts, as it does for the tools; the files of the project come before those of the user.
  const first = (all: string[]) => all.map(says).find((s) => s !== undefined);
  const texts = [fromEnv.join('\n'), ...files.map((f) => (tool === 'npm' ? npmrc(read(f), env) : read(f)).replace(/^[^\S\n]*[#;].*$/gm, ''))];
  const text = texts.join('\n');
  const settings = first(texts);
  // uvx does not look at the project it is started in.
  const users = tool === 'uv' ? first(texts.filter((_, i) => !i || files[i - 1]!.startsWith(`${home}/.config/`) || files[i - 1]!.startsWith(`${home}/AppData/`))) : settings;
  const except = (t: string) => [...t.matchAll(EXCEPT)].flatMap((m) => m[1]!.match(/[@\w./*-]+/g) ?? []).map((n) => n.replace(/(?<=.)@.*$/, '').toLowerCase());
  const always = except(text);
  // pnpm 11 and Yarn 4.15 wait a day unless told not to.
  const [, by, version] = /"packageManager"\s*:\s*"(pnpm|yarn)@(\d+\.\d+)/.exec(dirs.map((d) => read(`${d}/package.json`)).find((t) => t.includes('"packageManager"')) ?? '') ?? [];
  const itself = by === tool && byNumbers(parse(version!).numbers, by === 'pnpm' ? [11] : [4, 15]) >= 0 && settings !== 'off';
  // What the command says wins over the settings.
  const ofLine = (line: string) => {
    const options = optionsOf(line);
    const names = [...always, ...except(options)];
    const off = tool === 'npm' && /(?<![^\s])--no-(before|min-release-age)(?![\w-])/.test(line) ? 'off' : undefined;
    return { on: (off ?? says(options) ?? (/\buvx\b|\buv\s+tool\b/.test(line) ? users : settings) ?? (itself ? 'on' : 'off')) === 'on', names: new Set(names), some: names.filter((n) => n.includes('*')).slice(0, 100) };
  };
  let last: ({ line: string } & ReturnType<typeof ofLine>) | undefined;
  return (line, name = '') => {
    if (last?.line !== line) last = { line, ...ofLine(line) };
    const n = name.toLowerCase();
    return last.on && !last.names.has(n) && !last.some.some((p) => (p.endsWith('*') && !p.slice(0, -1).includes('*') ? n.startsWith(p.slice(0, -1)) : true));
  };
}
