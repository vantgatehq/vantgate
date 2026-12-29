// Packages an AI tool may have made up (slopsquatting): a call whose arguments install an npm or PyPI package is
// checked against the registry first. A name the registry does not know is refused; one first published less than
// 30 days ago is asked about, and so is a release that came out less than a day ago (young.ts). The proxy looks the names up before the gate sees the call, so the gate stays free of I/O.

import { runnerPackages } from './configs.ts';
import { goneTo, programLines, shellCommands } from './named.ts';
import type { Risk } from './outgoing.ts';
import { allows, type Known, pick, type Release, settingsOf, youngRelease } from './young.ts';

export type Ecosystem = 'npm' | 'PyPI' | 'crates.io';
export type Fact = 'missing' | 'malware' | 'new' | 'young' | 'rare' | 'ok' | 'unknown';
export interface Wanted {
  ecosystem: Ecosystem;
  name: string;
  /** The folders the command went into first (cd x && npm i y). */
  dir?: string[];
  /** npx name, bunx name: runs what is installed under that name in the project, and fetches only what is not. */
  local?: true;
  /** For a name in the command itself: what stands after it (a version, a range, a tag or nothing), the tool, and the command. */
  spec?: string;
  tool?: string;
  line?: string;
  /** Brings a package that is there already up to date: only how old the release is counts. Without a spec, what package.json says decides. */
  update?: true;
  /** The tool itself leaves young releases out. */
  waits?: true;
  /** The young release that would be installed; filled in with the fact 'young'. */
  release?: Release;
  /** How many versions npm took in during the last nine days; filled in by `lookUp`. */
  recent?: number;
}

const NPM_NAME = /^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/i;
const PY_NAME = /^[a-z0-9]([\w.-]*[a-z0-9])?$/i;

// shortcut: only arguments named like a command (command, cmd, script, ...) are read, and as plain words; names put
// together by the shell from variables are not seen, nor a tool that takes its command under another name.
// Names listed in a file (package.json, requirements.txt) are read by listed.ts.
const COMMAND_KEY = /^(command|commands|cmd|script|shell|args|argv|run|input|code)$/i;
export const CWD_KEY = /^(cwd|workdir|working_?dir(ectory)?)$/i;
// Tools that install or run a package, under each name they go by. One is looked for anywhere in a simple command
// (sudo -u x npm, timeout 60 pip, docker exec app yarn), except after a tool that only shows or searches its words.
const TOOL = /^(npm|npx|pnpm|pnpx|yarn|bunx?|pip|uvx?|pipx|poetry|pdm|pipenv|rye|cargo|deno|python)$/;
const UPDATES: Record<string, RegExp> = { npm: /^u([pd]\w*)?$/i, pnpm: /^(up|update|upgrade)$/, yarn: /^(up|upgrade)$/, bun: /^update$/ };
const TEXT = /^(echo|printf|cat|[ef]?grep|rg|ag|findstr|sed|awk|git|gh|man|which|type|alias)$/;
const THROUGH = /^(poetry|pdm|pipenv|rye|uv)$/;
const ELSEWHERE = /^(docker(-compose)?|podman|kubectl|ssh)$/;
// npm takes any beginning of a command that is not shared (npm insta, npm exe) and has names for typing errors.
const ADDS: Record<string, RegExp> = { npm: /^(i|in|ins(t(al{0,2})?)?|isnt(al{0,2})?|install-?t(est?)?|add?|it)$/i, pnpm: /^(i|it|install(-test)?|add)$/, yarn: /^add$/, bun: /^(a|i|add|install)$/, pip: /^(install|download|wheel|lock)$/, uv: /^(add|install)$/, pipx: /^(install|inject)$/, poetry: /^add$/, pdm: /^add$/, pipenv: /^install$/, rye: /^(add|install)$/, cargo: /^(add|install|binstall)$/ };
/** Words that may stand between the tool and what it does: yarn workspace web add, uv pip install, cargo +nightly add. */
const BETWEEN = /^(global|workspace|workspaces|foreach|pip|tool|self|plugin|recursive|multi|m|runpip|\+.*)$/;
const NPM_VALUE = /^(-w|-C|-F|--(workspace|prefix|registry|tag|omit|include|loglevel|filter|dir|cwd|cache|userconfig|install-strategy|before|min-release-age|minimum-release-age))$/;
const CARGO_VALUE = /^(-[FjpZ]|--(features|version|vers|root|rename|target|target-dir|profile|package|manifest-path|jobs|bin|example|config|color))$/;
const PY_VALUE = /^(-[ceitpGE]|-[a-zA-Z]*r|--(requirements?|constraints?|editable|target|prefix|root|python|python-version|platform|abi|implementation|only-binary|no-binary|progress-bar|timeout|retries|proxy|trusted-host|cache-dir|log|find-links|group|extras?|optional|source|script|project|directory|package|tag|branch|rev|index-strategy|suffix|uploaded-prior-to|exclude-newer(-package)?))$/;
const OTHER_REGISTRY = /(^|\s)((--registry|--index-url|--extra-index-url|--index|--default-index)(\s|=)|-i[\s=]*["']?(\w+:\/\/|\$))/;

// Where the command itself says to take packages from: an option, or a variable before it or set earlier in the same text.
// An address in a variable of the user's own (--index-url $PIP_INDEX) is the user's; one that another command puts together cannot be read here.
const FROM_VARIABLE = /^(?:npm_config_registry|(?:PIP|UV)_[A-Z_]{0,20}(?:INDEX|LINKS)[A-Z_]{0,5}|PDM_PYPI_URL|PIPENV_PYPI_MIRROR|YARN_(?:NPM_)?REGISTRY(?:_SERVER)?|BUN_CONFIG_REGISTRY)$/i;
const FROM_OPTIONS = ['registry', 'index-url', 'extra-index-url', 'find-links', 'default-index', 'pypi-mirror', 'pypi-url'];
const FROM_KEY = /(?:^|[.:])(?:registry|(?:npm)?RegistryServer|(?:extra-)?index-url|find-links)$/i;
// npm, pip and uv take the start of a name for all of it, npm also with one dash or three.
const namesFrom = (option: string) => /^-+@[\w.-]{1,100}:registry$/i.test(option) || (/^-+[a-z][\w-]+$/i.test(option) && FROM_OPTIONS.some((o) => option.length > 3 && o.startsWith(option.replace(/^-+/, '').toLowerCase())));
/** The address that a word names: also corp=https://..., and a $ that another command fills in. */
const addressIn = (word = '') => /^(?:[\w-]{1,60}=)?((?:[a-z][\w+.-]{0,20}:)?\/\/\S{1,500})$/i.exec(word)?.[1] ?? (word === '$' ? word : undefined);
// These give what stands after the first word of their own to the program they start: npx openapi-ts --input https://... is not about packages.
const HANDS_REST = /^(?:npx|pnpx|bunx|uvx)$/;
/** What a simple command says about it, the words without that, and whether it only sets variables. */
function fromIn(piece: string): { from: string[]; rest: string; sets: boolean } {
  // As the shell reads them: quotes gone, also inside a word, and $'...'.
  const raw = piece.match(/(?:"[^"]*"|'[^']*'|\\[^]|[^\s"'\\])+/g) ?? [];
  const words = raw.map((w) => w.replace(/\$?(["'])([^]*?)\1/g, '$2').replace(/\\(?=[/:.@"'-])/g, '').trim());
  let end = words.length;
  const at = words.findIndex((w) => TOOL.test(toolOf(w)));
  const tool = toolOf(words[at]);
  const start = HANDS_REST.test(tool) ? at : at >= 0 ? words.findIndex((w, i) => i > at && i < at + 4 && (/^(?:pnpm|yarn)$/.test(tool) ? /^dlx$/ : tool === 'uv' || tool === 'pipx' ? /^run$/ : tool === 'bun' ? /^x$/ : /^(?!)/).test(w)) : -1;
  if (start >= 0) {
    const own = words.findIndex((w, i) => i > start && !w.startsWith('-') && !(words[i - 1]!.startsWith('-') && !words[i - 1]!.includes('=') && (addressIn(w) || /^(?:-p|--package|--with|--from|--python)$/.test(words[i - 1]!) || NPM_VALUE.test(words[i - 1]!) || PY_VALUE.test(words[i - 1]!))));
    if (own >= 0) end = own;
  }
  const from: string[] = [];
  const left: string[] = [];
  for (let i = 0; i < words.length; i++) {
    const [, name = words[i]!, value] = /^([^=]{1,120})=([^]*)$/.exec(words[i]!) ?? [];
    const option = i < end && (namesFrom(name) || /^-[a-z]{0,5}[if]$/i.test(name));
    const given = (option || FROM_VARIABLE.test(name)) && value !== undefined ? addressIn(value) : option ? addressIn(words[i + 1]) : i < end ? addressIn(/^-[a-z]{0,5}[if](?=\w+:\/\/)(.+)$/i.exec(words[i]!)?.[1]) : undefined;
    if (given === undefined) left.push(raw[i]!);
    else from.push(given), (i += option && value === undefined ? 1 : 0);
    // pipx install --pip-args='--index-url https://...' x
    if (name === '--pip-args' && value) from.push(...fromIn(value).from);
  }
  // npm config set registry https://..., pip config set global.index-url https://...
  if ((/^(?:npm|pnpm|yarn|pip)$/.test(tool) || (tool === 'python' && words.includes('pip'))) && words.some((w) => /^(?:set|config|c)$/.test(w)) && !words.includes('pkg')) words.forEach((w, i) => {
    const [, key = w, value = words[i + 1]] = /^([^=]{1,120})=([^]*)$/.exec(w) ?? [];
    const given = FROM_KEY.test(key) ? addressIn(value) : undefined;
    if (given) from.push(`set ${given}`);
  });
  return { from, rest: left.join(' '), sets: /^\s*(?:(?:export|declare|typeset|set)\s|\$env:|\w+=\S*\s*$)/.test(piece) };
}

/** The public registries under their own address say nothing new. */
const PUBLIC_REGISTRY = /(?<!\S)(?:--registry|--(?:extra-)?index-url|--index|--default-index|-i)[\s=]{1,9}["']?https:\/\/(?:registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org\/simple)\/?["']?(?!\S)/g;
const NPM_FILE = /^(?:[^:]+@)?https:\/\/registry\.(?:npmjs\.org|yarnpkg\.com)\/((?:@[\w.-]+(?:\/|%2f))?[\w.-]+)\/-\/[\w.-]+?-(\d+\.\d+\.\d+[\w.+-]*)\.tgz$/i;

/** A file of package names that a command installs from, and the folder the command had changed to. */
interface List {
  ecosystem: Ecosystem;
  /** Folders gone to, one after the other. */
  dir: string[];
  file: string;
}
/** Commands that install what the project's own file lists. */
const PROJECT: Record<string, RegExp> = { npm: /^(i|in|ins(t(al{0,2})?)?|isnt(al{0,2})?|install-?t(est?)?|add?|it|u([pd]\w*)?)$/i, pnpm: /^(i|it|install(-test)?|update|up|upgrade)$/, yarn: /^(install|up|upgrade)$/, bun: /^(i|install|update)$/, uv: /^(sync|lock|run)$/, poetry: /^(install|sync|lock|update)$/, pdm: /^(install|sync|lock|update)$/ };

/** An install in a project: it may run what the project's own files say (see installcode.ts). */
export interface Install {
  tool: string;
  dir: string[];
  /** The command itself turns scripts off. */
  quiet: boolean;
  /** npm runs the project's own scripts only when it is given no package to add or remove. */
  names: string[];
  /** For the Python tools: the words after the tool. */
  args?: string[];
  /** Called as python -m pip. */
  asModule: boolean;
}
const NPM_ALONE = /^(i|in|ins\w*|isnt\w*|add?|un\w*|r|rm|remove)$/i;
const NO_VALUE = /^(-[DSEPOBf]+|--(save(-\w+)?|no-[\w-]+|force|legacy-peer-deps|ignore-scripts))$/;
/** Commands that put a project's packages in place, or change them, with the scripts that go with it. */
const INSTALLS: Record<string, RegExp> = { npm: /^(i|in|ins(t(al{0,2})?)?|isnt(al{0,2})?|install-?t(est?)?|add?|it|u([pd]\w*)?|c(i|it|lean-install(-test)?)|ic|i(ns|sn)tall?-clean|sit|install-ci-test|un(install|link)?|r(m|b|emove|ebuild)?|dedupe|ddp|ln|link)$/i, pnpm: /^(i|it|ci|install(-test)?|add|update|up|upgrade|un(install)?|rm|remove|rb|rebuild|dedupe|deploy|link|ln)$/, yarn: /^(install|add|up|upgrade|remove|dedupe|rebuild|link|focus)$/, bun: /^(i|a|ci|install|add|update|rm|remove|link)$/, pip: /^(install|wheel|download|lock)$/, uv: /^(sync|run|add|remove|lock|build|export|tree|version|install|compile|wheel)$/, uvx: /./, pipx: /^(install|run|inject|upgrade)$/, poetry: /^(install|add|remove|update|lock|sync|build)$/, pdm: /^(install|add|remove|sync|update|lock|build)$/, pipenv: /^(install|uninstall|sync|update|upgrade|lock)$/ };

const PYTHON = /^(pip|uv|uvx|pipx|poetry|pdm|pipenv)$/;

function installsOf(command: string, dir: string[]): Install[] {
  const words = wordsOf(command, false);
  // uv run python x.py, uv run pip install y: uv puts the project in place first, whatever it then runs.
  const outer = wordsOf(command, false, true);
  const run = outer[0] === 'uv' ? outer.indexOf('run') : -1;
  if (run < 0) return installIn(command, dir, words);
  // The words after the program that is run are not for uv.
  const end = outer.findIndex((w, i) => i > run && !w.startsWith('-') && (i === run + 1 || !outer[i - 1]!.startsWith('-')));
  return [...installIn(command, dir, end < 0 ? outer : outer.slice(0, end)), ...(words[0] === 'uv' ? [] : installIn(command, dir, words))];
}

function installIn(command: string, dir: string[], words: string[]): Install[] {
  const tool = words[0] ?? '';
  if (!Object.hasOwn(INSTALLS, tool) || words.some((w) => (PYTHON.test(tool) ? /^(--help|-h|--version|-V)$/ : /^(-g|--global|--help|-h|--version|-v|--package-lock-only|--dry-run)$/).test(w))) return []; // -v is `verbose` for the Python tools
  const { to, plain } = into(words);
  // yarn workspace web add x
  if (plain.length ? !plain.slice(0, 3).some((w, i) => INSTALLS[tool]!.test(w) && plain.slice(0, i).every((b, j) => BETWEEN.test(b) || plain[j - 1] === 'workspace')) : tool !== 'yarn') return [];
  const afterPython = /\bpython[\w.]{0,40}["']?\s([^]*)/i.exec(command)?.[1];
  if (PYTHON.test(tool)) return [{ tool, dir: to ? [...dir, to] : dir, quiet: false, names: [], args: words.slice(1), asModule: afterPython !== undefined && /(?:^|\s)-[a-zA-Z]*m\s*["']?pip\b/i.test(afterPython) && !/\s-[a-zA-Z]*[IP]/.test(command.split(/-[a-zA-Z]*m\s*["']?pip\b/)[0]!) }];
  const quiet = /\s--ignore-scripts(?!=false)(?=[\s=]|$)|\bnpm_config_ignore_scripts=["']?(true|1)|\s--mode[= ]skip-build\b/i.test(command) && !/--no-ignore-scripts/.test(command);
  // Anything the shell still has to fill in may turn out empty, and the word after an option may belong to it: neither counts as a package.
  const at = words.indexOf(plain[0] ?? '');
  const stop = words.findIndex((w) => /[<>#]/.test(w));
  const names = tool === 'npm' && NPM_ALONE.test(plain[0] ?? '') ? words.slice(at + 1).filter((w, i) => /^[@\w.~/][\w@.~^/:+-]*$/.test(w) && (!words[at + i]!.startsWith('-') || NO_VALUE.test(words[at + i]!)) && (stop < 0 || stop > at + i)) : [];
  return [{ tool, dir: to ? [...dir, to] : dir, quiet, names, asModule: false }];
}

/** Where the tool is told to work (npm --prefix web, yarn --cwd web, uv --directory api), and its words without options. */
function into(words: string[]): { to: string; plain: string[] } {
  const tool = words[0] ?? '';
  // -C is a setting of the build for pip and uv.
  const at = words.findIndex((w, i) => (tool === 'pdm' ? /^(-p|--project)(=|$)/.test(w) : tool === 'poetry' ? /^(-C|-P|--directory|--project)(=|$)/.test(w) : /^uvx?$/.test(tool) ? /^--(directory|project)(=|$)/.test(w) : i > 0 && /^(-C|--(prefix|dir|cwd|directory|project))(=|$)/.test(w)));
  const to = at < 0 || tool === 'pip' ? '' : words[at]!.includes('=') ? words[at]!.slice(words[at]!.indexOf('=') + 1) : (words[at + 1] ?? '');
  return { to, plain: words.slice(1).filter((w, i, all) => !w.startsWith('-') && !(at >= 0 && !words[at]!.includes('=') && all[i - 1] === words[at])) };
}

/** The files one simple command installs from. */
function listsIn(command: string, dir: string[]): List[] {
  const words = wordsOf(command, false);
  const tool = words[0] ?? '';
  const { to, plain } = into(words);
  if (to) dir = [...dir, to];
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

/** The words of a simple command from its package tool on, that tool under its usual name. */
function wordsOf(command: string, inContainer = true, outer = false): string[] {
  const words = (command.match(/(?:"[^"]*"|'[^']*'|[^\s"'])+/g) ?? []).map((w) => w.replace(/["']/g, '').slice(0, 1000)); // no package is named with more
  let at = words.findIndex((w) => w && !/^(-|[A-Za-z_]\w*=)/.test(w)); // past A=1
  const first = toolOf(words[at]);
  if (TEXT.test(first) || (!inContainer && words.some((w) => ELSEWHERE.test(w)))) return [];
  // poetry run pip install y, uv run python -m pip install y
  const run = THROUGH.test(first) && !outer ? words.indexOf('run') : -1;
  const inner = run < 0 ? -1 : words.findIndex((w, i) => i > run && TOOL.test(toolOf(w)));
  at = inner > 0 ? inner : TOOL.test(first) ? at : words.findIndex((w) => TOOL.test(toolOf(w)));
  if (at < 0) return [];
  const tool = toolOf(words[at]);
  if (tool !== 'python') return [tool, ...words.slice(at + 1)];
  // python -m pip, python3 -Im pip, python -mpip
  const m = words.findIndex((w, i) => i > at && /^-[a-zA-Z]*m/.test(w));
  const rest = m < 0 ? [] : [words[m]!.replace(/^-[a-zA-Z]*?m/, ''), ...words.slice(m + 1)].filter((w) => w);
  return /^(pip|pipx|uv|poetry|pdm|pipenv)$/.test(rest[0] ?? '') ? rest : [];
}
const NAMES: Record<string, string> = { pn: 'pnpm', pnx: 'pnpx', yarnpkg: 'yarn', py: 'python' };
const toolOf = (word = '') => {
  const name = word.replace(/^(.*[\\/]|[%!])/, '').replace(/(\.(cmd|exe|ps1)|-cli\.js)$/i, '').replace(/^(python|pip)w?[\d.]+$/i, '$1').toLowerCase();
  return Object.hasOwn(NAMES, name) ? NAMES[name]! : name;
};

/** cat > file <<EOF, its lines, EOF. */
const HEREDOC = /(?<![^\n])([^\n]*?)<<-?\s*(['"]?)([A-Za-z_]\w*)\b\2([^\n]*)\n([\s\S]*?)\n[^\S\n]*\3(?=\s|$)/gm;

/** What one simple command (no pipes, no ;) installs or runs from a registry. */
function namesIn(command: string): Wanted[] {
  const words = wordsOf(command);
  // uv run --with x python y
  const outer = /\buv\b/.test(command) && command.includes(' --with') ? wordsOf(command, true, true) : words;
  return [...(outer[0] === 'uv' && words[0] !== 'uv' ? namesOf(command, outer) : []), ...namesOf(command, words)];
}
function namesOf(command: string, words: string[]): Wanted[] {
  const kind = words[0] ?? '';
  if (/^(npx|npm|pnpm|pnpx|yarn|bunx?|uvx?|pipx|deno)$/.test(kind)) {
    // npx -p a b and npx a@1 may fetch a also when it is installed.
    const local = (spec: string, name: string) => (/^(npx|npm|bunx)$/.test(kind) || (kind === 'bun' && words[1] === 'x')) && spec === name && !words.slice(0, words.indexOf(spec)).some((w) => /^(-p|--package)/.test(w));
    const fetched = runnerPackages(words).flatMap((p) => (p.ecosystem === 'image' ? [] : [{ ecosystem: p.ecosystem, name: p.name, spec: p.ecosystem === 'npm' ? (p.version ?? '') : p.spec.replace(/^[\w.-]+\s*(?:\[[^\]]*\])?\s*@?|;.*$/g, ''), tool: settingsOf(kind), line: command, ...(local(p.spec, p.name) && { local: true as const }) }]));
    if (fetched.length) return fetched;
  }
  // npm pkg set dependencies.x=1 writes a name into package.json for the next install.
  if (kind === 'npm' && words[1] === 'pkg') return words.flatMap((w) => /^\w*[dD]ependencies\.([^=]+)=/.exec(w)?.[1] ?? []).map((name) => ({ ecosystem: 'npm', name }));
  // cargo add x --git ...: not from the registry.
  if (!Object.hasOwn(ADDS, kind) || (kind === 'cargo' && words.some((w) => /^--(git|path)(=|$)/.test(w)))) return [];
  const at = words.findIndex((w, i) => i > 0 && (ADDS[kind]!.test(w) || UPDATES[kind]?.test(w)));
  // npm run add x installs nothing: only options, their values and BETWEEN may come first.
  if (at < 0 || words.slice(1, at).some((w, i) => !/^-/.test(w) && !/^-/.test(words[i]!) && !BETWEEN.test(w) && !/^(workspace|runpip)$/.test(words[i]!))) return [];
  const ecosystem = kind === 'cargo' ? 'crates.io' : /^(npm|pnpm|yarn|bun)$/.test(kind) ? 'npm' : 'PyPI';
  const value = ecosystem === 'npm' ? NPM_VALUE : ecosystem === 'PyPI' ? PY_VALUE : CARGO_VALUE;
  const names: Wanted[] = [];
  const update = !ADDS[kind]!.test(words[at]!);
  const option = (name: RegExp) => {
    const i = words.findIndex((w) => name.test(w));
    return i < 0 ? undefined : words[i]!.includes('=') ? words[i]!.slice(words[i]!.indexOf('=') + 1) : words[i + 1];
  };
  // What a name without a version stands for: npm --tag next, cargo install --version 1.2.3, yarn up.
  const plain = (ecosystem === 'npm' ? option(/^--tag(=|$)/) : ecosystem === 'crates.io' ? option(/^--vers(ion)?(=|$)/) : undefined) ?? (update && ((kind === 'yarn' && words[at] === 'up') || words.some((w) => /^(--latest|-L|-g|--global)$/.test(w))) ? 'latest' : '');
  const pre = ecosystem === 'PyPI' && (words.includes('--pre') || option(/^--prerelease(=|$)/) === 'allow');
  for (let i = at + 1; i < words.length; i++) {
    const w = words[i]!;
    if (value.test(w) && !(kind === 'pnpm' && w === '-w')) i++;
    else if (!w.startsWith('-')) {
      const whole = ecosystem === 'npm' ? w.replace(/^(.+@)?npm:/, '').replace(NPM_FILE, (_, n: string, v: string) => `${n.replace(/%2f/i, '/')}@${v}`) : w;
      const name = ecosystem === 'npm' ? whole.replace(/(?<=.)@[^/]*$/, '').replace(/[<>].*$/, '') : w.replace(/[[@=<>!~; ].*$/, '');
      let spec = whole.slice(name.length).replace(/^\[[^\]]*\]/, '').replace(/^@|;.*$|\\$/g, '').trim() || plain;
      // For `cargo add` 1.2.0 is each 1.x from there on.
      if (kind === 'cargo' && words[at] === 'add' && /^\d/.test(spec)) spec = `^${spec}`;
      if (pre && !/^==/.test(spec)) spec = `${spec && `${spec},`}>=0a0`;
      names.push({ ecosystem, name, spec, tool: settingsOf(kind), line: command, ...(update && { update: true as const }) });
    }
  }
  return words[at] === 'inject' ? names.slice(1) : names; // pipx inject app x: app is there already
}

/** The packages a command line in the arguments would install, from the registry by name (not paths, URLs or git). */
export const installNames = (args: unknown): Wanted[] => installsIn(args).names;

/** The folder a command line is in at each place, asked for from the front on. A \ in front of a name stands between folders, as on Windows, and two of them come before the name of another computer. */
function folderAt(s: string): (at: number) => string[] {
  const { commands } = shellCommands(s.replace(/(?<![\w\\])\\\\(?=\w)/g, '//').replace(/\\(?=[\w.])/g, '/'));
  let n = -1;
  return (at) => {
    while (n + 1 < commands.length && commands[n + 1]!.start <= at) n++;
    return commands[n]?.dir ? [commands[n]!.dir] : [];
  };
}

/** The same, with the files the commands install from, files they write first, and the folder the call names. */
export function installsIn(args: unknown): { names: Wanted[]; lists: List[]; installs: Install[]; written: (Omit<List, 'ecosystem'> & { text: string; more?: boolean })[]; dir: string; from: string[] } {
  const out = new Map<string, Wanted>();
  const lists: List[] = [];
  const installs: Install[] = [];
  const written: ReturnType<typeof installsIn>['written'] = [];
  const from = new Set<string>();
  let base = '';
  const read = (whole: string, depth = 0) => {
    const said: string[] = []; // export npm_config_registry=...; npm i x
    // cat > requirements.txt <<EOF: what is written to such a file is a list or a text, not commands.
    // shortcut: more than 50 are left as they are; matching each to its end would take too long.
    const text = whole.split('<<', 52).length > 51 ? whole : whole.replace(HEREDOC, (all, first: string, _q, _end, second: string, body: string, at: number) => {
      const file = /(?:>|\btee\s)\s*["']?([^\s"'<>|&;]+\.(?:json|txt|in|toml|md|rst|ya?ml))\b/.exec(`${first} ${second}`)?.[1];
      if (!file) return all;
      written.push({ dir: folderAt(whole)(at + first.length), file, text: body });
      return `${first} ${second}\n`;
    });
    // echo x >> requirements.txt
    const inText = folderAt(text);
    for (const m of text.matchAll(/\b(?:echo|printf)\s+(?:-\w+\s+)?("[^"]*"|'[^']*'|[^\s"'<>|;&]+)\s*(>>?)\s*["']?([^\s"'<>|;&]+\.(?:txt|in|json))\b/g)) written.push({ dir: inText(m.index), file: m[3]!, text: `\n${m[1]!.replace(/^["']|["']$/g, '').replaceAll('\\n', '\n')}\n`, more: m[2] === '>>' });
    // pip install $(cat list.txt), xargs pip install < list.txt
    if (/\bpip[\d.]*\s+install\b/.test(text)) for (const m of text.matchAll(/(?:\bcat\s+|<\s*)([^\s"'<>|;&()]+\.(?:txt|in))\b/g)) lists.push({ ecosystem: 'PyPI', dir: inText(m.index), file: m[1]! });
    // shortcut: X=1 and alias are filled in from the same text only, the first 20 of them, and only in a
    // short command: a value used many times in the next one would grow without end.
    let shell = text.replace(/\$\{?IFS\}?/g, ' ').replace(/\$\((?:which|command -v)\s+([\w.-]+)\)/g, '$1').replace(/\$\{\w+:-([^}]{0,200})\}/g, '$1');
    for (const [, name, value] of [...shell.matchAll(/(?:^|[\s;&])([A-Za-z_]\w*)=("[^"\n]*"|'[^'\n]*'|[^\s;&|"']+)/g)].slice(0, whole.length < 20_000 ? 20 : 0)) {
      if (value!.length > 200 || shell.length > 100_000) break;
      const v = value!.replace(/^["']|["']$/g, '');
      shell = shell.replace(new RegExp(`\\$(?:${name}\\b|\\{${name}\\})`, 'g'), () => v);
      if (new RegExp(`\\balias\\s+${name}=`).test(shell)) shell = shell.replace(new RegExp(`(^|[;&|\\n]\\s*)${name}(?=\\s)`, 'g'), (_, before: string) => before + v);
    }
    // for p in a b; do npm i $p; echo a | xargs npm i; echo "npm i a" | sh
    if (shell.length < 20_000) shell = shell.replace(/\bfor\s+(\w+)\s+in\s+([^\s;][^;\n]*)([;\n][\s\S]{0,2000}?)\bdone\b/g, (_, name: string, list: string, body: string) => body.replace(new RegExp(`\\$\\{?${name}\\b\\}?`, 'g'), () => (list.slice(0, 1000))));
    shell = shell.replace(/\becho\s+([^|;&\n]{1,500})\|\s*xargs\s+([^|;&\n]{1,500})/g, '$2 $1').replace(/\b(?:echo|printf)\s+("[^"]*"|'[^']*')\s*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/g, 'eval $1');
    // Continued lines are one; where output goes and what a comment says is not a package.
    const plain = shell.replace(/[\\`]\r?\n/g, ' ').replace(/(^|\s)#[^\n]*/g, '$1').replace(/(?<=\s)("[^"\n]*"|'[^'\n]*')(?=\s|$)|(^|\s)(?:\d?>&\d|&?\d?>>?\s*[^\s;|&]+|<\s*[^\s;|&<>()]+)/g, (_, quoted?: string, before = '') => quoted ?? `${before} `);
    const inPlain = folderAt(plain);
    for (const piece of plain.matchAll(/(?:"[^"]*"|'[^']*'|[^;&|(){}`\n"'])+/g)) {
      const part = piece[0].replace(PUBLIC_REGISTRY, '');
      const dir = inPlain(piece.index + piece[0].search(/\S|$/));
      const own = installsOf(part, dir);
      installs.push(...own);
      if (from.size < 1000 && (said.length || /\/\/|\$\s*$/.test(piece[0].replaceAll('\\', '')))) {
        const { from: all, rest, sets } = fromIn(piece[0]);
        const here = all.filter((u) => !u.startsWith('set '));
        if (sets) said.push(...here);
        // npm --registry https://... ci: read without the option, whose value stands where the verb is looked for.
        else if ((here.length || said.length) && (own.length || [part, rest].some((p) => installsOf(p, dir).length || listsIn(p, dir).length || namesIn(p.trim()).length))) [...said, ...here].forEach((u) => from.add(u));
        for (const u of all) if (u.startsWith('set ')) from.add(u.slice(4));
      }
      // bash -c "npm i x", cmd /c "...", eval "...", ssh host "...": a command inside quotes.
      if (depth < 3 && !/^\s*findstr\b/i.test(part)) for (const q of part.matchAll(/(?:\s-\w*c|\s\/[ck]|\s-command|\s--run|<<<|\b(?:eval|iex|invoke-expression)|\btrap|\bconcurrently|\bssh\s[^"']{0,200}?)\s+(?:"([^"]*)"|'([^']*)')/gi)) read(goneTo(dir[0] ?? '', q[1] ?? q[2]!), depth + 1);
      // Another registry: what the public one says of these names does not count.
      if (OTHER_REGISTRY.test(part)) continue;
      lists.push(...listsIn(part, dir));
      const timed = /age|before|newer|prior/i.test(part);
      for (const w of namesIn(part.trim())) if ((w.ecosystem === 'npm' ? NPM_NAME : PY_NAME).test(w.name) && !/\.(tgz|tar\.gz|whl|zip)$/i.test(w.name)) out.set(`${w.ecosystem}:${w.name.toLowerCase()}:${w.local ?? ''}:${dir.join('/')}:${w.spec}:${timed}`, dir.length ? { ...w, dir } : w);
    }
  };
  const visit = (v: unknown, depth: number, live: boolean) => {
    if (depth > 20) return;
    if (typeof v === 'string' && live) read(v);
    else if (Array.isArray(v)) {
      if (live && v.length && v.every((x) => typeof x === 'string')) read(asLine(v));
      v.forEach((x) => visit(x, depth + 1, live));
    } else if (typeof v === 'object' && v !== null) {
      programLines(v, asWord).forEach((line) => read(line));
      for (const [k, x] of Object.entries(v)) if (typeof x === 'string' && CWD_KEY.test(k)) base ||= x;
      for (const [k, x] of Object.entries(v)) visit(x, depth + 1, live || COMMAND_KEY.test(k));
    }
  };
  visit(args, 0, typeof args === 'string');
  return { names: [...out.values()], lists: lists.slice(0, 20), installs: installs.slice(0, 20), written, dir: base, from: [...from] };
}
/** ["bash", "-c", "npm i x"] as the line a shell would get. */
const asWord = (w: string) => (!/[\s;&|<>()]/.test(w) ? w : w.includes('"') ? `'${w.replaceAll("'", '"')}'` : `"${w}"`);
export const asLine = (words: string[]) => words.map(asWord).join(' ');

/** What an install runs out of the project itself (installcode.ts). */
export interface InstallCode {
  /** The same for the same project and the same things that run. */
  key: string;
  /** For the user: what runs, from which file. */
  what: string[];
  /** Dangerous lines in files that the command runs (inrun.ts); `from`: the addresses of a download; `sent`: the key it names may go out. */
  lines?: { where: string; risk: Risk | 'hidden-code' | 'wants-logins' | 'unread'; from: string[]; sent?: true }[];
}

/** How a line starts about a registry that the command names. */
export const FROM_COMMAND = 'the command says to take packages from';
/** As one sentence in a question. */
export const runs = ({ what }: InstallCode): string => `${what.every((w) => w.startsWith(FROM_COMMAND)) ? 'It takes packages from a place not in your settings. Do you know it?' : 'This install runs code or packages of the project itself. Do you trust it?'}\n${what.slice(0, 5).join('; ')}${what.length > 5 ? `; and ${what.length - 5} more` : ''}.`;

const DAY = 864e5;
const DAYS_30 = 30 * DAY;

/**
 * The end of npm's document about a package, as the document: `time` and what comes after it. The whole one is 31 MB for `next`, which many
 * connections do not carry in time. Only a `time` of the document itself can be read this way: one inside a version or an author has more
 * closing brackets after it than JSON allows here.
 */
export function npmTail(text: string): Record<string, unknown> | undefined {
  // Read once from the first one on, counting brackets outside of strings; the end of the document says which depth is its own.
  const start = text.indexOf('"time":{');
  if (start < 0) return undefined;
  const found: [number, number][] = [];
  let depth = 0;
  for (const m of text.slice(start).matchAll(/"(?:[^"\\]|\\.)*"|[[\]{}]/g)) {
    if (m[0] === '"time"') found.push([depth, start + m.index]);
    else if (m[0] === '{' || m[0] === '[') depth += 1;
    else if (m[0] === '}' || m[0] === ']') depth -= 1;
  }
  const own = found.find(([d, at]) => d === depth + 1 && text.startsWith('"time":{', at));
  try {
    return own && JSON.parse(`{${text.slice(own[1])}`);
  } catch {
    return undefined;
  }
}

/**
 * Whether npm itself lists the release as malware (CWE-506), as `npm audit` would say after the install. It comes from the registry that is asked
 * anyway, so nobody else learns the name. Without an answer the install goes on, as a server does when the malware list is away.
 * shortcut: npm only, and not for names from a package.json; PyPI takes a bad project away as a whole, which reads as missing.
 */
async function isMalware(name: string, spec: string, known: Known, more: More): Promise<boolean> {
  try {
    const { version } = await pick(spec, known);
    if (!version || !/^\d/.test(version)) return false;
    const all = (await more('https://registry.npmjs.org/-/npm/v1/security/advisories/bulk', { [name]: [version] }))[name] as { cwe?: unknown; vulnerable_versions?: string }[] | undefined;
    return !!all?.some((a) => Array.isArray(a.cwe) && a.cwe.includes('CWE-506') && allows(a.vulnerable_versions ?? '', version, 'npm', true));
  } catch {
    return false;
  }
}

type More = (path: string, body?: object) => Promise<Record<string, unknown>>;
/** When each release came out, and how to ask the registry again; that is only needed when something is young. */
async function releases({ ecosystem, name }: Wanted, url: string, body: Record<string, unknown>, more: More, now: number): Promise<Known> {
  const dates = (all: [string, unknown][]) => Object.fromEntries(all.map(([v, t]) => [v, Date.parse(String(t))]));
  if (ecosystem === 'npm') {
    const tags = body['dist-tags'] as Record<string, unknown> | undefined;
    const { created: _, modified: __, ...time } = (body.time ?? {}) as Record<string, string>;
    return {
      out: dates(Object.entries(time)),
      tags: async () => tags ?? more(url.replace('.org/', '.org/-/package/') + '/dist-tags'),
      // npm keeps the date of a release that was taken down.
      there: async (v) => (await more(`${url}/${v}`)).version === v,
      async hole(older, version) {
        const all = (await more('https://registry.npmjs.org/-/npm/v1/security/advisories/bulk', { [name]: [older] }))[name] as { url?: string; vulnerable_versions?: string }[] | undefined;
        return all?.map((a) => !allows(a.vulnerable_versions ?? '', version, 'npm', true) && GHSA.exec(a.url ?? '')?.[0]).find(Boolean) || undefined;
      },
    };
  }
  if (ecosystem === 'PyPI') {
    // A file added later to an old release counts from then on.
    const files = Object.entries((body.releases ?? {}) as Record<string, { upload_time_iso_8601?: string; yanked?: boolean }[]>).filter(([, f]) => f.length);
    return {
      out: dates(files.map(([v, f]) => [v, f.map((x) => x.upload_time_iso_8601 ?? '').sort().at(-1)])),
      yanked: files.filter(([, f]) => f.every((x) => x.yanked)).map(([v]) => v),
      // pip and uv take the highest, whatever PyPI shows as the newest.
      tags: async () => ({}),
      there: async () => true,
      async hole(older, version) {
        const all = (await more(url.replace(/json$/, `${older}/json`))).vulnerabilities as { id?: string; aliases?: string[]; fixed_in?: string[]; withdrawn?: unknown }[] | undefined;
        return all?.map((a) => !a.withdrawn && a.fixed_in?.some((f) => allows(`>${older},<=${version}`, f, 'PyPI', true)) && [a.id, ...(a.aliases ?? [])].map((x) => GHSA.exec(x ?? '')?.[0]).find(Boolean)).find(Boolean) || undefined;
      },
    };
  }
  const crate = body.crate as { updated_at?: string; max_stable_version?: string; newest_version?: string } | undefined;
  const known = { tags: async () => ({ latest: crate?.max_stable_version }), there: async () => true };
  if (now - Date.parse(crate?.updated_at ?? '') > DAY || !crate?.updated_at) return { out: {}, ...known };
  const { versions } = (await more(url.replace('?include=', '/versions?per_page=100&sort=date')).catch(() => ({}))) as { versions?: { num: string; created_at: string; yanked: boolean }[] };
  // Without the list, what changed today counts as the newest release.
  return { out: versions ? dates(versions.map((v) => [v.num, v.created_at])) : dates([[crate.newest_version ?? '', crate.updated_at]]), yanked: versions?.filter((v) => v.yanked).map((v) => v.num), ...known };
}
const GHSA = /GHSA(-[\da-z]{4}){3}/;

/** What the registry says of one name. */
export async function lookUp(doFetch: typeof fetch, wanted: Wanted, now = Date.now(), timeoutMs = 5000): Promise<Fact> {
  const { ecosystem, name, spec } = wanted;
  const url = ecosystem === 'npm' ? `https://registry.npmjs.org/${name.replace('/', '%2F')}` : ecosystem === 'crates.io' ? `https://crates.io/api/v1/crates/${encodeURIComponent(name)}?include=` : `https://pypi.org/pypi/${encodeURIComponent(name)}/json`;
  try {
    const signal = AbortSignal.timeout(timeoutMs);
    let body: Record<string, unknown> | undefined;
    // A package with thousands of versions has its dates further from the end.
    for (const last of ecosystem === 'npm' ? [300_000, 3_000_000] : [0]) {
      const r = await doFetch(url, { headers: { accept: 'application/json', 'user-agent': 'vantgate', ...(last && { range: `bytes=-${last}` }) }, redirect: 'follow', signal });
      if (r.status === 404) return wanted.update ? 'ok' : 'missing';
      // The registry's clock: this computer's may be wrong.
      now = Date.parse(r.headers.get('date') ?? '') || now;
      if (!r.ok) return 'unknown';
      body = r.status === 206 && !/^bytes 0-/.test(r.headers.get('content-range') ?? '') ? npmTail(await r.text()) : ((await r.json()) as Record<string, unknown>);
      if (body) break;
    }
    if (!body) return 'unknown';
    // npm keeps an empty package under names it took down or that are often made up ("security holding package").
    // The end of a long document has no dist-tags; there the newest release is the last date.
    if (ecosystem === 'npm' && /-security(\.\d+)?$/.test(String((body['dist-tags'] as Record<string, unknown> | undefined)?.latest ?? Object.keys(body.time ?? {}).at(-1) ?? ''))) return wanted.update ? 'ok' : 'missing';
    let first: number;
    if (ecosystem === 'npm') {
      const time = body.time as Record<string, string> | undefined;
      first = Date.parse(time?.created ?? '');
      wanted.recent = Object.entries(time ?? {}).filter(([k, t]) => /^\d/.test(k) && now - Date.parse(t) < 9 * 864e5).length;
    } else if (ecosystem === 'crates.io') {
      first = Date.parse((body.crate as { created_at?: string } | undefined)?.created_at ?? '');
    } else {
      const releases = Object.values((body.releases as Record<string, { upload_time_iso_8601?: string }[]>) ?? {}).flat();
      first = Math.min(...releases.map((f) => Date.parse(f.upload_time_iso_8601 ?? '')).filter((t) => !Number.isNaN(t)));
      // A name with no files at all installs nothing; treat it as not there.
      if (!releases.length) return 'missing';
    }
    const more: More = async (path, ask) => {
      const r = await doFetch(path, { headers: { accept: 'application/json', 'user-agent': 'vantgate', ...(ask && { 'content-type': 'application/json' }) }, redirect: 'follow', signal, ...(ask && { method: 'POST', body: JSON.stringify(ask) }) });
      if (!r.ok) throw new Error(String(r.status));
      return ((await r.json()) ?? {}) as Record<string, unknown>;
    };
    if (ecosystem === 'npm' && spec !== undefined && (await isMalware(name, spec, await releases(wanted, url, body, more, now), more))) return 'malware';
    if (Number.isFinite(first) && now - first < DAYS_30 && !wanted.update) return 'new';
    if (spec === undefined || wanted.waits) return 'ok';
    wanted.release = await youngRelease(spec, await releases(wanted, url, body, more, now), now, ecosystem);
    return wanted.release ? 'young' : 'ok';
  } catch {
    return 'unknown';
  }
}
