// "Also allow this tool for other files in the project": asking about every single edit teaches people to press yes without
// reading. The user can say it once for one tool, one project and one run of the app. What starts or steers a program by itself is still asked about.

import { existsSync, statSync } from 'node:fs';
import { dirname, isAbsolute, join, relative } from 'node:path';
import { ruleFor } from './learn.ts';
import { fromUrl } from './listed.ts';
import { COMMAND_ARG, leaves, PATH_ARG_OR_TARGET } from './outgoing.ts';
import { elsewhere } from './paths.ts';
import { normalizePath, pathUnder, type Realpath } from './policy.ts';

// Everything in a folder or a file that starts with a dot (.git, .github, .husky, .vscode, .claude, .venv, .npmrc, .env), but for lists of files to leave out and forms that people fill in.
const DOT = /(^|[\\/])\.(?!([a-z]*ignore|editorconfig|github[\\/](ISSUE_TEMPLATE[\\/][^\\/]+|(ISSUE_TEMPLATE|PULL_REQUEST_TEMPLATE)\.md|FUNDING\.yml)|changeset[\\/][\w-]+\.md)$)/i;
// Names without a dot that a program or an AI reads by itself, key files, and other people's code.
const NAMED = new RegExp(String.raw`(^|[\\/])((node_modules|site-packages|gradle[\\/]wrapper|(virtual|v)?env[\\/](bin|lib|Scripts))([\\/]|$)|(${[
  String.raw`(conftest|sitecustomize|usercustomize|setup)\.py|[^\\/]+\.(pth|code-workspace)|build\.rs|lefthook[\w.-]*|binding\.gyp|gradlew(\.bat)?|autorun\.inf`,
  String.raw`(AGENTS?|CLAUDE|GEMINI|SKILL|QWEN|WARP|CRUSH|CONVENTIONS|replit)(\.\w+)*\.md|[^\\/]+\.(instructions|prompt|agent|chatmode)\.md|(mcp|opencode|crush|gemini-extension)\.jsonc?|hooks[\\/]hooks\.json|commands[\\/][^\\/]+\.toml`,
  '(pre|post|prepare)-(commit|commit-msg|push|merge|merge-commit|checkout|rewrite|rebase|applypatch|receive|auto-gc|index-change)|commit-msg|applypatch-msg|fsmonitor-watchman',
  String.raw`[^\\/]+\.(pem|key|p12|pfx|jks|keystore|kdbx)|id_(rsa|dsa|ecdsa|ed25519)|(service[-_]?account|credentials|secrets?)[\w.-]*\.(json|ya?ml|toml)`,
].join('|')})$)`, 'i');
// What the next build, test or install runs or is steered by: these names, settings at the top of a project (below), and all that is not in PLAIN.
const BUILDS = new RegExp(String.raw`(^|[\\/])((vendor|third_party|bower_components|Pods|__pycache__)[\\/]|(${[
  String.raw`package\.(json5?|yaml)|package-lock\.json|pnpm-(lock|workspace)\.yaml|(project|nx|turbo|lerna|angular|composer|wrangler|deno|devbox)\.jsonc?|[jt]sconfig[\w.-]*\.json|[^\\/]+[.-](config|conf|workspace)\.\w+|[\w-]*(config|webpack|rollup)[\w-]*\.\w+\.[cm]?[jt]s|(gulp|grunt)file\.\w+`,
  String.raw`(noxfile|tasks|fabfile|dodo|conf)\.py|(requirements|constraints)[\w.-]*\.(txt|in)|[\w.-]*(requirements|constraints)\.txt`,
  String.raw`(GNU)?makefile[\w.-]*|CMakeLists\.txt|[\w.-]*(Dockerfile|Containerfile)[\w.-]*|[\w.-]*compose[\w.-]*\.ya?ml|(Rake|Gem|Just|Task)file[\w.-]*|autogen\.sh|build\.(zig|xml|sh)|mix\.exs|Package\.swift|pom\.xml|[^\\/]+\.gradle(\.kts)?|_config\.yml`,
].join('|')})$)`, 'i');
const TOP = /^[^\\/]+\.(json[5c]?|ya?ml|xml|properties|exs?)$/i;
// Text and program sources, which run only when somebody runs them. Anything else (WORKSPACE, .toml, .cfg, .csproj, .tf, .nix) is asked about: what it does is not known here.
const PLAIN = /\.([cm]?[jt]sx?|vue|svelte|astro|pyi?|rb|php|java|kt|scala|swift|go|rs|[ch](pp|xx|c|h)?|mm?|cs|fs|vb|dart|exs?|erl|hrl|clj[sc]?|hs|mli?|lua|r|jl|p[lm]|sh|bash|ps1|sql|graphql|gql|proto|html?|s?css|sass|less|styl|mdx?|markdown|rst|txt|adoc|tex|[ct]sv|json[5cl]?|ya?ml|xml|svg|pot?|properties|ipynb|snap|hbs|mustache|ejs|pug|jinja2?|j2|te?mpl|tpl|erb|haml|slim|liquid|twig|njk|wat|glsl|vert|frag|wgsl|cuh?|cl|asm|sv?|vhdl?|sol|zig|nim|cr|elm|out|golden|expected|diff|patch|log|(git|docker|npm|eslint|prettier)?ignore|editorconfig|avsc|thrift|feature|bats|http|po|strings|arb|resx|tt|rdoc|ambr|png|jpe?g|gif|webp|ico|woff2?)$/i;
// A file that has another name than the one written: "conftest.py." and "a:b" on Windows, "GIT~1", "%2e".
const ODD = /[. ]([\\/]|$)|[:%]|~\d/;
// Copies of the project that AI apps work in.
const WORKTREE = /^\.(claude[\\/])?worktrees[\\/][^\\/]+[\\/]/;
const COPIES = /(^|[\\/])\.([\w-]+[\\/])?worktrees[\\/]/;
const TEXT_ARG = /(text|content|str|string|edits|body|description|encoding|mode)$/i;
const isPath = (key: string) => PATH_ARG_OR_TARGET.test(key) || /^(source|src|dest)$/i.test(key);

/** A folder as a policy holds it: Windows writes one folder in several ways (C:\Me, c:/me). */
const under = (path: string, folder: string, realpath?: Realpath) => pathUnder(path, [normalizePath(folder)], realpath);
const same = (a: string, b: string) => normalizePath(a) === normalizePath(b);

const changesFiles = (tool: string) => ruleFor(tool).rule.backup === true;
// These put a file somewhere too, but what they bring comes from outside: no yes for a whole project.
const BRINGS = /download|push_files/i;
/** Whether a tool changes files or brings some, going by its name. */
export const changesByName = (tool: string) => changesFiles(tool) || BRINGS.test(tool);

// A name that comes apart from its folder, and a patch that names its files.
const NAME_ARG = /(name|file|to|target|title)$/i;
/** No path is longer, and nothing here is read that would take long. */
const LONGEST = 4096;
const PATCH_ARG = /(patch|diff|edits|changes)$/i;
const NAMES_FILE = /^(\*\*\* |--- |\+\+\+ |diff |rename |copy |Index: )/m;

const PLACE_ARG = /^(folder|parent|location|output|resource|document|note|id|((file|new)_?)?(name|title))s?$/i;
const FOLDER_ARG = /(dir|directory|folder|parent)$/i;
const PATCH_FILES = /^(?:\*\*\* (?:Add|Update|Delete) File: |\*\*\* Move to: |(?:---|\+\+\+) (?:[ab]\/)?|(?:rename|copy) to )([^\t\r\n]{1,400})|^([^\s<>]{1,400})\r?\n<{5,9} SEARCH/gm;

/** Everything in a call that may name a file it changes, also a name apart from its folder, the keys of a list and the files of a patch. */
export function mayName(args: unknown): string[] {
  const all = [...leaves(args)];
  const folders = all.filter(([key, s]) => FOLDER_ARG.test(key) && s.length <= LONGEST).map(([, s]) => s).slice(0, 5);
  let joined = false;
  const out = all.flatMap(([key, s]): string[] => {
    if (/[\\/.]/.test(key) && (s.length > 400 || s.includes('\n'))) return []; // the text of the file that the key names
    if (/^(patch|diff|input|edits|changes)$|[_-](patch|diff)$/i.test(key)) return [...s.matchAll(PATCH_FILES)].map((m) => (m[1] ?? m[2])!);
    if (key ? !isPath(key) && !(PLACE_ARG.test(key) && s.length <= 400) : !/[\\/.]/.test(s) || s.length > 400) return [];
    let path = s;
    try {
      path = fromUrl(s);
    } catch {
      // a % that stands for nothing: read as it is written
    }
    if (/^[a-z][\w+.-]+:\/\//i.test(path) || (key && FOLDER_ARG.test(key))) return [];
    const inFolders = isAbsolute(path) || !key ? [] : folders.map((f) => `${f}/${path}`);
    joined ||= inFolders.length > 0;
    return [path, ...inFolders];
  });
  return joined ? out : [...out, ...folders];
}

/** The paths a call names, or undefined when it names something else that may be a path or a command. */
function onlyPaths(args: unknown): string[] | undefined {
  const paths: string[] = [];
  const all = [...leaves(args)];
  const file = all.find(([key, s]) => NAME_ARG.test(key) && !isPath(key) && PLAIN.test(s))?.[1];
  for (const [key, s] of all) {
    if (!key) {
      if (COMMAND_ARG.test(s) || /[\\/~]|\.\w{1,12}$/.test(s)) return undefined; // { "a.py": "..." }
    } else if (PATCH_ARG.test(key) && NAMES_FILE.test(s)) return undefined;
    else if (isPath(key)) paths.push(file && /(dir|directory|folder)$/i.test(key) ? `${s}/${file}` : s);
    else if (TEXT_ARG.test(key)) continue;
    else if (s.length > LONGEST || /[\\/~*?]/.test(s) || /^(ext|extension|suffix|include|glob)$/i.test(key) || named(s, true) || (NAME_ARG.test(key) && !PLAIN.test(s))) return undefined;
  }
  return paths.length ? paths : undefined;
}

/** The folders with a .git around a file, the closest first. A home folder kept in git is no project: too much in it is not code. */
function projectsAround(file: string, home: string): string[] {
  const found: string[] = [];
  if (elsewhere(file)) return found;
  for (let d = dirname(file); dirname(d) !== d && !same(d, home); d = dirname(d)) if (existsSync(join(d, '.git'))) found.push(d);
  return found;
}

/** More than one file: a folder, or a file under two names at once, of which the other one may be outside the project. */
const several = (path: string) => {
  const s = statSync(path, { throwIfNoEntry: false });
  return s !== undefined && (s.isDirectory() || s.nlink > 1);
};

/** By its name, as macOS reads it too: there "pac\u212aage.json" is package.json, and so is one with an invisible letter in it. */
const named = (name: string, builds: boolean): boolean =>
  [name, name.normalize('NFKC').replace(/\p{Default_Ignorable_Code_Point}/gu, '')].some((n) => DOT.test(n) || NAMED.test(n) || (builds && (BUILDS.test(n) || TOP.test(n))));

const special = (path: string, home: string, builds: boolean) => {
  if (path.length > LONGEST) return true;
  const project = projectsAround(path, home).at(-1);
  const inHome = under(path, home);
  // A project kept in a hidden folder of the home belongs to the program that reads that folder (~/.oh-my-zsh, ~/.config/nvim, ~/.claude/plugins/x).
  if (project !== undefined && inHome && DOT.test(relative(home, project)) && !COPIES.test(relative(home, project))) return true;
  const root = project ?? (inHome ? home : undefined);
  const name = (root === undefined ? path : relative(root, path)).replace(WORKTREE, '');
  return named(name, builds) || (builds && !PLAIN.test(name));
};

/** Whether every file the call names is an ordinary one inside the project. */
export function inProject(args: unknown, root: string, realpath: Realpath, home: string): boolean {
  return (
    onlyPaths(args)?.every((p) => {
      if (p.length > LONGEST || elsewhere(p)) return false;
      const real = realpath(p, false);
      return under(p, root, realpath) && real !== undefined && !same(p, root) && !special(p, home, true) && !special(real, realpath(home, true) ?? home, true) && !ODD.test(relative(root, p)) && !several(real);
    }) ?? false
  );
}

/** The project (the closest folder with a .git) that holds every file the call names, when the tool changes files and a yes may count for all of it. */
export function projectOf(tool: string, args: unknown, realpath: Realpath, home: string): string | undefined {
  const first = onlyPaths(args)?.[0];
  if ((first?.length ?? 0) > LONGEST || !changesFiles(tool) || ruleFor(tool).rule.sink || !first || !isAbsolute(first)) return undefined;
  const root = projectsAround(first, home)[0];
  return root !== undefined && !same(realpath(root, true) ?? root, realpath(home, true) ?? home) && inProject(args, root, realpath, home) ? root : undefined;
}

/**
 * Whether a tool that changes files is given one that a program or an AI runs or follows by itself, also through a link.
 * Build files (package.json, Makefile) are left out: they change often. For the part of them that an install runs see installhook.ts.
 * `marked`: the server itself says that the tool changes things, whatever its name.
 */
export function steers(tool: string, args: unknown, realpath: Realpath | undefined, home: string, marked = false): boolean {
  if (!marked && !changesByName(tool)) return false;
  return mayName(args).some((p) => (special(p, home, false) || (realpath !== undefined && isAbsolute(p) && !elsewhere(p) && special(realpath(p, false) ?? p, realpath(home, true) ?? home, false))));
}
