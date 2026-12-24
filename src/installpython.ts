// The Python side of installcode.ts: which code of the project itself pip, uv, poetry, pdm or pipenv would run. Installing a
// folder builds it, and building runs setup.py or whatever pyproject.toml names. A project whose build only copies files
// (hatchling, flit, uv_build, setuptools) runs nothing of its own and is not named, also when its setup.py only reads texts
// (see pysource.ts).
// shortcut: meson, maturin and other builders are named without a look into their own files.

import { readdirSync } from 'node:fs';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { fileAt, fromUrl, homes, near, partsOf, pipLines, PUBLIC_PYTHON as PUBLIC, upward } from './listed.ts';
import { homeDir } from './paths.ts';
import { plainSetup, plainText } from './pysource.ts';
import { parseToml } from './toml.ts';

type Say = (path: string, text: string) => void;
type Table = Record<string, unknown>;
const isObj = (v: unknown): v is Table => typeof v === 'object' && v !== null;
const at = (v: unknown, ...keys: string[]): unknown => keys.reduce((x, k) => (isObj(x) ? x[k] : undefined), v);
const texts = (v: unknown): string[] => (typeof v === 'string' ? [v] : isObj(v) ? Object.values(v).flatMap(texts) : []);
const hasKey = (v: unknown, key: string): boolean => isObj(v) && (key in v || Object.values(v).some((x) => hasKey(x, key)));

/** The commands that setuptools-scm is given; one written as a list has its words put together. */
const commands = (v: unknown): string[] => (isObj(v) ? Object.entries(v).flatMap(([k, x]) => (/^(git_)?describe_command$/.test(k) ? [texts(x).join(' ')] : commands(x))) : []);

const PACKED = /\.(tar(\.\w+)?|t[gbxl]z2?|zip|whl)$/i;
const PROJECT = ['pyproject.toml', 'setup.py', 'setup.cfg'];
// `python -m pip` looks for its modules in the current folder first: those that pip takes from Python itself.
const OF_PIP = new Set('pip abc argparse ast asyncio base64 bisect bz2 calendar codecs collections colorsys compileall concurrent configparser contextlib contextvars copy copyreg csv dataclasses datetime decimal dis email enum filecmp fnmatch fractions functools getpass gettext glob gzip hashlib heapq hmac html http importlib inspect io ipaddress json keyword linecache locale logging lzma mimetypes netrc ntpath numbers opcode operator optparse pathlib pickle pkgutil platform plistlib pprint py_compile queue quopri random re reprlib runpy secrets selectors shlex shutil signal socket socketserver ssl stat statistics string stringprep struct subprocess sysconfig tarfile tempfile textwrap threading token tokenize traceback types typing unicodedata unittest urllib uuid venv warnings weakref winreg xml xmlrpc zipfile zipimport zlib truststore keyring distutils setuptools wheel packaging virtualenv tomllib __future__ _colorize _compression _markupbase _opcode_metadata _weakrefset _winapi _wmi msvcrt nt Cython trove_classifiers'.split(' '));
/** Entry points of these groups are programs that setuptools loads while it builds. */
const PLUGIN = /\b(distutils\.\w+|setuptools\.\w+|egg_info\.writers)\b/;
const listed = (d: string): string[] => {
  try {
    return near(d) ? readdirSync(d) : [];
  } catch {
    return [];
  }
};

const PIP_OPTIONS = ['--requirement', '--constraint', '--editable', '--index-url', '--extra-index-url', '--find-links', '--require-hashes', '--no-index'];
/** pip takes the start of an option for all of it: --ind http://..., and --pypi-url is an old name. */
const whole = (option: string): string => (option === '--pypi-url' ? '--index-url' : /^--\w/.test(option) && !PIP_OPTIONS.includes(option) ? (PIP_OPTIONS.find((o) => option.length > 4 && o.startsWith(option)) ?? option) : option);

export function pythonCode(tool: string, base: string, args: string[], asModule: boolean, say: Say, read: (path: string) => string, start: (root: string) => void): void {
  const toml = (path: string): Table => {
    try {
      return parseToml(read(path));
    } catch {
      say(path, 'not valid TOML');
      return {};
    }
  };
  const seen = new Set<string>();
  /** Every file this module may be: which one a builder takes is not worked out, so each has to hold what is looked for. `named`: folders of packages, by their names. */
  const modules = (d: string, name: string, dirs: string[], ok: (source: string) => boolean, named: [string, string][] = []) => {
    const places = [...dirs.map((s) => join(d, s, name)), ...named.flatMap(([k, v]) => (!k || name === k || name.startsWith(`${k}/`) ? [join(d, v, name.slice(k ? k.length + 1 : 0))] : []))];
    // A compiled module is taken when there is no source, and cannot be read here.
    if (places.some((f) => [...listed(dirname(f)).filter((x) => x.startsWith(`${basename(f)}.`)), ...listed(f).filter((x) => x.startsWith('__init__.'))].some((x) => /\.(pyc|pyd|so)$/i.test(x)))) return false;
    const files = places.flatMap((f) => [join(f, '__init__.py'), `${f}.py`]).filter(fileAt);
    return files.length > 0 && files.every((f) => ok(read(f)));
  };
  /** Files in the folder that Python takes in place of a part of its own, where it looks there first. */
  const shadows = (d: string) => {
    for (const f of listed(d)) {
      const name = f.split('.')[0]!;
      if (OF_PIP.has(name) && (/\.(py|pyc|pyd|so)$/i.test(f) || (f === name && listed(join(d, f)).some((x) => /^__init__\..*(py|pyc|pyd|so)$/i.test(x))))) say(join(d, f), 'is run in place of a part of Python');
    }
  };

  const poetryBuild = (file: string, p: Table) => {
    const own = at(p, 'tool', 'poetry', 'build');
    if (own) say(file, `the build runs ${texts(own).find((t) => t.endsWith('.py')) ?? 'a program of the project'}`);
  };

  /** What building the project in this folder runs. */
  const build = (d: string) => {
    if (seen.has(`build ${d}`) || !PROJECT.some((f) => fileAt(join(d, f)))) return;
    seen.add(`build ${d}`);
    const file = join(d, 'pyproject.toml');
    const p = toml(file);
    // setuptools-scm, also under hatch, can be given a command of its own.
    if (commands(p).some((c) => !/^git describe( --(dirty|tags|long|always|first-parent|(match|exclude|abbrev)[ =][\w.*[\]-]+))*$/.test(c))) say(file, 'the build runs a command for the version');
    const backend = String(at(p, 'build-system', 'build-backend') ?? 'setuptools');
    // Without a build system, or with this one, setuptools looks for modules and plugins in the project first. uv does so for every builder.
    const old = !at(p, 'build-system', 'build-backend') || backend.includes('__legacy__');
    if (old || (/^uvx?$/.test(tool) && !/^uv_build\b/.test(backend))) shadows(d);
    if (at(p, 'build-system', 'backend-path')) return say(file, `the build runs ${backend} from the project`);
    if (/^setuptools\b/.test(backend)) {
      const script = join(d, 'setup.py');
      const plain = fileAt(script) ? plainSetup(read(script)) : { needs: [], folders: false };
      if (!plain) say(script, 'a program that the install runs');
      plain?.needs.forEach((t) => requirement(script, t));
      const st = at(p, 'tool', 'setuptools');
      const cfg = read(join(d, 'setup.cfg'));
      if (old) {
        if (PLUGIN.test(cfg)) say(join(d, 'setup.cfg'), 'names a plugin that the build runs');
        if (Object.keys((at(p, 'project', 'entry-points') as Table | undefined) ?? {}).some((k) => PLUGIN.test(k))) say(file, 'names a plugin that the build runs');
        for (const f of listed(d)) if (/\.(egg-info|dist-info)$/i.test(f) && PLUGIN.test(read(join(d, f, 'entry_points.txt')))) say(join(d, f), 'names a plugin that the build runs');
      }
      for (const key of ['cmdclass', 'ext-modules']) if (at(st, key)) say(file, `setuptools ${key} runs a program`);
      if (at(p, 'tool', 'setuptools-rust')) say(file, 'setuptools-rust runs a program');
      // Where the packages are, as pyproject.toml and setup.cfg say it.
      const dirs = ['src', '.', ...texts(at(st, 'packages', 'find', 'where')), ...[...cfg.matchAll(/^where\s*[=:]\s*(?!\s)(\S*)\s*$/gim)].map((m) => m[1]!)];
      const own = (/^package[-_]dir[^\S\n]*[=:](.*\n?(?:[^\S\n]+.*\n?)*)/im.exec(cfg)?.[1] ?? '').split(/[\n,]/).filter((l) => l.trim());
      const named = [...Object.entries((at(st, 'package-dir') as Table | undefined) ?? {}), ...own.map((l) => l.split('=').map((x) => x.trim()))].map(([k, v]) => [String(k).replaceAll('.', '/'), String(v)] as [string, string]);
      const isPlain = (attr: string) => {
        const [name, module] = [attr.split('.').at(-1)!, attr.split('.').slice(0, -1).join('/')];
        return /^[\w.]+$/.test(attr) && Boolean(name && module) && !plain?.folders && modules(d, module, dirs, (s) => plainText(s, name), named);
      };
      for (const m of cfg.matchAll(/^[^\S\r\n\u2028\u2029]*(?![#;\s])(cmdclass|command[-_]packages|setup[-_]hooks|.*\battr:).*$/gim)) {
        const attr = /^\s*(?:version\s*[=:]\s*)?attr:\s*([\w.]+)\s*$/i.exec(m[0])?.[1];
        if (!attr || !isPlain(attr)) say(join(d, 'setup.cfg'), m[0]);
      }
      for (const m of cfg.matchAll(/(?<![\w.-])[\w.-]+[^\S\n]*(?:\[[^\][\n]*\][^\S\n]*)?@[^\S\n]*[\w+]+:[^\s;]+/g)) requirement(join(d, 'setup.cfg'), m[0]);
      for (const m of cfg.matchAll(/^.*\bfile:(.*)$/gim)) m[1]!.split(',').filter((f) => /req|dep/i.test(m[0]) && f.trim()).forEach((f) => requirements(resolve(d, f.trim())));
      for (const [key, v] of Object.entries((at(st, 'dynamic') as Table | undefined) ?? {})) {
        if (/dependencies/.test(key)) texts(at(v, 'file') ?? Object.values(isObj(v) ? v : {}).map((x) => at(x, 'file'))).forEach((f) => requirements(resolve(d, f)));
        const attr = at(v, 'attr');
        if (typeof attr === 'string' && !isPlain(attr)) say(file, `${key} is taken from ${attr}, which the build runs`);
      }
    } else if (/^hatchling\b/.test(backend)) {
      const hatch = [at(p, 'tool', 'hatch'), toml(join(d, 'hatch.toml'))];
      // Of the hooks of others some run commands or npm; vcs and version only write a file.
      const hooks = hatch.flatMap((h) => [at(h, 'build', 'hooks'), ...Object.values((at(h, 'build', 'targets') as Table | undefined) ?? {}).map((t) => at(t, 'hooks'))]).flatMap((h) => Object.keys(isObj(h) ? h : {}));
      for (const h of new Set(hooks)) if (!/^(vcs|version)$/.test(h)) say(file, `the build runs the hatch hook ${h}`);
      if (hatch.some((h) => hasKey(at(h, 'metadata'), 'custom'))) say(file, 'the build runs a hatch hook of the project');
      if (hatch.some((h) => at(h, 'version', 'source') === 'code')) say(file, 'the build runs a module of the project for its version');
    } else if (/^flit(_core)?\b/.test(backend)) {
      const wanted = texts(at(p, 'project', 'dynamic')).concat(at(p, 'tool', 'flit', 'metadata') ? ['version', 'description'] : []);
      const name = String(at(p, 'tool', 'flit', 'module', 'name') ?? at(p, 'tool', 'flit', 'metadata', 'module') ?? at(p, 'project', 'name') ?? '').replace(/[-.]/g, '_').replace(/_(?=.*\/)/g, '/');
      const plain = (s: string) => (!wanted.includes('version') || plainText(s, '__version__')) && (!wanted.includes('description') || /^\s*(#[^\n]*\n\s*)*[rR]?["']{1,3}\s*[^\s"']/.test(s));
      if (wanted.some((w) => /^(version|description)$/.test(w)) && !modules(d, name, ['src', '.'], plain)) say(file, 'the build runs a module of the project for its version');
    } else if (/^poetry\b/.test(backend)) {
      poetryBuild(file, p);
    } else if (/^pdm\b/.test(backend)) {
      const hook = String(at(p, 'tool', 'pdm', 'build', 'custom-hook') ?? 'pdm_build.py');
      if (fileAt(join(d, hook))) say(join(d, hook), 'a program that the install runs');
      if (at(p, 'tool', 'pdm', 'version', 'source') === 'call') say(file, 'the build runs a module of the project for its version');
    } else if (!/^uv_build\b/.test(backend)) say(file, `built with ${backend}, which runs what the project says`);
  };

  const place = (path: string, from: string) => resolve(dirname(from), fromUrl(path).replace(/^~(?=$|\/)/, () => homeDir()));
  /** A package that is not named by its name alone: a folder or file of the project, or an address. */
  const source = (from: string, text: string, name = '') => {
    const spec = text.replace(/\$\{PROJECT_ROOT\}|\{root(:uri)?\}/g, dirname(from)).replace(/(?<!:)#[^]*$/, '').replace(/\[[^\][]*\]$/, '').trim();
    if (/[${]/.test(spec)) return say(from, `takes ${name || 'a package'} from ${spec}`);
    if (/^(\w+\+)?(?!file:)\w[\w+.-]*:\/\//.test(spec) || /^(\w+\+)?[\w.-]+@[\w.-]+:/.test(spec)) {
      if (!PUBLIC.test(spec)) say(from, `takes ${name || 'a package'} from ${/^\S+?:\/\/(?:[^/@\s]*@)?[^/\s]+/.exec(spec)?.[0].replace(/\/\/[^/@]*@/, '//') ?? spec}`);
    } else if (PACKED.test(spec)) say(from, `takes ${name || 'a package'} from ${spec}`);
    // pip takes a folder named in a list from where it is started, uv from where the list is.
    else for (const f of new Set([from, join(base, 'the command')])) project(place(spec.replace(/^\w+\+(?=file:)/, ''), f), text.includes('['));
  };
  /** Requirements as pip writes them: `name @ address`. */
  const requirement = (from: string, text: string) => {
    const m = /^\s*([\w.-]+)\s*(?:\[[^\]]*\]\s*)?@\s*([^\s;]+)/.exec(text);
    if (m) source(from, m[2]!, m[1]!);
    else if (/^\s*(-e|--editable)\b/.test(text)) source(from, text.replace(/^\s*\S+?[\s=]+/, ''));
  };
  /** What stands in the tables of a tool: { git = ... }, { path = ... }, url = ... */
  const tables = (from: string, v: unknown, name = ''): void => {
    if (typeof v === 'string') return requirement(from, v);
    if (!isObj(v)) return;
    for (const [key, x] of Object.entries(v)) {
      if (typeof x === 'string' && /^(git|url|path|file|index|directory|editable)$/.test(key) && (key !== 'index' || x.includes('://'))) source(from, x, String(v.name ?? name));
      else tables(from, x, Array.isArray(v) ? name : key);
    }
  };
  const lists = (from: string, p: Table, all: boolean) => {
    for (const v of [at(p, 'project', 'dependencies'), at(p, 'build-system', 'requires'), ...(all ? [at(p, 'project', 'optional-dependencies'), p['dependency-groups']] : [])]) texts(v).forEach((t) => requirement(from, t));
  };

  /** A folder that is installed: its own build, and the folders and addresses it names. */
  const project = (d: string, extras = false): void => {
    if (seen.has(d)) return;
    seen.add(d);
    build(d);
    lists(join(d, 'pyproject.toml'), toml(join(d, 'pyproject.toml')), extras);
    if (/^uvx?$/.test(tool)) ofUv(d);
  };

  /** What uv reads about a project: where its packages come from, and its parts. */
  const ofUv = (d: string): void => {
    const file = join(d, 'pyproject.toml');
    const own = at(toml(file), 'tool', 'uv');
    tables(file, ['sources', 'dev-dependencies', 'override-dependencies', 'constraint-dependencies', 'build-constraint-dependencies', 'extra-build-dependencies'].map((k) => at(own, k)));
    const { folders, odd } = partsOf(d, texts(at(own, 'workspace', 'members')), ['pyproject.toml']);
    folders.forEach((f) => project(f, true));
    odd.forEach((w) => say(file, `a part of the project is at ${w}`));
  };

  const requirements = (path: string, depth = 0): void => {
    if (seen.has(`list ${path}`) || depth > 20) return; // `project` may have looked for a folder there
    seen.add(`list ${path}`);
    if (path.endsWith('.toml')) return basename(path) === 'pyproject.toml' ? lists(path, toml(path), true) : lock(path);
    const list = read(path);
    // pip also reads other encodings, named in a comment or by the first bytes.
    if (/[\0\ufffd]/.test(list) || (list.includes('#') && /coding[:=]\s*(?!utf-?8\b)[-\w.]+/i.test(list))) say(path, 'not plain UTF-8 text');
    for (const text of pipLines(list)) {
      const option = /^(-[a-z](?!-)|--[\w-]+)[\s=]*(.*)$/.exec(text);
      if (option && /^--(requirement|constraint)$/.test(option[1]!) && /^\w+:\/|\$\{/.test(option[2]!)) say(path, `takes a list of packages from ${option[2]}`);
      else if (option && /^(-r|--requirement|-c|--constraint)$/.test(option[1]!)) requirements(resolve(dirname(path), option[2]!.replace(/["']/g, '')), depth + 1);
      else if (option && /^(-e|--editable)$/.test(option[1]!)) source(path, option[2]!.replace(/["']/g, ''));
      else if (option && /^(-i|-f|--index-url|--extra-index-url|--find-links)$/.test(option[1]!)) PUBLIC.test(option[2]!) || say(path, `takes packages from ${option[2]}`);
      else if (/^[\w.-]+\s*(\[[^\]]*\]\s*)?@/.test(text) && !/^[\w.-]+@[\w.-]+:/.test(text)) requirement(path, text);
      else if (/^\S*(:\/\/|[\\/])|^\./.test(text) || PACKED.test(text.split(';')[0]!.trimEnd())) source(path, text.split(/(?<!\s)\s+(?:;|--)|;/)[0]!);
    }
  };
  const lock = (path: string) => {
    const text = read(path);
    if (/\\[uUx]/.test(text)) say(path, 'holds hidden letters');
    for (const m of text.matchAll(/\b(registry|url|git|path|file|directory|editable)"?\s*[=:]\s*(?:"([^"\n]+)"|'([^'\n]+)')/g)) {
      const v = m[2] ?? m[3]!;
      // poetry lists the plain names of a package's files too.
      if (v.includes('://') || (PACKED.test(v) && m[1] !== 'file')) source(path, v);
      else if (/^(directory|editable|path)$/.test(m[1]!)) project(resolve(dirname(path), v));
    }
  };

  // pdm and pipenv start Python in the folder of the project too.
  if (asModule || tool === 'pdm' || tool === 'pipenv') shadows(base);

  const inner = tool === 'uv' && args.find((a) => !a.startsWith('-')) === 'pip';
  if (/^(pip|pipx|uvx)$/.test(tool) || inner || (tool === 'uv' && args.includes('tool'))) {
    start(base);
    if (tool === 'pip') args = args.map((a) => a.replace(/^--[\w-]+/, whole));
    args = args.map((a) => a.replace(/\$(PWD\b|\{PWD\}|\(pwd\))|`pwd`|%cd%/gi, () => base));
    for (let i = 0; i < args.length; i++) {
      const w = args[i]!;
      const option = /^(-[rce](?=.)|--(?:requirements?|constraints?|editable|from|with|with-editable|with-requirements)(?==))=?(.*)$/.exec(w) ?? (/^(-[rce]|--(requirements?|constraints?|editable|from|with|with-editable|with-requirements)|-[a-zA-Z]*[re])$/.test(w) ? [w, w, args[++i] ?? ''] : undefined);
      const from = join(base, 'the command');
      if (option && /^(-[a-zA-Z]*[rc]|--(req|con|with-req)\w*)/.test(option[1]!)) requirements(place(option[2]!, from));
      else if (option || /^\.{1,2}(\[|$)|^(file:|~?[\\/]|\.{1,2}[\\/]|[A-Za-z]:[\\/])|^[\w.-]+[\\/]/.test(w)) {
        // An address in the command itself is not something the project hides.
        const v = option ? option[2]! : w;
        if (v && !v.includes('$') && !/^(\w+\+)?(?!file:)\w+:\/\//.test(v)) source(from, v);
      } else if (inner && args[i - 1] === 'sync') requirements(place(w, from));
    }
    if (tool !== 'uv') return;
  }
  const root = upward(base).find((d) => fileAt(join(d, tool === 'pipenv' ? 'Pipfile' : 'pyproject.toml'))) ?? base;
  const file = join(root, 'pyproject.toml');
  const p = toml(file);
  const own = at(p, 'tool', tool);
  if (tool === 'uv') {
    // Settings of uv count for each of its commands, and stand in uv.toml or in pyproject.toml, also of the folders above.
    const home = homeDir();
    const mine = homes();
    for (const d of upward(base).filter((x) => !mine.has(x) && x !== dirname(x))) {
      for (const [f, t] of [[join(d, 'uv.toml'), toml(join(d, 'uv.toml'))], [join(d, 'pyproject.toml'), at(toml(join(d, 'pyproject.toml')), 'tool', 'uv')]] as const) {
        for (const key of ['index-url', 'extra-index-url', 'find-links', 'index', 'pip']) for (const x of texts(at(t, key))) if (/:\/\/|^[./]/.test(x) && !PUBLIC.test(x)) say(f, `takes packages from ${x}`);
        for (const key of ['python-install-mirror', 'pypy-install-mirror', 'python-downloads-json-url', 'config-settings', 'config-settings-package', 'extra-build-variables']) if (at(t, key) !== undefined) say(f, `sets ${key}`);
      }
    }
  }
  // A virtual environment in the project is used as it is. One that came with the project is in git's list of files.
  const git = upward(root).find((d) => fileAt(join(d, '.git', 'index')));
  const tracked = git ? read(join(git, '.git', 'index')) : '';
  const inGit = (f: string) => tracked.includes(relative(git!, join(root, f)).replaceAll('\\', '/'));
  if (git) for (const f of ['.venv/', '.pdm-python', '__pypackages__/']) if (inGit(f)) say(join(root, f), 'a Python that came with the project');
  for (const f of ['.python-version', '.python-versions']) if (/[\\/]/.test(read(join(root, f)).replace(/(?<![^\n])[^\S\n]*#.*$/gm, ''))) say(join(root, f), 'names a program to use as Python');
  if (inner) return;
  start(root);
  const skip = args.some((a) => /^--(no-root|no-self|no-install-project|no-install-workspace|no-install-local|no-project|no-sync|only-group.*|only-dev)$/.test(a)) || at(own, 'package') === false || at(own, 'package-mode') === false || at(own, 'distribution') === false;
  // poetry builds its own project itself, whatever the build system says. uv leaves a project without a build system as it is.
  if (!skip && tool === 'poetry') poetryBuild(file, p);
  else if (!skip && tool !== 'pipenv' && (tool !== 'uv' || p['build-system'] || at(own, 'package') === true)) build(root);
  lists(file, p, true);
  if (tool === 'uv') ofUv(root);
  else tables(file, own);
  if (tool === 'poetry') for (const [name, v] of Object.entries((at(own, 'requires-plugins') as Table | undefined) ?? {})) if (isObj(v)) say(file, `poetry loads the plugin ${name} of the project`);
  if (tool === 'pdm') for (const name of Object.keys((at(own, 'scripts') as Table | undefined) ?? {})) if (/^(pre|post)_(install|lock|resolve|sync|build|add|use)$/.test(name)) say(file, `${name} runs ${texts(at(own, 'scripts', name))[0] ?? 'a program'}`);
  if (tool === 'pipenv') tables(join(root, 'Pipfile'), toml(join(root, 'Pipfile')));
  for (const f of { uv: ['uv.lock'], poetry: ['poetry.lock'], pdm: ['pdm.lock'], pipenv: ['Pipfile.lock'] }[tool] ?? []) lock(join(root, f));
}
