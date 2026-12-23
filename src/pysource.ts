// What a Python file does, as far as an install is concerned, told without running it. Only what is known to be harmless
// passes: each name, attribute, import and argument has to be on a list here. Anything else, and anything written in an
// unusual way, counts as a program.

interface Token { kind: 'name' | 'text' | 'op' | 'end' | 'other'; v: string; first: boolean }
const words = (s: string) => new Set(s.split(' '));

/** The words of a Python file; undefined when it is written in a way that is not read here, or with `part` those before that place. */
function tokens(source: string, part = false): Token[] | undefined {
  const text = (part ? source.slice(0, 200_000) : source).replace(/\r\n?/g, '\n'); // a return alone ends a line, and with it a comment
  const coding = /^(?:[^\n]*\n)?[ \t]*#[^\n]*?coding[:=][ \t]*([-\w.]+)/.exec(text)?.[1];
  if ((!part && text.length > 100_000) || /[\0\f\v\ufffd]/.test(text) || (coding && !/^(utf-?8|(us-)?ascii)$/i.test(coding))) return undefined;
  const out: Token[] = [];
  const next = /[ \t]+|\\\n|#[^\n]*|(\n)|((?:[rub]|br|rb)?(?:"""(?:[^\\]|\\[^])*?"""|'''(?:[^\\]|\\[^])*?'''|"(?:[^"\\\n]|\\[^])*"|'(?:[^'\\\n]|\\[^])*'))|([A-Za-z_]\w*)(?!["'\w])|(\d[\w.]*)|(\*\*=?|\/\/=?|->|:=|<<|>>|[-+*/%@&|^=!<>]=|[-+*/%@&|^=<>()[\]{},:;.~])/giy;
  let depth = 0;
  let first = true; // at the very start of a line, outside every bracket
  while (next.lastIndex < text.length) {
    const from = next.lastIndex;
    const m = next.exec(text);
    if (!m) return part ? out : undefined;
    const kind = m[1] ? 'end' : m[2] ? 'text' : m[3] ? 'name' : m[5] ? 'op' : m[4] ? 'other' : undefined;
    if (kind === undefined) {
      if (m[0][0] !== '#') first = false;
      continue;
    }
    if (kind === 'end' && depth > 0) continue;
    if (kind === 'op') depth += /^[([{]$/.test(m[0]) ? 1 : /^[)\]}]$/.test(m[0]) ? -1 : 0;
    if (depth < 0) return part ? out : undefined;
    out.push({ kind, v: m[0], first: first && kind !== 'end' && (from === 0 || text[from - 1] === '\n') });
    first = kind === 'end';
  }
  return [...out, { kind: 'end', v: '\n', first: false }];
}

/** Is `name` first set to a plain text at the top of this module? Then a builder reads it without running the module. */
export function plainText(source: string, name: string): boolean {
  const all = tokens(source, true);
  const at = all?.findIndex((t) => t.v === name && t.kind === 'name') ?? -1;
  if (!all || at < 0 || !all[at]!.first) return false;
  let i = at + 1;
  if (all[i]?.v === ':' && all[i + 1]?.kind === 'name') i += 2; // __version__: str = "1"
  return all[i]?.v === '=' && all[i + 1]?.kind === 'text' && !/^[^"']*b/i.test(all[i + 1]!.v) && all[i + 2]?.kind === 'end';
}

const KEYWORDS = words('import from if elif else for in not and or is None True False def return with as try except finally pass raise assert while break continue');
// Of Python's own names only these: the rest includes exec, eval, getattr and __import__.
const BUILTIN = words('open str int float len list dict tuple set sorted reversed min max sum any all enumerate zip range map filter isinstance bool repr print next iter bytes __file__ __name__ __doc__ Exception IOError OSError RuntimeError ValueError KeyError ImportError IndexError AttributeError FileNotFoundError ModuleNotFoundError AssertionError UnicodeDecodeError SystemExit NotImplementedError');
const OTHER_BUILTIN = words('eval exec compile getattr setattr delattr hasattr globals locals vars dir type object super classmethod staticmethod property input breakpoint memoryview bytearray callable help id hash format execfile reload apply file raw_input unicode exit quit copyright credits license');
const TEXTS = 'read read_text readline readlines close splitlines strip lstrip rstrip split rsplit partition rpartition replace startswith endswith format lower upper title join count index find append extend insert items keys values get update copy sort decode encode search match fullmatch findall finditer sub group groups groupdict compile end start parent parents resolve absolute joinpath with_name is_file exists major minor';
const PATHS = 'join dirname abspath realpath normpath exists isfile isdir basename relpath expanduser';
const FLAGS = 'compile search match fullmatch findall finditer sub split escape M MULTILINE S DOTALL I IGNORECASE X VERBOSE';
/** What may be taken from each module; `path` of os is a module itself. */
const MODULES: Record<string, Set<string>> = { os: words('path getcwd sep linesep'), path: words(PATHS), re: words(FLAGS), io: words('open'), codecs: words('open'), pathlib: words('Path'), setuptools: words('setup find_packages find_namespace_packages'), sys: words('version_info platform exit') };
const FROM: Record<string, Set<string>> = { ...MODULES, os: words('path'), 'os.path': MODULES.path!, sys: words('version_info'), 'distutils.core': words('setup'), __future__: words('annotations print_function absolute_import unicode_literals with_statement division generator_stop') };
const ATTRIBUTE = words(TEXTS);
// Of what setup() takes: nothing that names a program or a class, and nothing a plugin of setuptools reads.
const ARGUMENT = words('name version description long_description long_description_content_type author author_email maintainer maintainer_email url project_urls download_url license license_file license_files classifiers keywords platforms packages package_dir py_modules package_data exclude_package_data include_package_data zip_safe python_requires install_requires extras_require tests_require test_suite entry_points scripts provides obsoletes namespace_packages');

/** Does this setup.py only read texts and hand them to setuptools? Then the packages it asks for; undefined: it is a program. */
export function plainSetup(source: string): { needs: string[]; folders: boolean } | undefined {
  const t = tokens(source);
  // From each of these words the search goes on to the end of its part: many of them would take too long.
  if (!t || t.filter((x) => /^(def|for|from|import|open)$/.test(x.v)).length > 300) return undefined;
  const v = (i: number) => t[i]?.v ?? '';
  const is = (i: number, kind: Token['kind']) => t[i]?.kind === kind;
  // Groups of entry points that setuptools itself loads, and a share on another computer (Windows logs in there).
  if (t.some((x) => x.kind === 'text' && /distutils|setuptools|egg_info|^\w*["']+(\\\\|\/\/)/.test(x.v))) return undefined;
  /** The parts between the commas of the call whose bracket is at `open`, as [from, to]. */
  const parts = (open: number): [number, number][] => {
    const out: [number, number][] = [];
    let depth = 0;
    let from = open + 1;
    for (let i = open; i < t.length; i++) {
      if (/^[([{]$/.test(v(i)) && is(i, 'op')) depth++;
      else if (/^[)\]}]$/.test(v(i)) && is(i, 'op')) depth--;
      if (depth === 0 || (depth === 1 && v(i) === ',' && is(i, 'op'))) {
        if (i > from) out.push([from, i]);
        from = i + 1;
      }
      if (depth === 0) break;
    }
    return out;
  };
  const bound = new Set<string>();
  const imported = new Set<number>(); // the words of import lines
  for (let i = 0; i < t.length; i++) {
    if (!is(i, 'name')) continue;
    if (/^(import|from)$/.test(v(i)) && (i === 0 || is(i - 1, 'end') || v(i - 1) === ':' || v(i - 1) === ';')) {
      let to = i;
      while (!is(to, 'end') && v(to) !== ';') to++;
      const line = t.slice(i, to).map((x) => x.v).join(' ').replace(/ \. /g, '.');
      const from = /^from ([\w.]+) import (?:\( ([\w ,]+?)(?: ,)? \)|([\w ,]+))$/.exec(line);
      const plain = /^import ([\w. ,]+)$/.exec(line);
      const list = (from?.[2] ?? from?.[3] ?? plain?.[1] ?? '').split(' , ');
      if (from ? !Object.hasOwn(FROM, from[1]!) || !list.every((n) => FROM[from[1]!]!.has(n)) : !plain || !list.every((n) => n !== 'path' && (n === 'os.path' || Object.hasOwn(MODULES, n)))) return undefined;
      for (let k = i; k < to; k++) imported.add(k);
      if (from) list.forEach((n) => bound.add(n));
      i = to;
    } else if (v(i) === 'def' && v(i + 2) === '(') parts(i + 2).forEach(([a, b]) => t.slice(a, b).forEach((x) => x.kind === 'name' && bound.add(x.v)));
    else if (v(i) === 'for') for (let k = i + 1; k < t.length && v(k) !== 'in'; k++) bound.add(v(k));
    else if (v(i + 1) === '=' || v(i - 1) === 'as') bound.add(v(i));
    if (v(i - 1) === 'def') bound.add(v(i));
  }
  const setups: number[] = [];
  for (let i = 0; i < t.length; i++) {
    if (imported.has(i)) continue;
    if (is(i, 'op') && /^(@|:=|@=)$/.test(v(i))) return undefined;
    if (!is(i, 'name')) continue;
    const [name, before, after] = [v(i), v(i - 1), v(i + 1)];
    const of = before === '.' ? v(i - 2) : '';
    if (before === '.' && is(i - 1, 'op')) {
      const module = is(i - 2, 'name') && !(v(i - 3) === '.' && v(i - 2) !== 'path') && Object.hasOwn(MODULES, of) ? MODULES[of]! : ATTRIBUTE;
      if (!module.has(name) || /^([-+*/%&|^]|\/\/|\*\*|<<|>>)?=$/.test(after)) return undefined;
    } else if (KEYWORDS.has(name)) continue;
    else if (after === '=' && is(i + 1, 'op') && /^[(,]$/.test(before)) continue; // an argument by its name
    else if (Object.hasOwn(MODULES, name)) {
      // A module is only used for what is in it, never handed on under another name.
      if (after !== '.') return undefined;
    } else if (OTHER_BUILTIN.has(name) || !(BUILTIN.has(name) || bound.has(name)) || (/^__/.test(name) && !/^__(file|name|doc|version|author|email|license|title|description|url|copyright)__$/.test(name))) return undefined;
    if (name === 'setup') setups.push(i);
    if (name === 'open' || name === 'Path') {
      if (after !== '(' || /^(def|as|for)$/.test(before)) return undefined;
    }
    if (name === 'open') {
      // Only for reading: what follows the name of the file is a mode without w, a, x or +, or the encoding.
      const [file, ...rest] = parts(i + 1);
      const coded = of === 'codecs' || (!of && t.some((_, k) => imported.has(k) && v(k) === 'codecs'));
      if (!file || v(file[0]) === '*' || v(file[0]) === '**' || v(file[0] + 1) === '=') return undefined;
      for (const [k, [a, b]] of rest.entries()) {
        const mode = b === a + 1 && is(a, 'text') && /^["'](r|rb|rt|br|tr|rU)["']$/.test(v(a));
        if (!(mode && k === 0) && !(coded && k === 1 && b === a + 1 && is(a, 'text')) && !(/^(encoding|errors)$/.test(v(a)) && v(a + 1) === '=') && !(v(a) === 'mode' && v(a + 1) === '=' && b === a + 3 && /^["'](r|rb|rt)["']$/.test(v(a + 2)))) return undefined;
      }
    }
  }
  if (setups.length !== 1 || v(setups[0]! + 1) !== '(' || v(setups[0]! - 1) === 'def') return undefined;
  const needs: string[] = [];
  let folders = false;
  for (const [a, b] of parts(setups[0]! + 1)) {
    if (!ARGUMENT.has(v(a)) || v(a + 1) !== '=') return undefined;
    if (v(a) === 'package_dir') folders = true;
    if (!/^(install_requires|extras_require|entry_points)$/.test(v(a))) continue;
    // Written out here, or once above: an address among the packages would bring code from elsewhere.
    let [from, to] = [a + 2, b];
    if (to === from + 1 && is(from, 'name')) {
      const name = v(from);
      const all = t.flatMap((x, i) => (x.v === name && x.kind === 'name' ? [i] : []));
      if (all.length !== 2 || !t[all[0]!]!.first || v(all[0]! + 1) !== '=') return undefined;
      from = all[0]! + 2;
      to = t.findIndex((x, i) => i > from && x.kind === 'end');
    }
    for (let i = from; i < to; i++) {
      if (is(i, 'op') && /^[[\](){},:]$/.test(v(i))) continue;
      if (!is(i, 'text') || v(i).includes('\\') || is(i + 1, 'text')) return undefined;
      if (v(a) !== 'entry_points') needs.push(v(i).replace(/^\w*(["']{3}|["'])([^]*)\1$/, '$2'));
    }
  }
  return { needs, folders };
}
