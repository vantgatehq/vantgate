// Reads TOML, for the MCP servers in Codex's and Grok's config.toml. Never writes it: a rewrite would lose comments.
// shortcut: numbers and dates come back as text and a key given twice takes the last value; enough to find servers.

type Table = Record<string, unknown>;

export function parseToml(source: string): Table {
  const text = source.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  let i = 0;
  // Without a prototype: a table named __proto__ is only a name.
  const table = (): Table => Object.create(null) as Table;
  const bad = (): never => {
    throw new Error('not valid TOML'); // never quotes the file, which may hold secrets
  };
  const take = (re: RegExp) => {
    re.lastIndex = i;
    const m = re.exec(text);
    if (m) i = re.lastIndex;
    return m;
  };
  const space = () => take(/[ \t]*/y);
  const gap = () => take(/(?:[ \t\n]|#[^\n]*)*/y);
  const unescape = (s: string) =>
    s.replace(/\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|[ \t]*\n\s*|(.))/g, (all, u?: string, U?: string, c?: string) => {
      const code = parseInt(u ?? U ?? '', 16);
      if (u ?? U) return code <= 0x10ffff ? String.fromCodePoint(code) : bad();
      return c === undefined ? '' : ({ b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', e: '\x1b', '"': '"', '\\': '\\' }[c] ?? bad());
    });
  const quoted = (): string | undefined => {
    const long = take(/"""\n?((?:[^"\\]|\\[^]|"(?!""))*"{0,2})"""|'''\n?((?:[^']|'(?!''))*'{0,2})'''/y);
    const m = long ?? take(/"((?:[^"\\\n]|\\.)*)"|'([^'\n]*)'/y);
    return m ? (m[2] ?? unescape(m[1]!)) : undefined;
  };
  const key = (): string[] => {
    const parts: string[] = [];
    do {
      space();
      parts.push(quoted() ?? take(/[\w-]+/y)?.[0] ?? bad());
      space();
    } while (take(/\./y));
    return parts;
  };
  /** The table at `path`, made when missing; of a list of tables the last one. */
  const into = (from: Table, path: string[]): Table =>
    path.reduce((t, k) => {
      const v = (t[k] ??= table());
      const next = Array.isArray(v) ? v.at(-1) : v;
      return typeof next === 'object' && next !== null ? (next as Table) : bad();
    }, from);
  const pair = (t: Table, depth: number) => {
    const path = key();
    if (!take(/=/y)) bad();
    into(t, path.slice(0, -1))[path.at(-1)!] = value(depth);
  };
  const value = (depth: number): unknown => {
    if (depth > 50) bad();
    space();
    const s = quoted();
    if (s !== undefined) return s;
    const list = take(/\[/y) ? ([] as unknown[]) : undefined;
    const inline = list || !take(/\{/y) ? undefined : table();
    if (list || inline) {
      const end = list ? /\]/y : /\}/y;
      for (gap(); !take(end); gap()) {
        if (list) list.push(value(depth + 1));
        else pair(inline!, depth + 1);
        gap();
        if (!take(/,/y) && text[i] !== (list ? ']' : '}')) bad();
      }
      return list ?? inline;
    }
    const word = (take(/[^,\]}#\n"'=]+/y)?.[0] ?? '').trim() || bad();
    return word === 'true' ? true : word === 'false' ? false : word;
  };
  const root = table();
  let at = root;
  for (gap(); i < text.length; gap()) {
    const head = take(/\[\[?/y)?.[0];
    if (head) {
      const path = key();
      if (!take(head === '[' ? /\]/y : /\]\]/y)) bad();
      if (head === '[') at = into(root, path);
      else {
        const parent = into(root, path.slice(0, -1));
        const all = (parent[path.at(-1)!] ??= []);
        if (!Array.isArray(all)) bad();
        (all as Table[]).push((at = table()));
      }
    } else pair(at, 0);
    space();
    if (!take(/(?:#[^\n]*)?(?:\n|$)/y)) bad();
  }
  return root;
}
