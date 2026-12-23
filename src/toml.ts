// Reads TOML, for the MCP servers in Codex's and Grok's config.toml. Never writes it: a rewrite would lose comments.
// It can say where each value stands, so that wrapToml changes single values in the text itself.
// shortcut: numbers and dates come back as text and a key given twice takes the last value; enough to find servers.

type Table = Record<string, unknown>;
export interface Spot {
  /** Where the value stands in the text (without byte order mark, lines ending in \n). */
  start: number;
  end: number;
  /** Where its whole key starts, and the last part of it (`c` of `a.b.c`). */
  key: number;
  last: number;
  /** Between the braces of an inline table. */
  inline: boolean;
}
/** For each table its values by name, for each list its items by number. */
export type Spots = Map<unknown, Map<string | number, Spot>>;

export function parseToml(source: string, spots?: Spots): Table {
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
  let last = 0;
  const key = (): string[] => {
    const parts: string[] = [];
    do {
      space();
      last = i;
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
  const note = (of: unknown, name: string | number, spot: Omit<Spot, 'end'>) => {
    if (spots && !spots.has(of)) spots.set(of, new Map());
    spots?.get(of)!.set(name, { ...spot, end: i });
  };
  const pair = (t: Table, depth: number, inline = false) => {
    const start = i;
    const path = key();
    const at = { key: start, last, inline };
    if (!take(/=/y)) bad();
    space();
    const from = i;
    const v = value(depth);
    const own = into(t, path.slice(0, -1));
    own[path.at(-1)!] = v;
    note(own, path.at(-1)!, { ...at, start: from });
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
        const start = i;
        if (list) note(list, list.push(value(depth + 1)) - 1, { start, key: start, last: start, inline: true });
        else pair(inline!, depth + 1, true);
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
