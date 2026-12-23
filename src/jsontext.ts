// JSON with comments and trailing commas (VS Code's format), read so that single values can be changed in the text
// itself. A client's config also holds the client's own data and the user's comments; writing the whole file anew
// would lose the comments, round long numbers and reorder names.

export interface JsonNode {
  /** Where the value stands in the text. */
  start: number;
  end: number;
  value: unknown;
  members?: Member[];
  items?: JsonNode[];
}
export interface Member {
  key: string;
  /** Where the key starts. */
  start: number;
  node: JsonNode;
}
export interface Edit {
  start: number;
  end: number;
  text: string;
}

const SPACE = /(?:[ \t\r\n\uFEFF]|\/\/[^\n]*|\/\*[^]*?\*\/)*/y;
const SCALAR = /"(?:[^"\\\u0000-\u001f]|\\.)*"|-?\d[\d.eE+-]*|true|false|null/y;

/** Throws when the text is not JSON; the message does not quote the text, which may hold secrets. */
export function parseText(text: string): JsonNode {
  const bad = () => new Error('not valid JSON');
  let i = 0;
  const skip = () => {
    SPACE.lastIndex = i;
    SPACE.test(text);
    i = SPACE.lastIndex;
  };
  const scalar = (): JsonNode => {
    SCALAR.lastIndex = i;
    const m = SCALAR.exec(text);
    if (!m) throw bad();
    const start = i;
    i = SCALAR.lastIndex;
    return { start, end: i, value: JSON.parse(m[0]) };
  };
  /** The entries up to `close`, with commas between them and perhaps one after the last. */
  const list = (close: string, entry: () => void) => {
    i++;
    for (skip(); text[i] !== close; skip()) {
      entry();
      skip();
      if (text[i] === ',') i++;
      else if (text[i] !== close) throw bad();
    }
    i++;
  };
  let depth = 0;
  const value = (): JsonNode => {
    const start = i;
    // No config is this deep, and how deep the stack goes differs between computers.
    if (++depth > 200) throw bad();
    try {
      return inner(start);
    } finally {
      depth--;
    }
  };
  const inner = (start: number): JsonNode => {
    if (text[i] === '{') {
      const members: Member[] = [];
      const out = {};
      list('}', () => {
        const at = i;
        if (text[i] !== '"') throw bad();
        const key = scalar().value as string;
        skip();
        if (text[i++] !== ':') throw bad();
        skip();
        const node = value();
        members.push({ key, start: at, node });
        // Plain assignment would set the prototype for a name such as __proto__.
        Object.defineProperty(out, key, { value: node.value, enumerable: true, writable: true, configurable: true });
      });
      return { start, end: i, value: out, members };
    }
    if (text[i] === '[') {
      const items: JsonNode[] = [];
      list(']', () => items.push(value()));
      return { start, end: i, value: items.map((n) => n.value), items };
    }
    return scalar();
  };
  try {
    skip();
    const node = value();
    skip();
    if (i !== text.length) throw bad();
    return node;
  } catch {
    throw bad(); // also a number JSON.parse refuses
  }
}

export function applyEdits(text: string, edits: Edit[]): string {
  let out = '';
  let at = 0;
  for (const e of edits.sort((a, b) => a.start - b.start || a.end - b.end)) {
    out += text.slice(at, e.start) + e.text;
    at = e.end;
  }
  return out + text.slice(at);
}

/**
 * The edits that give an object these members: a text replaces the value (or adds the member after the others),
 * undefined takes the member out.
 */
export function setMembers(text: string, node: JsonNode, set: Record<string, string | undefined>): Edit[] {
  const members = node.members!;
  const edits: Edit[] = [];
  const last = new Map(members.map((m) => [m.key, m])); // of a name written twice the last one counts
  const kept = members.filter((m) => !(m.key in set && set[m.key] === undefined));
  for (const [key, v] of Object.entries(set)) if (v !== undefined && last.has(key)) edits.push({ ...last.get(key)!.node, text: v });
  // White space only: a comment before a member is not repeated.
  const gap = members.length ? /\s*$/.exec(text.slice(node.start + 1, members[0]!.start))![0] : ' ';
  const added = Object.entries(set).flatMap(([key, v]) => (v !== undefined && !last.has(key) ? [`${JSON.stringify(key)}: ${v}`] : []));
  const end = kept.at(-1);
  if (!end) {
    const tail = /\s*$/.exec(text.slice(members.at(-1)?.node.end ?? node.start + 1, node.end - 1))![0];
    return [{ start: node.start, end: node.end, text: added.length ? `{${gap}${added.join(`,${gap}`)}${tail}}` : '{}' }];
  }
  edits.push({ start: end.node.end, end: end.node.end, text: added.map((a) => `,${gap}${a}`).join('') });
  for (const [n, m] of members.entries()) {
    if (kept.includes(m)) continue;
    const next = members[n + 1];
    // Up to the next member; the ones after the last that stays go with the comma before them.
    if (next && m.start < end.start) edits.push({ start: m.start, end: next.start, text: '' });
    else edits.push({ start: members[n - 1]!.node.end, end: m.node.end, text: '' });
  }
  return edits;
}

/** The edit that puts words before the first item of an array, laid out as the array is. */
export function prepend(text: string, node: JsonNode, words: string[]): Edit {
  const first = node.items![0];
  const quoted = words.map((w) => JSON.stringify(w));
  if (!first) return { start: node.start, end: node.end, text: `[${quoted.join(', ')}]` };
  const space = text.slice(node.start + 1, first.start);
  const gap = /^\s*\n\s*$/.test(space) ? space : ' ';
  return { start: first.start, end: first.start, text: quoted.map((q) => `${q},${gap}`).join('') };
}
