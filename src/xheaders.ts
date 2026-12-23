// Tool parameters a server wants copied into HTTP headers (x-mcp-header, MCP 2026-07-28). The client
// behind vantgate speaks stdio and may ignore them, so vantgate adds the headers; without them a server
// must refuse the call. A tool whose annotations break the rules is invalid and must not be offered.

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const KEY = 'x-mcp-header';
const DATA = new Set(['default', 'const', 'enum', 'examples', KEY]); // values, not schemas
const MAPS = new Set(['properties', 'patternProperties', '$defs', 'definitions', 'dependentSchemas']); // name -> schema

/** Header name and the path of the argument it copies. Undefined when any annotation breaks the rules. */
export function headerParams(inputSchema: unknown): { header: string; path: string[] }[] | undefined {
  const found: { header: string; path: string[] }[] = [];
  const names = new Set<string>();
  // path is undefined once the way here went through anything but "properties".
  const walk = (s: unknown, path: string[] | undefined): boolean => {
    if (Array.isArray(s)) return s.every((x) => walk(x, undefined));
    if (!isObj(s)) return true;
    if (Object.hasOwn(s, KEY)) {
      const name = s[KEY];
      const types = (Array.isArray(s.type) ? s.type : [s.type]).filter((t) => t !== 'null');
      if (!path || typeof name !== 'string' || !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name) || names.has(name.toLowerCase()) || types.length !== 1 || !['string', 'integer', 'boolean'].includes(types[0] as string)) return false;
      names.add(name.toLowerCase());
      found.push({ header: `Mcp-Param-${name}`, path });
    }
    return Object.entries(s).every(([k, v]) => {
      if (DATA.has(k)) return true;
      if (MAPS.has(k) && isObj(v)) return Object.entries(v).every(([n, x]) => walk(x, k === 'properties' && path ? [...path, n] : undefined));
      return walk(v, undefined);
    });
  };
  return walk(inputSchema, []) ? found : undefined;
}

/** The value at the path as header text; undefined when there is none, and then the header is left out. */
export function argumentText(args: unknown, path: string[]): string | undefined {
  let v = args;
  for (const p of path) {
    if (!isObj(v) || !Object.hasOwn(v, p)) return undefined;
    v = v[p];
  }
  return ['string', 'number', 'bigint', 'boolean'].includes(typeof v) ? String(v) : undefined;
}
