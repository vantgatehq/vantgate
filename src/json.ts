/**
 * JSON.parse keeps the last of two equal keys, but other parsers keep the first. A line such as
 * {"method":"ping","method":"tools/call"} could then look harmless here and be a tool call to the
 * server. So a line with a duplicate key in any object is rejected, never guessed at.
 */
class Refused extends Error {
  /** The message as JSON.parse reads it: only good for telling its sender. */
  value: unknown;
}
export class DuplicateKeyError extends Refused {}
/** Objects and arrays nested deeper than the limit: a cheap way to exhaust a parser or a scanner. */
export class TooDeepError extends Refused {}

// A whole number past 2^53 is kept as a bigint, and written as the same digits: other programs have such ids (Discord, X),
// and a rounded one names something else.
(BigInt.prototype as unknown as { toJSON: () => unknown }).toJSON = function (this: bigint) {
  return (JSON as unknown as { rawJSON(s: string): unknown }).rawJSON(this.toString());
};

/** JSON.parse that does not round whole numbers. */
export function parseExact(text: string): unknown {
  if (!/\d{16}/.test(text)) return JSON.parse(text);
  return JSON.parse(text, ((_key: string, v: unknown, at?: { source?: string }) => (typeof v === 'number' && !Number.isSafeInteger(v) && at?.source && /^-?\d+$/.test(at.source) ? BigInt(at.source) : v)) as (key: string, v: unknown) => unknown);
}

/** Parses one JSON text and throws on a syntax error, a duplicate object key, or too much nesting. */
export function parseStrict(text: string, maxDepth = Infinity): unknown {
  const value = parseExact(text); // syntax first, so the scan below only ever sees valid JSON
  try {
    checkStructure(text, maxDepth);
  } catch (e) {
    if (e instanceof Refused) e.value = value;
    throw e;
  }
  return value;
}

function checkStructure(text: string, maxDepth: number): void {
  // One entry per open object or array: the keys seen so far, or null for an array.
  const stack: (Set<string> | null)[] = [];
  let expectKey = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '{' || c === '[') {
      stack.push(c === '{' ? new Set() : null);
      expectKey = c === '{';
      if (stack.length > maxDepth) throw new TooDeepError('nested too deeply');
    } else if (c === '}' || c === ']') {
      stack.pop();
    } else if (c === ',') {
      expectKey = stack.at(-1) != null;
    } else if (c === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      const keys = stack.at(-1);
      if (expectKey && keys) {
        // Decoded, so a key and the same key written with \u escapes count as one.
        const key = JSON.parse(text.slice(i, j + 1)) as string;
        if (keys.has(key)) throw new DuplicateKeyError('duplicate key');
        keys.add(key);
        expectKey = false;
      }
      i = j;
    }
  }
}

// Members that may stand before or after the id at either end of a message, as MCP programs write them.
const ID = String.raw`"id"\s*:\s*("(?:[^"\\]|\\.){0,1024}"|-?\d{1,40})`;
const PLAIN = String.raw`"(?:jsonrpc|method)"\s*:\s*"[^"\\]{0,100}"`;
const ID_AT_START = new RegExp(String.raw`^\s*\{\s*(?:${PLAIN}\s*,\s*)*${ID}\s*,`);
const ID_AT_END = new RegExp(String.raw`,\s*${ID}\s*(?:,\s*${PLAIN}\s*)*\}\s*$`);
const START = new RegExp(String.raw`^\s*\{\s*(?:(?:${PLAIN}|${ID})\s*,\s*)*`);
const END = new RegExp(String.raw`(?:,\s*(?:${PLAIN}|${ID})\s*)*\}\s*$`);

/**
 * The id of a message of which only the two ends were kept, and whether it is a request. Undefined when neither end says it.
 * Inside a string every quote has a backslash before it, so text in the message cannot pass for one of these members.
 */
export function idFromEnds(head: string, tail: string): { id: unknown; request: boolean } | undefined {
  const found = ID_AT_START.exec(head) ?? ID_AT_END.exec(tail);
  if (!found) return undefined;
  try {
    return { id: parseExact(found[1]!), request: /"method"\s*:/.test(START.exec(head)![0] + END.exec(tail)![0]) };
  } catch {
    return undefined;
  }
}
