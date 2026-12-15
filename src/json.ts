/**
 * JSON.parse keeps the last of two equal keys, but other parsers keep the first. A line such as
 * {"method":"ping","method":"tools/call"} could then look harmless here and be a tool call to the
 * server. So a line with a duplicate key in any object is rejected, never guessed at.
 */
export class DuplicateKeyError extends Error {}
/** Objects and arrays nested deeper than the limit: a cheap way to exhaust a parser or a scanner. */
export class TooDeepError extends Error {}

/** Parses one JSON text and throws on a syntax error, a duplicate object key, or too much nesting. */
export function parseStrict(text: string, maxDepth = Infinity): unknown {
  const value = JSON.parse(text); // syntax first, so the scan below only ever sees valid JSON
  checkStructure(text, maxDepth);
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
