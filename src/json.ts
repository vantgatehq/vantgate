/**
 * JSON.parse keeps the last of two equal keys, but other parsers keep the first. A line such as
 * {"method":"ping","method":"tools/call"} could then look harmless here and be a tool call to the
 * server. So a line with a duplicate key in any object is rejected, never guessed at.
 */
export class DuplicateKeyError extends Error {}

/** Parses one JSON text and throws on a syntax error or a duplicate object key. */
export function parseStrict(text: string): unknown {
  const value = JSON.parse(text); // syntax first, so the scan below only ever sees valid JSON
  checkDuplicateKeys(text);
  return value;
}

function checkDuplicateKeys(text: string): void {
  // One entry per open object or array: the keys seen so far, or null for an array.
  const stack: (Set<string> | null)[] = [];
  let expectKey = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '{') {
      stack.push(new Set());
      expectKey = true;
    } else if (c === '[') {
      stack.push(null);
    } else if (c === '}' || c === ']') {
      stack.pop();
    } else if (c === ',') {
      expectKey = stack.at(-1) != null;
    } else if (c === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      const keys = stack.at(-1);
      if (expectKey && keys) {
        // Decoded, so "name" and "name" count as the same key.
        const key = JSON.parse(text.slice(i, j + 1)) as string;
        if (keys.has(key)) throw new DuplicateKeyError('duplicate key');
        keys.add(key);
        expectKey = false;
      }
      i = j;
    }
  }
}
