import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

/** The files of the installed package that are missing or not what was built. The build writes the list (scripts/shrink-dist.mjs). It finds an install that went wrong, not an attacker, who would change the list too. */
export function brokenFiles(dir = import.meta.dirname): string[] {
  if (dir === import.meta.dirname && import.meta.filename.endsWith('.ts')) return []; // the sources have no list
  try {
    const sums = Object.entries(JSON.parse(readFileSync(join(dir, 'files.json'), 'utf8')));
    if (!sums.length) return ['files.json'];
    return sums.filter(([f, sum]) => {
      try {
        return createHash('sha256').update(readFileSync(join(dir, f))).digest('hex').slice(0, 16) !== sum;
      } catch {
        return true;
      }
    }).map(([f]) => f);
  } catch {
    return ['files.json'];
  }
}
