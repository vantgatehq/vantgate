// The compiler indents with four spaces, a tenth of the package. This makes each step one space. Lines inside a text
// that goes over several lines must stay as they are: the compiler tells which they are, because it writes every other
// line back with its four spaces. In the end it has to give the same code back, to the byte.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';

const root = join(import.meta.dirname, '..');
const dist = join(root, 'dist');
const out = mkdtempSync(join(tmpdir(), 'vantgate-shrink-'));
const files = readdirSync(dist).filter((f) => f.endsWith('.js')).map((f) => join(dist, f));
const lines = (dir) => files.map((f) => readFileSync(join(dir, f.slice(dist.length)), 'utf8').split('\n'));
const write = (texts) => files.forEach((f, i) => writeFileSync(f, texts[i].join('\n')));
const compiled = () => {
  execFileSync(process.execPath, [join(root, 'node_modules/typescript/bin/tsc'), '--ignoreConfig', '--allowJs', '--noCheck', '--noResolve', '--target', 'es2023', '--module', 'nodenext', '--rootDir', dist, '--outDir', out, ...files], { stdio: 'inherit' });
  return lines(out);
};
const built = lines(dist);
try {
  const first = compiled(); // once more, since a function on one line in the source gets its lines only the second time
  const small = first.map((text) => text.map((l) => l.replace(/^(?: {4})+/, (s) => ' '.repeat(s.length / 4))));
  write(small);
  const back = compiled();
  write(small.map((text, i) => text.map((l, j) => (back[i][j] === first[i][j] ? l : first[i][j]))));
  const end = compiled();
  const changed = files.filter((_, i) => end[i].join('\n') !== first[i].join('\n'));
  if (changed.length) throw new Error(`more than the indentation changed in ${changed.join(', ')}`);
} catch (e) {
  write(built);
  throw e;
} finally {
  rmSync(out, { recursive: true, force: true });
}

// What `vantgate doctor` compares the installed files with (src/files.ts).
const sum = (f) => createHash('sha256').update(readFileSync(f)).digest('hex').slice(0, 16);
writeFileSync(join(dist, 'files.json'), JSON.stringify(Object.fromEntries(files.map((f) => [basename(f), sum(f)]))));
