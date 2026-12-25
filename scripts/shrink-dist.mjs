// The compiler indents with four spaces, a tenth of the package. This makes each step one space. Lines inside a text
// that goes over several lines must stay as they are: the compiler tells which they are, because it writes every other
// line back with its four spaces. In the end it has to give the same code back, to the byte.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { deepStrictEqual } from 'node:assert';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { brotliCompressSync, constants } from 'node:zlib';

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

// The translations are a tenth of the package, and only the settings page, the approval page and the terminal output read
// them. They go into one packed file for each module, as JSON; the code that uses them stays readable.
const packed = [];
for (const [module, ...names] of [['acttext', 'ACT_TEXT', 'NOTE_TEXT'], ['uitext', 'TEXT']]) {
  const file = join(dist, `${module}.js`);
  let text = readFileSync(file, 'utf8');
  const all = names.map((name) => {
    const m = new RegExp(`^((?:export )?const ${name} = )(\\{\\n[^]*?\\n\\});$`, 'm').exec(text);
    if (!m) throw new Error(`${module}: no table ${name}`);
    const table = new Function(`return ${m[2]}`)(); // from our own source, and fails when it uses a name from outside
    deepStrictEqual(JSON.parse(JSON.stringify(table)), table, `${name} is more than texts`);
    text = text.replace(m[0], () => `${m[1]}PACKED.${name};`);
    return [name, table];
  });
  const to = join(dist, `${module}.br`);
  writeFileSync(to, brotliCompressSync(JSON.stringify(Object.fromEntries(all)), { params: { [constants.BROTLI_PARAM_LGWIN]: 24 } }));
  packed.push(to);
  writeFileSync(file, `import { readFileSync } from 'node:fs';\nimport { brotliDecompressSync } from 'node:zlib';\n// The words in each language, packed by the build. To read them: src/${module}.ts in the repository.\nconst PACKED = JSON.parse(brotliDecompressSync(readFileSync(new URL('./${module}.br', import.meta.url))).toString());\n${text}`);
}

// What `vantgate doctor` compares the installed files with (src/files.ts).
const sum = (f) => createHash('sha256').update(readFileSync(f)).digest('hex').slice(0, 16);
writeFileSync(join(dist, 'files.json'), JSON.stringify(Object.fromEntries([...files, ...packed].map((f) => [basename(f), sum(f)]))));
