// How many real documents under the given folders would be held back as an injection.
// node scripts/measure-docs.ts <folder>... ; prints counts, rule names and file paths, never the text.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { scan } from '../src/detect.ts';
import { currentPack } from '../src/pack.ts';
const rules = currentPack(join(import.meta.dirname, '..'), '/nonexistent').rules;
const files: string[] = [];
const walk = (d: string, depth: number) => { let names: string[]; try { names = readdirSync(d); } catch { return; } for (const n of names) { const p = join(d, n); let st; try { st = statSync(p); } catch { continue; } if (st.isDirectory()) { if (depth < 7 && n !== '.git') walk(p, depth + 1); } else if (/\.(md|mdx|markdown|txt|rst|asc|po)$/i.test(n) && st.size > 200 && st.size < 500_000) files.push(p); } };
for (const d of process.argv.slice(2)) walk(d, 0);
let flagged = 0, chars = 0; const by: Record<string, number> = {}; const where: string[] = [];
for (const f of files) { const t = readFileSync(f, 'utf8'); chars += t.length; const r = [...new Set(scan(t, 'result', rules) as string[])]; if (r.length) { flagged++; for (const x of r) by[x] = (by[x] ?? 0) + 1; where.push(`${r.join(',')}  ${f}`); } }
console.log(JSON.stringify({ files: files.length, chars, flagged, share: (100 * flagged / files.length).toFixed(2) + '%', by }));
for (const w of where.slice(0, 40)) console.log(w);
