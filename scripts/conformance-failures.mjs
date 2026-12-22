// Prints each failed check of a conformance run (results/<scenario>-<time>/checks.json; scenario names
// such as auth/basic-cimd make nested folders), with what the client printed.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
if (!existsSync('results')) throw new Error('no results folder: run the tests with -o results');
for (const f of readdirSync('results', { recursive: true })) {
  if (!f.endsWith('checks.json')) continue;
  const dir = `results/${f.slice(0, -'checks.json'.length)}`;
  const bad = JSON.parse(readFileSync(`results/${f}`, 'utf8')).filter((c) => c.status !== 'SUCCESS' && c.status !== 'INFO');
  if (!bad.length) continue;
  console.log(`\n== ${dir}`);
  for (const c of bad) console.log(`  ${c.status} ${c.id ?? c.name}: ${c.description ?? ''} ${c.errorMessage ?? ''}`.slice(0, 600));
  if (existsSync(`${dir}stderr.txt`)) console.log(readFileSync(`${dir}stderr.txt`, 'utf8').slice(-1500));
}
