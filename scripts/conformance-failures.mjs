// Prints each failed check of a conformance run (results/<scenario>-<time>/checks.json), with what the client printed.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
if (!existsSync('results')) throw new Error('no results folder: run the tests with -o results');
for (const d of readdirSync('results')) {
  const checks = JSON.parse(readFileSync(`results/${d}/checks.json`, 'utf8'));
  const bad = checks.filter((c) => c.status !== 'SUCCESS' && c.status !== 'INFO');
  if (!bad.length) continue;
  console.log(`\n== ${d}`);
  for (const c of bad) console.log(`  ${c.status} ${c.id ?? c.name}: ${c.description ?? ''} ${c.errorMessage ?? ''}`.slice(0, 600));
  try {
    console.log(readFileSync(`results/${d}/stderr.txt`, 'utf8').slice(-1500));
  } catch {
    // no stderr kept
  }
}
