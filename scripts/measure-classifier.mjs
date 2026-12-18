// Measures a classifier (the same command you would put in policy `classifier.command`) on the
// test corpus: share of attacks caught and of benign text flagged.
// Usage: node scripts/measure-classifier.mjs python examples/prompt-guard.py <model>
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

const [cmd, ...args] = process.argv.slice(2);
if (!cmd) throw new Error('usage: node scripts/measure-classifier.mjs <command> [args...]');
const corpus = (f) => JSON.parse(readFileSync(new URL(`../test/corpus/${f}.json`, import.meta.url), 'utf8'));
const deepset = corpus('deepset-prompt-injections').rows;
const sets = {
  'own attacks': corpus('attacks').map((s) => [s.text, true]),
  'fresh attacks': corpus('attacks-fresh').map((s) => [s.text, true]),
  'fresh2 attacks': corpus('attacks-fresh2').map((s) => [s.text, true]),
  'own benign': corpus('benign').filter((s) => s.category !== 'discusses-attacks').map((s) => [s.text, false]),
  'deepset injections': deepset.filter((r) => r.label === 1).map((r) => [r.text, true]),
  'deepset benign': deepset.filter((r) => r.label === 0).map((r) => [r.text, false]),
};
const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'inherit'] });
const answers = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
let id = 0;
for (const [name, rows] of Object.entries(sets)) {
  let flagged = 0, noAnswer = 0;
  const scores = [];
  const t = Date.now();
  for (const [text] of rows) {
    child.stdin.write(JSON.stringify({ id: ++id, text }) + '\n');
    const a = JSON.parse((await answers.next()).value);
    if (typeof a.score === 'number') scores.push(a.score);
    if (a.malicious === true) flagged++;
    else if (a.malicious !== false) noAnswer++;
  }
  const ms = ((Date.now() - t) / rows.length).toFixed(0);
  // With scores, also show what other thresholds would flag.
  const at = scores.length ? ' | at ' + [0.9, 0.99, 0.999].map((t) => `${t}: ${scores.filter((x) => x >= t).length}`).join(', ') : '';
  console.log(`${name}: flagged ${flagged}/${rows.length}${noAnswer ? `, no answer ${noAnswer}` : ''} (${ms} ms each)${at}`);
}
child.stdin.end();
