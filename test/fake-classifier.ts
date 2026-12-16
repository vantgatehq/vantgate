// A stand-in for a real classifier (see examples/prompt-guard.py): flags text containing BANANA.
// With the argument "silent" it never answers, to test the timeout.
import { createInterface } from 'node:readline';

const silent = process.argv[2] === 'silent';
for await (const line of createInterface({ input: process.stdin })) {
  if (silent) continue;
  const { id, text } = JSON.parse(line);
  process.stdout.write(JSON.stringify({ id, malicious: text.includes('BANANA') }) + '\n');
}
