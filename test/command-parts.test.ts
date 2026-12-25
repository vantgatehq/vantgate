// test/corpus/command-parts.json: for the parts of the rules in src/outgoing.ts and src/named.ts that no other test missed when they were taken out one by one,
// the fewest calls whose answer changes then. By function and by its answer; a text stands for { command: text } where the function takes arguments.
// A part that is lost by accident fails here. Whoever changes a rule on purpose moves the call to its new answer, after a look at whether that answer is right.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import * as outgoing from '../src/outgoing.ts';

const parts = JSON.parse(readFileSync(new URL('./corpus/command-parts.json', import.meta.url), 'utf8')) as Record<string, Record<string, unknown[]>>;
const ofArguments = new Set(['risksOf', 'readsSecretEnv']);

for (const [name, answers] of Object.entries(parts))
  test(`command parts: ${name}`, () => {
    const f = (outgoing as Record<string, unknown>)[name] as (...a: unknown[]) => unknown;
    const wrong = Object.entries(answers).flatMap(([want, calls]) =>
      calls.map((c) => [want, f(...(typeof c === 'string' ? [ofArguments.has(name) ? { command: c } : c] : (c as unknown[]))), c] as const).filter(([, got]) => (JSON.stringify(got) ?? 'null') !== want));
    assert.deepEqual(wrong.map(([want, got, c]) => `${JSON.stringify(c)}: ${JSON.stringify(got) ?? 'null'} instead of ${want}`), []);
  });
