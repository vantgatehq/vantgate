import assert from 'node:assert/strict';
import { test } from 'node:test';
import { everyOrder, scripts, type Change, type Mode, type Op } from './list-order.ts';

// Everything that may meet around the list of tools, in every order: a slow, empty, paged or missing list, a list that changes, a call before the
// list, and a restart of the program, also with another version of the server. More of it: scripts of three, and the other policies.
for (const [mode, change, ops] of [
  ['whole', 'mark', ['list', 'tidy', 'save', 'restart', 'new']],
  ['whole', 'add', ['list', 'zap', 'save', 'restart']],
  ['paged', 'mark', ['list', 'next', 'tidy', 'save']],
  ['paged', 'none', ['list', 'next', 'tidy', 'save', 'restart']],
  ['empty first', 'fill', ['list', 'tidy', 'save', 'restart']],
  ['error', 'none', ['list', 'tidy', 'save', 'restart']],
  ['silent', 'none', ['list', 'tidy', 'save', 'restart']],
  ['empty', 'none', ['list', 'tidy', 'save', 'restart']],
] as [Mode, Change, Op[]][])
  test(`list of tools, every order: ${mode}, ${change}`, () => {
    let calls = 0;
    for (const script of scripts(ops, 2))
      everyOrder({ policy: 'default: allow\n', mode, change, ops: script }, (seen) => {
        for (const s of seen) {
          calls++;
          const where = `${s.tool} was ${s.got}: ${s.order} ${s.text}`;
          assert.notEqual(s.got, 'stuck', where);
          // Before the server has said that its tool changed, nobody can know.
          if (s.risky && s.told) assert.notEqual(s.got, 'ran', where);
          if (!s.risky) assert.notEqual(s.got, 'blocked', where);
        }
      });
    assert.ok(calls >= 10);
  });
