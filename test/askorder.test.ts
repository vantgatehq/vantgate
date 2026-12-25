import assert from 'node:assert/strict';
import { test } from 'node:test';
import { everyOrder, type Era, type Op } from './ask-order.ts';

// Everything that may meet around a question to the user, in every order: more calls, answers that come late or twice, a call given up, an id used
// again, `vantgate stop`, and a tool that changes meanwhile. A call runs only after a yes of its own, and each one gets an answer.
const OPS: Op[] = ['main', 'dev', 'again', 'file', 'same id', 'cancel', 'stop', 'resume', 'change'];
for (const [era, twice, asksBack] of [['legacy', true, false], ['browser', true, false], ['2026-07-28', true, false], ['2026-07-28', false, true]] as [Era, boolean, boolean][])
  test(`questions to the user, every order: ${era}${twice ? ', an answer that comes twice' : ''}${asksBack ? ', a server that asks too' : ''}`, () => {
    let ran = 0;
    for (const first of ['dev', 'file'] as const)
      for (const second of OPS)
        everyOrder({ era, ops: [first, second], twice, asksBack }, (r) => {
          ran += r.ran;
          assert.deepEqual(r.wrong, [], r.order);
        });
    assert.ok(ran > 100);
  });
