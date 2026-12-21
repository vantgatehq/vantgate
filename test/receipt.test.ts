import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { openAudit, verifyAudit } from '../src/audit.ts';
import { readReceipt, receiptText, signReceipt } from '../src/receipt.ts';

const store = { name: 'test', put: (_: string, k: Buffer) => k.toString('hex'), get: (_: string, w: string) => Buffer.from(w, 'hex'), remove: () => {} };
const none = { ...store, put: () => { throw new Error('no keystore'); } };

test('receipt: shows a log that was rebuilt from the start, which the chain alone does not', () => {
  for (const s of [store, none]) {
    const dir = mkdtempSync(join(tmpdir(), 'vantgate-receipt-'));
    const file = join(dir, 'audit.jsonl');
    const write = openAudit(file, 400); // goes on in a new file every few lines
    for (let i = 0; i < 9; i++) write({ event: 'call', tool: `t${i}`, decision: i === 4 ? 'block' : 'allow' });
    const now = verifyAudit(file);
    const receipt = readReceipt(JSON.stringify(signReceipt(join(dir, 'log-key.json'), now.lines, now.last!, s)));
    assert.equal(receipt.lines, 9);
    assert.equal(verifyAudit(file, receipt.last).found, true);
    write({ event: 'call', tool: 'later' });
    const later = verifyAudit(file, receipt.last);
    assert.deepEqual([later.ok, later.lines, later.found], [true, 10, true], 'going on after the receipt is fine');
    assert.equal(signReceipt(join(dir, 'log-key.json'), 1, now.last!, s).key, receipt.key, 'the key stays');

    // Someone with write access makes a whole new log without the blocked call.
    const other = mkdtempSync(join(tmpdir(), 'vantgate-receipt-'));
    const forged = join(other, 'audit.jsonl');
    for (let i = 0; i < 12; i++) openAudit(forged)({ event: 'call', tool: `t${i}`, decision: 'allow' });
    const f = verifyAudit(forged, receipt.last);
    assert.deepEqual([f.ok, f.found], [true, false]);
  }
});

test('receipt: a changed one is refused, and the key file does not show the key', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-receipt-'));
  const keyFile = join(dir, 'log-key.json');
  const r = signReceipt(keyFile, 5, 'a'.repeat(64), store);
  assert.match(readFileSync(keyFile, 'utf8'), /"sealed":1/);
  for (const change of [{ lines: 4 }, { last: 'b'.repeat(64) }, { at: '2020-01-01T00:00:00.000Z' }, { key: signReceipt(join(dir, 'other.json'), 5, 'a'.repeat(64), store).key }]) assert.throws(() => readReceipt(JSON.stringify({ ...r, ...change })), /signature does not fit/);
  for (const bad of ['', '[]', '{}', 'null', JSON.stringify({ ...r, key: 'x' })]) assert.throws(() => readReceipt(bad), /receipt/);
  writeFileSync(join(dir, 'r.json'), '\uFEFF' + JSON.stringify(r));
  assert.equal(readReceipt(receiptText(readFileSync(join(dir, 'r.json')))).lines, 5);
  assert.equal(readReceipt(receiptText(Buffer.from('\uFEFF' + JSON.stringify(r), 'utf16le'))).lines, 5, 'as Windows PowerShell writes it');
});
