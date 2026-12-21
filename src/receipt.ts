// `vantgate verify-log --sign` and `--against`: a signed statement of where the audit log ended at one moment.
// The hash chain alone shows a careless change. Someone who may write to the state folder can rebuild the whole
// chain, and only a statement kept somewhere else shows that.

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { type Keystore, seal, systemKeystore, unseal } from './keystore.ts';

export interface Receipt {
  vantgateLog: 1;
  at: string;
  lines: number;
  /** The hash of the last line, which covers every line before it. */
  last: string;
  /** Ed25519 public key, SPKI in base64. */
  key: string;
  signature: string;
}

const text = (r: Pick<Receipt, 'at' | 'lines' | 'last'>) => Buffer.from(`vantgate audit log\n${r.at}\n${r.lines}\n${r.last}\n`);

/** Short enough to compare by eye. */
export const fingerprint = (key: string) => createHash('sha256').update(Buffer.from(key, 'base64')).digest('hex').slice(0, 16).match(/.{4}/g)!.join(' ');

/** Signs with this installation's own key, made on first use and kept by the system's keystore where there is one. */
export function signReceipt(keyFile: string, lines: number, last: string, store: Keystore = systemKeystore): Receipt {
  if (!existsSync(keyFile)) {
    const plain = JSON.stringify({ key: generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64') });
    writeFileSync(keyFile, seal(keyFile, plain, undefined, store) ?? plain, { mode: 0o600, flag: 'wx' });
  }
  const key = createPrivateKey({ key: Buffer.from(JSON.parse(unseal(keyFile, readFileSync(keyFile, 'utf8'), store)).key, 'base64'), type: 'pkcs8', format: 'der' });
  const body = { at: new Date().toISOString(), lines, last };
  return { vantgateLog: 1, ...body, key: createPublicKey(key).export({ type: 'spki', format: 'der' }).toString('base64'), signature: sign(null, text(body), key).toString('base64') };
}

/** Windows PowerShell 5.1 writes `>` as UTF-16. */
export const receiptText = (b: Buffer) => b.toString(b[0] === 0xff && b[1] === 0xfe ? 'utf16le' : 'utf8');

/** Throws when the text is not a receipt or its signature does not fit. */
export function readReceipt(source: string): Receipt {
  let r: Receipt;
  let good = false;
  try {
    r = JSON.parse(source.replace(/^\uFEFF/, ''));
    good = r.vantgateLog === 1 && Number.isInteger(r.lines) && /^[0-9a-f]{64}$/.test(r.last) && typeof r.at === 'string' && verify(null, text(r), { key: Buffer.from(r.key, 'base64'), type: 'spki', format: 'der' }, Buffer.from(r.signature, 'base64'));
  } catch {
    throw new Error('this is not a receipt made by vantgate verify-log --sign');
  }
  if (!good) throw new Error('the receipt was changed: its signature does not fit');
  return r;
}
