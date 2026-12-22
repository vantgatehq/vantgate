// Encrypts the stored login of a remote server. The file holds AES-256-GCM data; its key is kept by the
// operating system: DPAPI for the Windows user, the macOS keychain, or the Secret Service on Linux
// (secret-tool). A copied, synced or backed-up file, or a tool that can only read files, gets nothing
// usable from it. A program running as the same user can still ask the system for the key, as with any
// command line tool's credentials. No key ever goes on a command line, where other programs could read it.

import { spawnSync } from 'node:child_process';
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { basename, dirname, join } from 'node:path';

export interface Keystore {
  name: string;
  /** Keeps the key under this id. Returns what to store next to the data (the wrapped key), or '' when the system holds it. */
  put(id: string, key: Buffer): string;
  get(id: string, wrapped: string): Buffer;
  remove(id: string): void;
}

function run(command: string, args: string[], input: string): string {
  const r = spawnSync(command, args, { input, encoding: 'utf8', timeout: 20_000, windowsHide: true });
  if (r.error || r.status !== 0) throw new Error(`${basename(command)} failed`);
  return r.stdout.trim();
}

const dpapi = (direction: 'Protect' | 'Unprotect', base64: string) =>
  run(join(process.env.SystemRoot ?? 'C:\\Windows', 'System32\\WindowsPowerShell\\v1.0\\powershell.exe'), ['-NoProfile', '-NonInteractive', '-Command',
    `$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.Security; [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::${direction}([Convert]::FromBase64String([Console]::In.ReadLine()), $null, 'CurrentUser'))`], base64 + '\n');

const windows: Keystore = {
  name: 'Windows data protection (DPAPI)',
  put: (_id, key) => dpapi('Protect', key.toString('base64')),
  get: (_id, wrapped) => Buffer.from(dpapi('Unprotect', wrapped), 'base64'),
  remove: () => {},
};
const SECURITY = '/usr/bin/security';
const mac: Keystore = {
  name: 'the macOS keychain',
  // -i reads the command from stdin, so the key is not in the process list.
  put: (id, key) => (run(SECURITY, ['-i'], `add-generic-password -U -s vantgate -a ${id} -w ${key.toString('hex')}\n`), ''),
  get: (id) => Buffer.from(run(SECURITY, ['find-generic-password', '-s', 'vantgate', '-a', id, '-w'], ''), 'hex'),
  remove: (id) => void run(SECURITY, ['delete-generic-password', '-s', 'vantgate', '-a', id], ''),
};
const linux: Keystore = {
  name: 'the system keyring',
  put: (id, key) => (run('secret-tool', ['store', '--label=vantgate login', 'service', 'vantgate', 'account', id], key.toString('hex')), ''),
  get: (id) => Buffer.from(run('secret-tool', ['lookup', 'service', 'vantgate', 'account', id], ''), 'hex'),
  remove: (id) => void run('secret-tool', ['clear', 'service', 'vantgate', 'account', id], ''),
};
export const systemKeystore: Keystore = { win32: windows, darwin: mac }[process.platform as string] ?? linux;

interface Sealed {
  sealed: 1;
  /** Names the key without revealing it, so a key replaced by a newer login is not mixed up. */
  kid: string;
  wrapped: string;
  iv: string;
  tag: string;
  data: string;
}

const idOf = (file: string) => `${basename(file, '.json')}-${createHash('sha256').update(dirname(file)).digest('hex').slice(0, 12)}`;
const kidOf = (key: Buffer) => createHash('sha256').update(key).digest('hex').slice(0, 16);
const isSealed = (v: unknown): v is Sealed => typeof v === 'object' && v !== null && (v as Sealed).sealed === 1;
const cache = new Map<string, Buffer>(); // the system is asked once per key and process, not on every request

/** The text of the login file for `plain`, or undefined when this system has no working keystore. `current` is the file now, whose key is used again. */
export function seal(file: string, plain: string, current: string | undefined, store: Keystore): string | undefined {
  const old: unknown = current === undefined ? undefined : JSON.parse(current);
  let key = isSealed(old) ? cache.get(old.kid) : undefined;
  let wrapped = key ? (old as Sealed).wrapped : '';
  if (!key) {
    key = randomBytes(32);
    try {
      wrapped = store.put(idOf(file), key);
      // Some of these tools report success without storing anything.
      if (!store.get(idOf(file), wrapped).equals(key)) return undefined;
    } catch {
      return undefined;
    }
    cache.set(kidOf(key), key);
  }
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return JSON.stringify({ sealed: 1, kid: kidOf(key), wrapped, iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), data: data.toString('base64') } satisfies Sealed);
}

/** Whether a login for `file` could be stored encrypted here. Asked before the browser opens, with a key of its own that is removed again. */
export function keystoreWorks(file: string, store: Keystore): boolean {
  const probe = `${file}.probe`;
  const ok = seal(probe, 'probe', undefined, store) !== undefined;
  try {
    store.remove(idOf(probe));
  } catch {
    // nothing was kept
  }
  return ok;
}

/** Whether the text of a login file is encrypted. */
export const isSealedText = (text: string): boolean => {
  try {
    return isSealed(JSON.parse(text));
  } catch {
    return false;
  }
};

/** The plain text of a login file, sealed or not. Throws when the key is gone or the file was changed. */
export function unseal(file: string, text: string, store: Keystore): string {
  const s: unknown = JSON.parse(text);
  if (!isSealed(s)) return text;
  const key = cache.get(s.kid) ?? store.get(idOf(file), s.wrapped);
  if (kidOf(key) !== s.kid) throw new Error('the key of the stored login was replaced');
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(s.iv, 'base64'), { authTagLength: 16 });
  d.setAuthTag(Buffer.from(s.tag, 'base64'));
  const plain = Buffer.concat([d.update(Buffer.from(s.data, 'base64')), d.final()]).toString('utf8');
  cache.set(s.kid, key);
  return plain;
}

/** Removes the key of a login that is being deleted. */
export function forgetKey(file: string, text: string, store: Keystore) {
  try {
    if (isSealed(JSON.parse(text))) store.remove(idOf(file));
  } catch {
    // already gone, or the keystore does not answer: without the file the key opens nothing
  }
}
