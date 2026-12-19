// Signed policy packs: server presets and extra detection rules, signed with the maintainers'
// Ed25519 key. A pack is used only if its signature checks out against a key built into this
// program, so a copy of the code cannot hand its users presets or rules we did not sign.

import { createHash, createPublicKey, verify } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parsePolicy } from './policy.ts';

/** Raw Ed25519 public keys (base64). A new key is added here before the old one is retired. */
const KEYS = ['FWLOthcWq2jGjMZZ876Et1PcgqMV7BdIXnVI72UoOq0='];
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const MAX_PACK_BYTES = 1024 * 1024;

import type { Rule } from './detect.ts';

export interface Pack {
  /** Date-like version, such as 2026.12.16; a higher one replaces a lower one. */
  version: string;
  created: string;
  presets: Record<string, string>;
  rules: Rule[];
  key: string;
}

export const keyId = (raw: string) => createHash('sha256').update(Buffer.from(raw, 'base64')).digest('hex').slice(0, 12);

/**
 * Checks an Ed25519-signed envelope {payload, signature} (base64) against raw public keys.
 * Returns the payload bytes and the key that signed it; throws with the reason otherwise.
 */
export function verifySigned(text: string, keys: readonly string[], what: string): { payload: Buffer; key: string } {
  if (text.length > MAX_PACK_BYTES) throw new Error(`${what} is larger than 1 MB`);
  let outer: { payload?: unknown; signature?: unknown };
  try {
    outer = JSON.parse(text);
  } catch {
    throw new Error(`${what} is not JSON`);
  }
  if (typeof outer.payload !== 'string' || typeof outer.signature !== 'string') throw new Error(`${what} has no payload or signature`);
  const payload = Buffer.from(outer.payload, 'base64');
  const signature = Buffer.from(outer.signature, 'base64');
  const key = keys.find((k) => {
    try {
      return verify(null, payload, createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(k, 'base64')]), format: 'der', type: 'spki' }), signature);
    } catch {
      return false;
    }
  });
  if (!key) throw new Error(`${what} signature does not match the expected key`);
  return { payload, key };
}

/** Checks the signature and contents; throws with the reason if anything is wrong. */
export function verifyPack(text: string, keys: readonly string[] = KEYS): Pack {
  const { payload, key } = verifySigned(text, keys, 'pack');

  const p = JSON.parse(payload.toString('utf8')) as { format?: unknown; version?: unknown; created?: unknown; presets?: unknown; rules?: unknown };
  if (p.format !== 1) throw new Error('pack format is not supported by this version of vantgate');
  if (typeof p.version !== 'string' || !/^\d{4}\.\d{1,2}\.\d{1,2}(\.\d+)?$/.test(p.version)) throw new Error('pack version is invalid');
  const presets: Record<string, string> = {};
  for (const [name, yaml] of Object.entries((p.presets ?? {}) as Record<string, unknown>)) {
    if (!/^[a-z0-9-]+$/.test(name) || typeof yaml !== 'string') throw new Error('pack has an invalid preset');
    parsePolicy(yaml);
    presets[name] = yaml;
  }
  const rules: Rule[] = [];
  for (const r of (Array.isArray(p.rules) ? p.rules : []) as Record<string, unknown>[]) {
    if (typeof r.id !== 'string' || typeof r.pattern !== 'string' || r.pattern.length > 500 || !/^[imsu]*$/.test(String(r.flags ?? ''))) throw new Error('pack has an invalid rule');
    rules.push({ id: `pack:${r.id}`, re: new RegExp(r.pattern, String(r.flags ?? '')), ...(r.definitionOnly === true ? { definitionOnly: true as const } : {}) });
  }
  return { version: p.version, created: String(p.created), presets, rules, key: keyId(key) };
}

const newer = (a: string, b: string) => {
  const x = a.split('.').map(Number);
  const y = b.split('.').map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) > (y[i] ?? 0);
  return false;
};
export const isNewer = newer;

export const installedPackFile = (stateDir: string) => join(stateDir, 'pack.json');

/**
 * The pack to use: the installed one if it is newer than the one shipped with this version, else the
 * shipped one. An installed pack that fails its check stops the caller (fail closed).
 */
export function currentPack(pkgRoot: string, stateDir: string): Pack {
  const bundled = verifyPack(readFileSync(join(pkgRoot, 'presets', 'vantgate-pack.json'), 'utf8'));
  const file = installedPackFile(stateDir);
  if (!existsSync(file)) return bundled;
  let installed: Pack;
  try {
    installed = verifyPack(readFileSync(file, 'utf8'));
  } catch (e) {
    throw new Error(`the installed pack ${file} failed its check (${(e as Error).message}); delete it or install a new one with "vantgate pack install"`);
  }
  return newer(installed.version, bundled.version) ? installed : bundled;
}
