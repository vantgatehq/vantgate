// Builds and signs presets/vantgate-pack.json from presets/*.yaml and packs/rules.json.
// Usage: node scripts/sign-pack.mjs [version]   (version defaults to today, such as 2026.12.16)
// The private key is read from VANTGATE_PACK_KEY (a PEM file path), or ~/.vantgate-signing/pack-ed25519.pem.
// It never goes into the repository. Losing it means a code release with a new public key.

import { createPrivateKey, sign } from 'node:crypto';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

const root = join(import.meta.dirname, '..');
const keyFile = process.env.VANTGATE_PACK_KEY ?? join(homedir(), '.vantgate-signing', 'pack-ed25519.pem');
const d = new Date();
const version = process.argv[2] ?? `${d.getUTCFullYear()}.${d.getUTCMonth() + 1}.${d.getUTCDate()}`;
const presets = Object.fromEntries(
  readdirSync(join(root, 'presets'))
    .filter((f) => f.endsWith('.yaml'))
    .sort()
    .map((f) => [f.slice(0, -5), readFileSync(join(root, 'presets', f), 'utf8')]),
);
const rules = JSON.parse(readFileSync(join(root, 'packs', 'rules.json'), 'utf8')).map(({ id, pattern, flags, definitionOnly }) => ({ id, pattern, flags, definitionOnly }));
const payload = Buffer.from(JSON.stringify({ format: 1, version, created: d.toISOString(), presets, rules }));
const signature = sign(null, payload, createPrivateKey(readFileSync(keyFile)));
writeFileSync(join(root, 'presets', 'vantgate-pack.json'), JSON.stringify({ payload: payload.toString('base64'), signature: signature.toString('base64') }, null, 2) + '\n');
process.stdout.write(`signed pack ${version}: ${Object.keys(presets).length} presets, ${rules.length} rules\n`);
