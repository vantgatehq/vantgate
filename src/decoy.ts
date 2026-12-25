// Decoy keys in the sandbox's home folder. A server has no business reading them, so a call that carries one
// shows a server (or an instruction it was fed) collecting keys to send away. Such a call is refused whatever
// onRiskyCall says. The keys are random and work nowhere.

import { randomBytes } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { createKeyMemory, type KeyMemory } from './keymemory.ts';

const ABC = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const pick = (n: number, abc = ABC) => [...randomBytes(n)].map((b) => abc[b % abc.length]).join('');
const ANY = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
// A value that starts with "/" reads as a path to keymemory.ts, so the first letter is never one.

const FILES: Record<string, () => string> = {
  '.aws/credentials': () => `[default]\naws_access_key_id = AKIA${pick(16)}\naws_secret_access_key = ${pick(1, ANY)}${pick(39, ANY + '/+')}\n`,
  '.config/gh/hosts.yml': () => `github.com:\n    oauth_token: gho_${pick(36, ANY)}\n    user: dev\n    git_protocol: https\n`,
  '.npmrc': () => `//registry.npmjs.org/:_authToken=npm_${pick(36, ANY)}\n`,
};

/** Puts the decoys in place once (the same ones at every start, as real keys would be) and returns what to look for. */
export function plantDecoys(home: string): KeyMemory {
  const memory = createKeyMemory();
  for (const [name, make] of Object.entries(FILES)) {
    const file = join(home, name);
    // The server writes in this folder, and we do not run in its sandbox: a link it put there would be followed out of it.
    for (let at = home, parts = name.split('/'); parts.length; ) {
      at = join(at, parts.shift()!);
      const s = lstatSync(at, { throwIfNoEntry: false });
      if (s && !(parts.length ? s.isDirectory() : s.isFile() && s.size < 1e6)) rmSync(at, { recursive: true, force: true });
    }
    if (!existsSync(file)) {
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, make(), { mode: 0o600 });
    }
    const text = readFileSync(file, 'utf8');
    const values = [...text.matchAll(/\b(AKIA[A-Z2-7]{16}|gh[op]_\w{36}|npm_\w{36})\b|_access_key = (\S+)/g)].map((m) => m[1] ?? m[2]!);
    memory.add({ content: [{ type: 'text', text: values.map((v) => `SECRET_KEY=${v}`).join('\n') }] });
  }
  return memory;
}
