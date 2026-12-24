// Whether a change to package.json or pyproject.toml adds what the next install runs by itself: a tool that `vantgate learn`
// allowed can edit these files as often as it likes, and this is the one part of them that starts a program. Of 23,187 changes
// that an AI made to a package.json in public projects, 220 touched these scripts, so the question stays rare.

import { statSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import { SCRIPTS } from './installcode.ts';
import { fileAt, fromDisk } from './listed.ts';
import { isObj } from './paths.ts';
import type { Realpath } from './policy.ts';
import { changesByName, mayName } from './project.ts';
import { parseToml } from './toml.ts';

const FILE = /^(package\.json|pyproject\.toml)$/i;
// Builders that run nothing of the project on their own.
const BUILDERS = /^(setuptools\.build_meta|hatchling\.build|poetry\.core\.masonry\.api|flit_core\.buildapi|pdm\.backend|uv_build|maturin|mesonpy|scikit_build_core\.build)$/;
// For a text that is only a part of the file. "dependencies" is left out: it is the name of a list too. A letter may be written as \u0070.
const WORD = /["'](pre|post)?install["']\s*:|["'](prepublish|(pre|post)?prepare|pnpm:devPreinstall)["']\s*:|\\u00|backend-path|build-backend|build\.hooks|poetry\.build|custom-hook|cmdclass|ext-modules/;

const at = (v: unknown, ...keys: string[]): unknown => keys.reduce((x, k) => (isObj(x) ? x[k] : undefined), v);

/** What an install runs because this text says so, or undefined when the text cannot be read as a whole file. */
function runs(file: string, text: string): string[] | undefined {
  try {
    if (/\.json$/i.test(file)) {
      const p: unknown = JSON.parse(text.replace(/^\ufeff/, '') || '{}');
      if (!isObj(p)) return undefined;
      return SCRIPTS.flatMap((s) => (at(p, 'scripts', s) ? [`${s} ${JSON.stringify(at(p, 'scripts', s))}`] : []));
    }
    const p = parseToml(text);
    const backend = at(p, 'build-system', 'build-backend');
    const parts = { backend: BUILDERS.test(String(backend ?? 'setuptools.build_meta')) ? undefined : backend, path: at(p, 'build-system', 'backend-path'), hatch: at(p, 'tool', 'hatch', 'build', 'hooks'), targets: hooksOf(at(p, 'tool', 'hatch', 'build', 'targets')), poetry: at(p, 'tool', 'poetry', 'build'), pdm: at(p, 'tool', 'pdm', 'build', 'custom-hook'), cmdclass: at(p, 'tool', 'setuptools', 'cmdclass'), ext: at(p, 'tool', 'setuptools', 'ext-modules') };
    return Object.entries(parts).flatMap(([k, v]) => (v ? [`${k} ${JSON.stringify(v)}`] : []));
  } catch {
    return undefined;
  }
}
const hooksOf = (targets: unknown) => (isObj(targets) ? Object.values(targets).map((t) => at(t, 'hooks')).find(Boolean) : undefined);

/** Servers match a text whatever the ends of its lines are. */
const lines = (text: string) => text.replaceAll('\r\n', '\n');

const OLD = /^(old|search|find|needle|from|before|original)(_?(text|str|string|content))?$/i;
const NEW = /^(new|replace|replacement|repl|to|after|updated)(_?(text|str|string|content))?$/i;

/** The texts a call writes: whole ones, and pairs of an old and a new one. */
function written(v: unknown, whole: string[], pairs: [string, string][], key = ''): void {
  if (typeof v === 'string') return void whole.push(/^(patch|diff|input)$|[_-](patch|diff)$/i.test(key) ? v.split('\n').filter((l) => !/^[- ]/.test(l)).map((l) => l.slice(1)).join('\n') : v);
  if (Array.isArray(v)) return v.forEach((x) => written(x, whole, pairs, key));
  if (!isObj(v)) return;
  const texts = Object.entries(v).filter((e): e is [string, string] => typeof e[1] === 'string');
  const [before, after] = [texts.find(([k]) => OLD.test(k)), texts.find(([k]) => NEW.test(k))];
  if (before && after) pairs.push([lines(before[1]), lines(after[1])]);
  // A file given as an object, not as its text.
  if (isObj(v.scripts)) whole.push(JSON.stringify(v));
  for (const [k, x] of Object.entries(v)) if (!(before && after && (k === before[0] || k === after[0]))) written(x, whole, pairs, k);
}

/** Whether the call adds or changes something that an install runs, in a file on this computer. What cannot be told counts as yes when its words say so. */
export function addsInstallCode(tool: string, args: unknown, realpath: Realpath, marked = false): boolean {
  if (!marked && !changesByName(tool)) return false;
  const names = [...new Set(mayName(args).map((p) => resolve(p)))];
  const files = names.flatMap((p) => [p, realpath(p, false) ?? p].filter((x) => FILE.test(basename(x).normalize('NFKC'))).slice(0, 1).map((x) => [x, p] as const));
  if (!files.length) return false;
  const whole: string[] = [], pairs: [string, string][] = [];
  written(args, whole, pairs);
  return files.some(([name, path]) => {
    const old = lines(fromDisk(path));
    if (!old && fileAt(path) && statSync(path).size > 0) return true; // too large to read
    const now = runs(name, old);
    const adds = (text: string) => runs(name, text)?.some((x) => !now?.includes(x));
    if (whole.some(adds)) return true;
    // A file put in its place, moved, copied or downloaded: its text is not in the call.
    if (!pairs.length && (names.some((other) => other !== path && adds(fromDisk(other))) || (/download|fetch/i.test(tool) && whole.some((t) => /^https?:/i.test(t))))) return true;
    let [first, all] = [old, old];
    let rest = whole.filter((t) => runs(name, t) === undefined);
    for (const [a, b] of pairs) {
      if (a && first.includes(a)) [first, all] = [first.replace(a, () => b), all.replaceAll(a, () => b)];
      else if (WORD.test(old) || /install|prepare|prepublish/i.test(b)) return true; // a pattern, or a text written a little otherwise
      else rest.push(b);
    }
    if (pairs.length && [first, all].some((t) => (t === old ? false : (adds(t) ?? WORD.test(t))))) return true;
    // A part of the file whose place is not known: it adds a script by its name, or may change the command of one that is there.
    rest = rest.filter((t) => !names.includes(resolve(t)));
    return rest.some((t) => WORD.test(t) || (WORD.test(old) && /["']scripts["']\s*:/.test(t)));
  });
}
