// What an install runs that came with the project itself: `npm install` in a folder someone just cloned starts the
// project's postinstall script with all the user's rights, before anybody has read it. The user is asked once for each
// project, and again when what runs has changed. Packages from the public registry are not listed here (see invented.ts).
// The same for pip, uv, poetry, pdm and pipenv is in installpython.ts.

import { createHash } from 'node:crypto';
import { statSync } from 'node:fs';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { installsIn, type Install, type InstallCode } from './invented.ts';
import { pythonCode } from './installpython.ts';
import { allNames, fileAt, fromDisk, homes, MANIFESTS, notRead, npmParts, opening, steersNpm, upward, yamlTop } from './listed.ts';
import { homeDir } from './paths.ts';
import { LIMIT_MS, within } from './within.ts';

export const SCRIPTS = ['preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare', 'dependencies', 'pnpm:devPreinstall'];
// Of a part of a workspace only these run, and yarn leaves out the last three.
const OF_PART = SCRIPTS.filter((s) => !/^(prepublish|dependencies|pnpm:.*)$/.test(s));
const PUBLIC = /^(git\+)?https?:\/\/(registry\.(npmjs\.org|yarnpkg\.com)|npm\.jsr\.io)\//;
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null;
const json = (text: string): Record<string, unknown> | undefined => {
  if (!text.trim()) return {};
  try {
    const v: unknown = JSON.parse(text);
    return isObj(v) ? v : undefined;
  } catch {
    return undefined;
  }
};
/** The texts in nested lists of packages, each with its key. */
const leaves = (v: unknown, key = ''): [string, string][] => (typeof v === 'string' ? [[key, v]] : isObj(v) ? Object.entries(v).flatMap(([k, x]) => leaves(x, k)) : []);
// A project writes these texts, and a person reads them in a question: one short line each, without the password in an address.
const line = (s: string) => s.replace(/[\p{C}\s]+/gu, ' ').replace(/\/\/[^/@\s]*@/g, '//').trim().slice(0, 160);

/** The settings of a .npmrc, as npm reads them: a key may stand in quotes, and a line may end with a return only. */
function settings(text: string): [string, string][] {
  return text.split(/[\r\n]+/).flatMap((l): [string, string][] => {
    const m = l.includes('=') ? /^\s*("[^"]*"|'[^']*'|[^=;#\s][^=]*)\s*(?:\[\]\s*)?=\s*([^]*)$/.exec(l) : null;
    if (!m) return [];
    let key = m[1]!.trimEnd();
    if (/.\[\]$/.test(key)) key = key.slice(0, -2).trimEnd();
    key = key.replace(/^'|'$/g, '');
    try {
      if (key.startsWith('"')) key = String(JSON.parse(key));
    } catch {
      // stays as it is
    }
    return [[key, m[2]!.trim().replace(/^(["'])(.*)\1$/, '$2')]];
  });
}

function found({ tool, quiet, names, args, asModule }: Install, base: string): InstallCode | undefined {
  const home = homeDir();
  const what = new Set<string>();
  let root = '';
  const say = (path: string, text: string) => what.add(line(`${relative(root, path) || basename(path)}: ${text}`));
  const kept = new Map<string, string>();
  const read = (path: string) => {
    if (!kept.has(path)) {
      kept.set(path, fromDisk(path));
      if (!kept.get(path) && fileAt(path) && statSync(path).size > 0) say(path, 'too large for Vantgate to read');
    }
    return kept.get(path)!;
  };
  const end = () => {
    if (!what.size) return undefined;
    const all = [...what].sort();
    return { key: createHash('sha256').update(JSON.stringify([root, all])).digest('hex'), what: all };
  };
  if (args) {
    pythonCode(tool, (root = base), args, asModule, say, read, (d) => (root = d));
    return end();
  }
  const dir = upward(base).find((d) => MANIFESTS.some((f) => fileAt(join(d, f)))) ?? base;
  const { folders, odd } = npmParts(dir, fromDisk);
  root = folders[0]!;
  // Settings are read from the folders above too; those of the home folder are the user's own.
  const mine = homes();
  const above = upward(dir).filter((d) => !mine.has(d) && d !== dirname(d));
  const rcs = above.map((d) => join(d, '.npmrc'));
  const rc = rcs.flatMap((f) => settings(read(f)).map(([key, v]) => ({ f, key, v })));
  for (const { f, key, v } of rc) {
    if (key.includes('${')) say(f, `${key} = ${v}`);
    else if (tool !== 'bun' && ((tool !== 'yarn' && /^(git|script-shell)$/.test(key)) || steersNpm(dirname(f), key, v))) say(f, `${key} = ${v}`);
    else if (/^(@[^:]+:)?registry$/.test(key) && !PUBLIC.test(`${v}/`)) say(f, `takes packages from ${v}`);
  }
  const yaml = (path: string, keys: RegExp) => {
    const top = yamlTop(read(path));
    if (!top) return say(path, 'settings not written the usual way');
    for (const [key, v] of top) if (keys.test(key) && !(/registry/i.test(key) && PUBLIC.test(`${v.trim().replace(/["']/g, '')}/`))) say(path, `${key}: ${v}`);
  };
  for (const w of odd) say(join(root, 'package.json'), `a part of the project is at ${w}`);
  // bun takes the parts of a project from pnpm's file too.
  if (tool === 'pnpm' || tool === 'bun') yaml(join(root, 'pnpm-workspace.yaml'), /^(script-?shell|(global-?)?pnpmfile|config-?dependencies|registr(y|ies)|(https?-?)?proxy|node-?(download-?)?mirrors?.*|node-?gyp|npm-?path)$/i);
  if (tool === 'pnpm') {
    for (const d of new Set([root, ...above])) for (const f of ['.pnpmfile.cjs', '.pnpmfile.mjs']) if (fileAt(join(d, f))) say(join(d, f), 'a program that pnpm runs');
    for (const m of read(join(root, 'pnpm-workspace.yaml')).matchAll(/(?=\S)(?<=^[^\S\n]+|^[^\S\n]*\n)\S.*:\s+["']?((?:file|link|portal|git|https?|github)\b[+\w]*:.*)$/gm)) say(join(root, 'pnpm-workspace.yaml'), m[0]);
  }
  if (tool === 'yarn') {
    for (const d of above) {
      yaml(join(d, '.yarnrc.yml'), /^(yarnPath|plugins|npmRegistryServer|npmScopes|https?Proxy|networkSettings)$/);
      for (const m of read(join(d, '.yarnrc')).matchAll(/(?<![^\n])(?![^\S\n]*#).*(?:\\|yarn-path|yarnrc|registry|proxy|cwd|binary|:\/\/).*$/gm)) if (!/^\s*"?registry"?:?\s+"?https:\/\/registry\.(yarnpkg\.com|npmjs\.org)\/?"?\s*$/.test(m[0])) say(join(d, '.yarnrc'), m[0]);
    }
  }
  const off = quiet || (tool !== 'yarn' && [...rc, ...settings(fromDisk(join(home, '.npmrc'))).map(([key, v]) => ({ key, v }))].find((s) => s.key === 'ignore-scripts')?.v === 'true');
  const alone = names.some((n) => resolve(base, n) !== dir && resolve(base, n) !== root);
  const seen = new Set<string>();
  const scriptsOf = (d: string, own: boolean) => {
    if (seen.has(d)) return;
    seen.add(d);
    const file = join(d, 'package.json');
    if (tool === 'pnpm' && !fileAt(file)) for (const f of MANIFESTS.slice(1)) if (fileAt(join(d, f))) say(join(d, f), 'may hold scripts, and Vantgate reads package.json only');
    const p = json(read(file));
    if (!p) return void say(file, 'not plain JSON');
    const scripts = isObj(p.scripts) ? p.scripts : {};
    const run = d === root ? (alone ? ['dependencies'] : SCRIPTS) : own && tool === 'yarn' ? OF_PART.slice(0, 3) : OF_PART;
    if (!off) for (const s of run) if (typeof scripts[s] === 'string' && scripts[s]) say(file, `${s} runs ${scripts[s]}`);
    if (!off && !(alone && d === root) && fileAt(join(d, 'binding.gyp')) && !scripts.install && !scripts.preinstall) say(join(d, 'binding.gyp'), 'builds a program');
    if (!own) return;
    if (typeof p.packageManager === 'string' && p.packageManager.includes('://')) say(file, `packageManager is ${p.packageManager}`);
    const pnpm = isObj(p.pnpm) ? p.pnpm : {};
    // A patch can put a program into a package that the project lets run scripts.
    const top = d === root ? yamlTop(read(join(d, 'pnpm-workspace.yaml'))) : undefined;
    const allowed = JSON.stringify([p.allowScripts, p.trustedDependencies, pnpm.onlyBuiltDependencies, pnpm.allowBuilds, top?.get('onlyBuiltDependencies'), top?.get('allowBuilds')]);
    const all = pnpm.dangerouslyAllowAllBuilds || top?.has('dangerouslyAllowAllBuilds');
    const patched = [p.patchedDependencies, pnpm.patchedDependencies].flatMap((x) => (isObj(x) ? Object.keys(x) : [])).concat([...(top?.get('patchedDependencies') ?? '').matchAll(/(?=\S)(?<=^[^\S\n]+|^[^\S\n]*\n)["']?([^"':\s]+)/gm)].map((m) => m[1]!));
    if (!off) for (const x of patched) if (all || allowed.includes(x.replace(/(?<=.)@.*$/, ''))) say(file, `${x} is changed by a patch and may run scripts`);
    for (const list of [p.dependencies, p.devDependencies, p.optionalDependencies, p.peerDependencies, p.overrides, p.resolutions, pnpm.overrides, p.catalog, p.catalogs, isObj(p.workspaces) ? [p.workspaces.catalog, p.workspaces.catalogs] : {}]) {
      for (const [name, spec] of leaves(list)) {
        if ( /^(npm|workspace|catalog|patch|jsr):/.test(spec)) continue;
        const path = /^(?:file:|link:|portal:)?((?:\.{1,2}|~)?\/.*|(?<=:).+)$/.exec(spec)?.[1];
        if (path && !/\.(tgz|tar|tar\.gz)$/.test(path)) scriptsOf(resolve(d, path), false);
        else if (/[:/]/.test(spec)) say(file, `${name} comes from ${spec}`);
      }
    }
  };
  folders.forEach((d) => scriptsOf(d, true));
  // A lock file decides where each package is fetched, whatever package.json says.
  for (const f of ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock']) {
    const text = read(join(root, f)).replaceAll('\\/', '/');
    if (/\\[ux]/.test(text)) say(join(root, f), 'holds hidden letters');
    for (const m of text.matchAll(/(?:\bresolved["']?\s*(?::\s*)?["']?|\btarball["']?\s*:\s*["']?|(?:\[|resolution["']?:)\s*"[^"]{1,200}?@)((?:git|https?|file|ssh)\b[^"'\s,}]*)/g)) if (!PUBLIC.test(m[1]!)) say(join(root, f), `takes a package from ${/^\S+?:\/\/[^/]+/.exec(m[1]!)?.[0] ?? m[1]}`);
  }
  return end();
}

/** Files made to break the reading, or to make it slow, must not stop the question: then it is asked every time. */
export function installCode(args: unknown, cwd: string | undefined): InstallCode | undefined {
  try {
    const [code, far] = opening(() => within(LIMIT_MS, () => codeOf(args, cwd)));
    if (!far.length) return code;
    const more = notRead(far);
    return code ? { key: createHash('sha256').update(code.key + more.key).digest('hex'), what: [...more.what, ...code.what] } : more;
  } catch {
    return notRead([]);
  }
}

/** What the installs of a call would run out of the project; `cwd` undefined: the files are on another computer. */
function codeOf(args: unknown, cwd: string | undefined): InstallCode | undefined {
  if (cwd === undefined) return undefined;
  const { installs, dir } = installsIn(args);
  const all = installs.flatMap((i) => found(i, resolve(cwd, ...[dir, ...i.dir].map((x) => x.replace(/^~(?=$|[\\/])/, () => homeDir())))) ?? []);
  // Names that a settings file of the project kept from being looked up in the public registry. Whatever makes that check go silent must ask.
  const silent = new Set<string>();
  allNames(args, cwd, process.env, ({ path, url }) => {
    if (path && !all.some((c) => c.what.some((w) => w.startsWith(basename(path)) && /takes packages from|registry/i.test(w)))) silent.add(JSON.stringify([path, line(`${basename(path)}: names another package registry${url && `, ${url.slice(0, 60)}`}, so the public one was not asked whether the packages exist`)]));
  });
  if (silent.size) all.push({ key: createHash('sha256').update([...silent].sort().join()).digest('hex'), what: [...silent].map((s) => JSON.parse(s)[1]) });
  // a || a || a is one question, and the same one as a.
  if (new Set(all.map((c) => c.key)).size < 2) return all[0];
  return { key: createHash('sha256').update(all.map((c) => c.key).sort().join()).digest('hex'), what: [...new Set(all.flatMap((c) => c.what))] };
}
