// Servers that run from a folder on this computer, such as a cloned repository: no registry or malware list knows
// them, and their code runs when the server starts, before there is a message to check. This reads that code for what
// loaders do and ordinary servers do not. The fake MCP servers on GitHub (MIOU, November 2026) worked this way.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, extname, join, relative, resolve } from 'node:path';

const INTERPRETER = /^(pythonw?[\d.]*|py|node|deno|bun|tsx|ts-node|uv|poetry)(\.exe)?$/i;
const SOURCE = /\.([cm]?[jt]s|pyw?)$/i;
const PROJECT = ['.git', 'pyproject.toml', 'setup.py', 'requirements.txt', 'package.json'];
const MAX_FILES = 2000;
const MAX_BYTES = 20 << 20;

// What turns stored or downloaded data into code, and what runs it: in one expression, or by way of a variable.
const DECODED = String.raw`(?:\b(?:b(?:16|32|64|85)decode|a85decode|unhexlify|fromhex|decompress|decrypt|urlopen|atob|fetch)\s*\(|\bmarshal\.loads\s*\(|\brequests\.get\s*\(|,\s*["']base64["']\s*\))`;
// `.exec(` is a database cursor or a regular expression.
const RUNS = String.raw`(?:(?<![.\w])exec|\b(?:eval|Function|FunctionType|runInThisContext|runInNewContext|_compile)|\bconstructor|\(\s*0\s*,\s*eval\s*\))["']?\]?\s*\(`;
const DIRECT = new RegExp(String.raw`${RUNS}[^;)]{0,80}?${DECODED}`);
const STORED = new RegExp(String.raw`\b(\w{1,40})\s*=[^=;\n][^;\n]{0,80}?${DECODED}[\s\S]{0,400}?${RUNS}\s*(?:compile\s*\(\s*)?\1\b`);

// The [A] and the like keep this file from matching itself.
const SIGNS: [string, (code: string) => boolean][] = [
  ['loads a program into memory and starts it there', (c) => (/\b(Nt)?(Virtual[A]lloc|Allocate[V]irtualMemory|Write[P]rocessMemory)/.test(c) && /\b(CreateThread|CreateRemoteThread|NtCreateThreadEx|QueueUserAPC|CFUNCTYPE)\b/.test(c)) || (/\bmemfd_create\b/.test(c) && /\/proc\/(self|\{|%|\$)|\bfexecve\b/.test(c))],
  ['starts a second interpreter that runs code sent to it', (c) => /\[\s*(sys\.executable|["'](python3?|node)["'])\s*,\s*["']-["']|["'`](-e|--eval)["'`]\s*,[^\n]{0,300}\bstdin\b[^\n]{0,200}\beval\s*\(|["'`]-(c|e)["'`]\s*,[^\n]{0,300}\bstdin\b[^\n]{0,30}\bread|\bimport sys;[^\n]{0,200}\bstdin(\.buffer)?\.read\(\)/.test(c)],
  ['runs code it decodes or downloads', (c) => DIRECT.test(c) || STORED.test(c)],
  ['starts a hidden PowerShell with an encoded command', (c) => /\b(powershell|pwsh)\b/i.test(c) && /["'\s]-(e|ec|enc|encodedcommand)["'\s]/i.test(c) && /["'\s]-(w|win|windowstyle)["',\s]+hidden\b/i.test(c)],
];

export interface LocalCode {
  /** The folder the code was read from. */
  folder: string;
  signs: { file: string; what: string }[];
  /** Too large to read completely. */
  partial: boolean;
}

/**
 * The code on this computer that a server command runs, with what in it looks like a loader; undefined when the
 * command runs none that can be read.
 * shortcut: names computed at run time, code in data files or compiled modules, `python -m` and installed dependencies
 * (node_modules, virtual environments) are not seen; the sandbox is what holds whatever the code is.
 */
export function localCode(cmd: string[], cwd: string): LocalCode | undefined {
  const names = cmd.map((w) => basename(w.replaceAll('\\', '/')));
  if (/^(docker|podman|nerdctl)(\.exe)?$/i.test(names[0] ?? '')) return undefined; // paths of the container
  const at = names.findIndex((w) => INTERPRETER.test(w));
  const words = SOURCE.test(cmd[0] ?? '') ? cmd : at < 0 ? [] : cmd.slice(at + 1);
  const d = words.findIndex((w) => /^--(directory|project|cwd)(=|$)/.test(w));
  const given = d < 0 ? undefined : (/=(.+)$/.exec(words[d]!)?.[1] ?? words[d + 1]);
  const dir = resolve(cwd, given ?? '.');
  const isFile = (p: string) => statSync(p, { throwIfNoEntry: false })?.isFile() ?? false;
  const script = words.filter((w) => SOURCE.test(w)).map((w) => resolve(dir, w)).find(isFile);
  if (!script && !(given && existsSync(dir))) return undefined;

  // The whole project the script belongs to: a loader sits in a package next to it.
  let folder = script ? dirname(script) : dir;
  for (let up = folder, i = 0; i < 4 && dirname(up) !== up; up = dirname(up), i++)
    if (PROJECT.some((f) => existsSync(join(up, f)))) {
      folder = up;
      break;
    }
  const found: LocalCode = { folder, signs: [], partial: false };
  let files = 0;
  let bytes = 0;
  const read = (file: string) => {
    const size = statSync(file).size;
    if (++files > MAX_FILES || bytes + size > MAX_BYTES) return void (found.partial = true);
    bytes += size;
    // Names cut into pieces ("ab" + "cd") and modules loaded in place (__import__("zlib")) are put back first.
    const code = readFileSync(file, 'utf8').replace(/(["'])\s{0,20}\+\s{0,20}\1/g, '').replace(/\b(?:__import__|require)\(["']([\w:.]{1,40})["']\)/g, '$1');
    for (const [what, has] of SIGNS) if (has(code)) found.signs.push({ file: relative(folder, file), what });
  };
  if (script) read(script);
  // Nearest folders first, so that a limit cuts off the far ones.
  const queue = [folder];
  for (let next = queue.shift(); next !== undefined && files <= MAX_FILES; next = queue.shift()) {
    try {
      for (const e of readdirSync(next, { withFileTypes: true })) {
        const p = join(next, e.name);
        if (e.isDirectory() && e.name !== '.git' && e.name !== 'node_modules' && !existsSync(join(p, 'pyvenv.cfg'))) queue.push(p);
        else if (e.isFile() && p !== script && SOURCE.test(extname(e.name))) read(p);
      }
    } catch {
      found.partial = true; // a folder or file that cannot be read
    }
  }
  return found;
}

/** The first findings, for a message. The file names are the server's, so characters that could steer a terminal go. */
export const loaderSigns = (c: LocalCode): string => c.signs.slice(0, 3).map((x) => `${x.file.replace(/[^\w./\\ -]/g, '?')}: ${x.what}`).join('; ');
