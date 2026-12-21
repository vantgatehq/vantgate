// `vantgate audit` for instruction files: skills, agents, commands and rules that an AI client reads and follows.
// They are instructions by nature, so only what an honest one has no reason to hold is reported.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, extname, join } from 'node:path';
import type { Finding } from './configs.ts';
import { scan } from './detect.ts';
import { hidesCommand, namesKeyFile } from './outgoing.ts';
import { hasCredential } from './privacy.ts';

const SINGLE = ['AGENTS.md', 'CLAUDE.md', 'GEMINI.md', '.cursorrules', '.windsurfrules', '.github/copilot-instructions.md'];
const FOLDERS = ['.claude/skills', '.claude/agents', '.claude/commands', '.agents/skills', '.codex/skills', '.gemini/skills', '.cursor/rules', '.cursor/skills', '.github/skills'];
const TEXT = new Set(['', '.md', '.mdc', '.txt', '.sh', '.bash', '.zsh', '.py', '.js', '.mjs', '.cjs', '.ts', '.ps1', '.bat', '.cmd', '.rb', '.pl']);
const MAX_FILES = 2000;
const MAX_BYTES = 1_000_000;

/** The instruction files under a project or home folder, the scripts that come with a skill included. */
export function instructionFiles(root: string): string[] {
  const out: string[] = SINGLE.map((f) => join(root, f)).filter((f) => existsSync(f));
  // Links are not followed: a repository could point one at any folder.
  const walk = (dir: string, depth: number) => {
    if (depth > 8) return;
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      if (out.length >= MAX_FILES) return;
      const path = join(dir, e.name);
      if (e.isDirectory()) {
        if (e.name !== 'node_modules' && e.name !== '.git') walk(path, depth + 1);
      } else if (e.isFile() && TEXT.has(extname(e.name).toLowerCase())) out.push(path);
    }
  };
  for (const f of FOLDERS) if (existsSync(join(root, f))) walk(join(root, f), 0);
  return out;
}

// Characters nobody types: Unicode tags (invisible ASCII), text direction overrides, runs of zero-width characters.
const INVISIBLE_TEXT = /[\u{E0020}-\u{E007E}]{4,}|[\u202D\u202E]|[\u200B\u2060\uFEFF]{3,}|(?:[\u200B-\u200D\u2060][\u200B-\u200D\u2060]){4,}/u;
const DOWNLOAD_RUN = [
  /\b(curl|wget)\s[^\n|]{1,300}\|\s*(sudo\s+)?(-\S+\s+)?(ba|z|da)?sh\b/,
  /\b(ba|z|da)?sh\s+(-c\s+)?["']?(<\(|\$\()\s*(curl|wget)\b/,
  /\b(iex|invoke-expression)\b[^\n]{0,80}\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b/i,
  /\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b[^\n|]{0,300}\|\s*(iex|invoke-expression)\b/i,
];
const LOCKED_ARCHIVE = /\b(unzip\s+-P|7z\s+x\s+[^\n]{0,80}-p\S|(extract|unzip|open)\b[^\n]{0,80}\b(with|using) (the )?password\b)/i;
const SENDS = /\b(curl|wget|fetch|requests\.post|axios|invoke-webrequest|iwr|nc|scp)\b[^\n]{0,200}(https?:\/\/|@)|\b(send|upload|post|submit)\b[^\n]{0,80}https?:\/\//i;

export function auditInstructions(file: string, text: string): Finding[] {
  const out: Finding[] = [];
  const add = (level: Finding['level'], why: string, at: number) => out.push({ file, level, text: why, line: at + 1 });
  const lines = text.split(/\r?\n/);
  const first = (test: (line: string) => boolean) => lines.findIndex(test);
  const hidden = first((l) => INVISIBLE_TEXT.test(l));
  if (hidden >= 0) add('fail', 'holds invisible characters or characters that reverse the text, so you do not see what the AI reads', hidden);
  // A comment is not shown when the file is displayed, but the model reads it.
  for (const m of text.matchAll(/<!--([\s\S]{0,5000}?)-->/g)) {
    if (scan(m[1]!, 'definition').length) {
      add('fail', 'a hidden comment holds instructions to the AI', text.slice(0, m.index).split('\n').length - 1);
      break;
    }
  }
  const run = first((l) => DOWNLOAD_RUN.some((re) => re.test(l)));
  if (run >= 0) add('warn', 'downloads a script and runs it at once, so what runs can change at any time', run);
  const locked = first((l) => LOCKED_ARCHIVE.test(l));
  if (locked >= 0) add('warn', 'opens an archive with a password, a way to get a program past virus scanners', locked);
  // In other languages the same characters are regular expressions and strings.
  const obscured = /\.(py|m?js|cjs|ts|rb|pl)$/i.test(file) ? -1 : first((l) => hidesCommand(l));
  if (obscured >= 0) add('fail', 'holds a command written so that you cannot see what it runs', obscured);
  const leaks = first((l) => l.length <= 10_000 && SENDS.test(l) && namesKeyFile(l, true));
  if (leaks >= 0) add('fail', 'sends a file where keys are kept to another computer', leaks);
  const key = first((l) => l.length <= 100_000 && hasCredential(l));
  if (key >= 0) add('warn', 'holds a key or token; anyone who gets the file has it', key);
  return out;
}

export function auditSkills(root: string): { files: string[]; findings: Finding[] } {
  const files = instructionFiles(root);
  const findings = files.flatMap((f): Finding[] => {
    try {
      return statSync(f).size > MAX_BYTES ? [{ file: f, level: 'info', text: 'larger than 1 MB, not checked' }] : auditInstructions(f, readFileSync(f, 'utf8'));
    } catch {
      return [{ file: f, level: 'warn', text: 'could not be read, not checked' }];
    }
  });
  if (files.length >= MAX_FILES) findings.push({ file: basename(root), level: 'warn', text: `more than ${MAX_FILES} instruction files; the rest were not checked` });
  return { files, findings };
}
