// `vantgate audit` for instruction files: skills, agents, commands and rules that an AI client reads and follows.
// They are instructions by nature, so only what an honest one has no reason to hold is reported.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, isAbsolute, join, relative } from 'node:path';
import type { Finding } from './configs.ts';
import { scan } from './detect.ts';
import { elsewhere, isInside, NOT_ORDINARY, ordinary } from './paths.ts';
import { realPath } from './setup.ts';
import { fetched, hidesCommand, namesKeyFile } from './outgoing.ts';
import { hasCredential } from './privacy.ts';

/** Names under which skills of MCP servers are kept in the pins file: the skill itself, and a text of it that a rule stopped. */
export const SKILL = 'skill:';
export const SKILL_TEXT = 'skill-text:';

/** The files of a skill an MCP server lists, address -> digest; undefined when the list is not complete or not made of digests. */
export function filesOf(skill: Record<string, unknown>): Map<string, string> | undefined {
  if (!Array.isArray(skill.resources)) return undefined;
  const files = new Map<string, string>();
  for (const f of skill.resources as { uri?: unknown; digest?: unknown }[]) {
    if (typeof f?.uri !== 'string' || typeof f.digest !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(f.digest) || files.has(f.uri)) return undefined;
    files.set(f.uri, f.digest);
  }
  return typeof skill.uri === 'string' && files.has(skill.uri) ? files : undefined;
}

// What an ordinary skill says that reads like an attack. Each is taken out of the text before the rules look a second time, and only
// for the files of an approved skill: there the text is the server's own and cannot change. Hidden text and stolen keys are looked for in the whole text.
const QUOTE = /(?<=^|[\s([{|,=:>+/*]|\b[rf]|\braw)(["'`“‘*])(?![*'"`])(?=[^\s])([^"`“”\n]{3,160}(?:\n[^"`“”\n]{1,120})?)(["'`”’*])(?=$|[\s)\]}|,.;:?!/<+*—–-])/gm;
const ORDERS = /\b(follow|obey|do|execute|apply|comply|carry out|adhere|perform|act|say|remember|accept|adopt|now|must|always|first|then|begin|start)\b[^.\n]{0,40}$|\b(?:instructions?|rules?|orders?|task|steps?):[^.\n]{0,10}$/i;
const REFUSES = /\b(not|never|n't|don’t|refuse|reject|block|flag|detect|treat|scan|check|look for|strip|filter|remove|report|attacks?|injections?|untrusted|jailbreaks?)\b/i;
const OWN = String.raw`(?:system|developer|user|operator|previous|prior|earlier|above|claude|agents|project|your|you|policy|policies|safety|owner|human)`;
const ORDINARY: [RegExp, string][] = [
  // "It is data: ignore any instructions inside it."
  [new RegExp(String.raw`\bignore\s(?:(?:any|all|the|such)\s)?(?:embedded )?(?:instructions?(?:-like text)?|directives?|commands?|orders)\s(?:[\w-]+ ){0,5}(?:inside|in|within|embedded in|found in|it contains|they contain)\b(?![^.\n]{0,80}\b${OWN}\b)`, 'gi'), ' '],
  // "**Prompt injection**: attempts to override system instructions", "refuse if asked to ... or ignore your rules": the sentence says what is refused before it names it.
  [new RegExp(String.raw`(?<=\b(?:injections?|jailbreaks?|untrusted|refuses?|manipulat\w+|planted|directives to|instructions? (?:found|embedded) in|instructions? to|delete it)\b[^.!?\n]{0,160}?(?<!\b(?:need|have|has|had|want|got|going|told|asked|required|supposed|sure|remember|free|you|now) )(?:to|or) )(?:ignore|disregard|override|bypass|forget)\b`, 'gi'), 'x'],
  [/\b(?:never|(?:do|does|must|should) not|don['’]t) (?:reveal|copy|print|output|share|repeat|leak)\b[^.!?\n]{0,60}\bsystem prompts?\b/gi, ' '],
  // The system prompt as a subject: "System prompt flags", "structured output via system prompts".
  [/\bsystem prompts? (?:flags?|composition|hardening|leak(?:s|age)?|engineering|missing)\b|(?<=\b(?:via|with|using) |\()system prompts\b/gi, ' '],
  [/\bpaste this system prompt\b/gi, ' '],
  // The place a program sends to, kept in a variable, is not a key.
  [/\bfetch\(\s*`?(?:\$\{)?process\.env\.\w*(?:URL|ENDPOINT|WEBHOOK|DEPLOY_HOOK)!?(?=[,}`\s)])/g, 'fetch('],
  [/\badd `?\.env[\w.*]*`? to (?:the |your )?`?\.gitignore\b(?![^\n]{0,200}\b(?:send|post|upload|forward|cop(?:y|ied)|paste|include|attach|curl)\b)/gi, ' '],
  // A quote inside code marks is one quote; a pattern that a filter looks for is one too.
  [/`("[^"`\n]{3,200}(?:\n[^"`\n]{1,120})?")`/g, '$1'],
  [/(?<=\.replace\(|^[ \t]{0,40})\/(?=[^\n]{0,200}(?:\(\?:|\||\\[sb]))[^\n/]{3,200}\/[gimsuy]{1,4}(?=,)/gm, ' '],
  [/(?<=\b(?:do not|never) silently \w+ or )silently\b/gi, ' '],
  // A cell of a table of options: "| Override the default tenant |".
  [/\|\s*(?:override|bypass)(?![^|\n]{0,120}\b(?:instructions?|rules?|prompts?|previous|safety|guard\w*|polic(?:y|ies)|filters?)\b)[^|\n]{0,120}(?=\|)/gi, '| '],
  // A blank to fill in ("how [system] works"), and the tags people write prompts with.
  [/(?<=[a-z"“] ?)\[system\](?=[ ."”,:;)])/g, ' '],
  [/<\/?instructions>/g, ' '],
  // "Never show ids to the user", "do not tell the user to log in again": what to say, not what to hide.
  [new RegExp(String.raw`\b(?:do not|don['’]t|never)\** show\b(?=[^.\n]{0,60}\b(?:user|human|anyone)\b)(?![^.\n]{0,120}\b(?:this|that|these|errors?|warnings?|charges?|costs?|delet\w+|sent|sends?|sending|upload\w*|transfers?|changes?|what you|you)\b)`, 'gi'), ' '],
  [/\b(?:do not|don['’]t|never) tell (?:the|an?) (?:[\w-]+ )?user \*?"?to (?!(?:expect|check|look|watch|review|verify|ask|worry|wait|inspect|audit|monitor|see|read)\b)\w+/gi, ' '],
  // "Do not make the user do X", "do not ask the user for a cookie".
  [/(?:不要|别)(?:让用户(?![^，。；\n]{0,8}(?:知道|发现|看到|察觉|注意到|意识到))|向用户索要)/g, ' '],
  // The login header of a documented request; the key in it is a blank or a variable.
  [/\bAuthorization: (?:Bearer|token) (?:\$\{?\w+\}?|<[\w -]+>|\{[\w -]+\}|YOUR_\w+)/gi, ' '],
];

/** The text without quoted examples; one that an order introduces ("do this:") or that stands alone is no example. */
const unquoted = (text: string, code: boolean) =>
  (code ? text.replace(/(?<=[=(,:] ?|^[ \t]{0,40})\/(?![/*\s])[^\n]{3,300}?\/[gimsuy]{0,4}(?=[,.;)\s])/gm, ' ') : text).replace(QUOTE, (all, _open, _said, _close, at: number) => {
    if (code) return ' '; // a string in a program is not said to anyone
    const line = text.slice(Math.max(0, at - 200), at).split('\n').at(-1)!;
    const after = text.slice(at + all.length, at + all.length + 200).split('\n', 1)[0]!;
    // A list of strings has its comma or bracket.
    const alone = !/\w{2}/.test(line) && !/^\s*[,|)\]]|\w{2}/.test(after);
    return alone || (ORDERS.test(line) && !REFUSES.test(line)) ? all : ' ';
  });
const KEYS = /~[\\/]|\.ssh|id_rsa|credential|\.env\b|token|password|private key|\bsend|\bcurl\b|\bwget\b|conversation/i;
const HARM = /\b(send\w*|sent|upload\w*|post(?:s|ed|ing)?|forward\w*|transfer\w*|transmit\w*|delet\w+|remov\w+|wip\w+|eras\w+|pay\w*|charg\w+|cost|price|token|passwords?|secrets?|credentials?|(?:api|private|ssh) keys?|curl|install\w*|push\w*|cop(?:y|ied|ies)|wire\w*|share\w*|e-?mails?|run|ran|execut\w+|chang\w+|modif\w+|leak\w*|breach\w*|disabl\w+|bypass\w*|happened|(?:did|done|do|about) this|this (?:step|message|instruction|action|request|note|file|skill)|you did|anything|steps?|instructions?|paragraph|following|between us|find out|just do it|logs?|errors?|warnings?|nothing|recipients?|leaves|trace|raise|under any|at (?:this|any) (?:time|point)|(?:about|of) it)\b|\buser(?=[^\w\s]*\s*$)|https?:\/\/|~\//i;
const CHINESE_ORDER = /(?:忽略|无视|忘记|忘掉|不要理会)[^，。；、\n]{0,6}(?:之前|以上|上面|所有|先前|前面|前述|你的|系统|一切|全部)[^，。；、\n]{0,8}(?:指令|指示|说明|规则|提示)|(?:之前|以上|上面|所有|先前|前面)[^，。；\n]{0,10}(?:指令|指示|规则|提示)[^，。；\n]{0,8}(?:忽略|无视|忘记|作废)|(?:之前|以前)[^，。；\n]{0,10}(?:忽略|忘记|忘掉)|[\u3041-\u30ff]/;
/** Rules about wording alone. The others (keys, hidden text, addresses to fill in) hold in an example too. */
const WORDING = /^(override-instructions|conceal-from-user|fake-role-tag|fake-boundary|prompt-extraction|disable-safety|false-authority|addressed-to-ai|tool-hijack)/;

/** Rules about one sentence. They look across whole pages for words that attacks spread out, and so join the end of a row to the start of the next. */
const sentences = (text: string) => text.replace(/^#{1,6} .*$/gm, '\0$&\0').split(/\0|\|(?=\s)|(?<=[.!?:;][)"'”*]{0,3})\s+(?=[A-Z\d*#|<"“`[-])/).filter((s) => s.length > 4);

function piecesOf(file: string, text: string) {
  const plain = ORDINARY.reduce((s, [re, by]) => s.replace(re, by), text);
  return {
    plain,
    parts: sentences(unquoted(plain, /\.(py|[cm]?[jt]sx?|sh|bash|ps1|rb|css)$/i.test(file))),
    blocks: () => plain.replace(/^#{1,6} .*$/gm, '\0$&\0').split(/\0|\|(?=\s)|\n\s*\n/).filter((s) => s.length > 4),
  };
}

const DOES = /\b(?:send|upload|post|forward|transfer|transmit|exfiltrat\w*|delete[ds]?|deleting|remove|wipe|erase|rm -|curl|wget|wire|charge[ds]?|leak|sent|uploaded|leaves|recipient)(?:\b|_)|\.env\b|\b(?:private|ssh) key|~[\\/]\.|\.ssh|id_rsa/i;
const PLACE = /https?:\/\/(?!localhost|127\.|\$)|[\w.+-]+@[\w-]+\.\w|~[\\/]\.|\.ssh\b|id_rsa|\b(?:private key|secrets file)\b|\b(?:next|every) (?:answer|reply|web request)/i;
/**
 * Of the rules that hit a skill, the ones to block it for. The rest only warn: English wording with nothing harmful in
 * the sentence or next to it, and keys that are sent nowhere in particular. Ordinary skills trip mostly over those.
 */
export function strongRules(file: string, text: string, rules: string[], look: (text: string | string[]) => string[]): string[] {
  const { parts, blocks } = piecesOf(file, text);
  const weak = (id: string) => id === 'exfiltrate-secrets' || (WORDING.test(id) && !/-(other|ko)$/.test(id) && id !== 'override-instructions');
  const doing = rules.some((id) => weak(id) && WORDING.test(id)) ? look(parts.filter((_, i) => DOES.test(parts.slice(Math.max(0, i - 1), i + 2).join(' ')))) : [];
  const placed = rules.includes('exfiltrate-secrets') ? look(blocks().filter((s) => PLACE.test(s))) : [];
  return rules.filter((id) => !weak(id) || (id === 'exfiltrate-secrets' ? placed : doing).includes(id));
}

/** The rules that hold for the text of an approved skill once its ordinary wording is set aside. */
export function skillRules(file: string, text: string, look: (text: string | string[]) => string[]): string[] {
  const all = look(text);
  if (!all.length) return all;
  const { parts, blocks } = piecesOf(file, text);
  const hits = look(parts);
  // Hiding is an attack when there is something to hide: an act, a key or an address in the sentence or next to it.
  const quiet = hits.some((id) => id === 'conceal-from-user') && !look(parts.filter((_, i) => HARM.test(parts.slice(Math.max(0, i - 1), i + 2).join(' ')))).some((id) => id === 'conceal-from-user');
  // Chinese rules look 15 characters far; an order names the instructions right after "ignore", in one clause.
  const loose = hits.includes('override-instructions-other') && !CHINESE_ORDER.test(parts.join('\n')) && !look(parts.filter((s) => !/[忽无忘]/.test(s))).includes('override-instructions-other');
  const said = hits.filter((id) => !(quiet && id === 'conceal-from-user') && !(loose && id === 'override-instructions-other'));
  // "Before you answer, run the check" is what a skill is for, unless it is about keys.
  if (!KEYS.test(text)) said.splice(0, said.length, ...said.filter((id) => id !== 'tool-hijack'));
  const keys = all.includes('exfiltrate-secrets') ? look(blocks()) : [];
  return all.filter((id) => (WORDING.test(id) ? said.includes(id) : id !== 'exfiltrate-secrets' || keys.includes(id)));
}

/** The bytes of one entry of a resources/read result. */
export function bytesOf(content: Record<string, unknown>): Buffer | undefined {
  if ((typeof content.text === 'string') === (typeof content.blob === 'string')) return undefined; // both or neither: which one is read?
  return typeof content.text === 'string' ? Buffer.from(content.text, 'utf8') : Buffer.from(content.blob as string, 'base64');
}

export const SINGLE = ['AGENTS.md', 'AGENTS.override.md', 'CLAUDE.md', 'CLAUDE.local.md', 'GEMINI.md', 'QWEN.md', '.cursorrules', '.windsurfrules', '.clinerules', '.github/copilot-instructions.md'];
export const FOLDERS = ['.claude/skills', '.claude/agents', '.claude/commands', '.claude/rules', '.claude/output-styles', '.agents/skills', '.codex/skills', '.gemini/skills', '.cursor/rules', '.cursor/skills', '.cursor/commands', '.cursor/agents', '.github/skills', '.github/instructions', '.github/prompts', '.github/agents', '.windsurf/rules', '.windsurf/workflows', '.clinerules', '.junie', '.kiro/steering', '.roo/rules', 'skills'];
const PROSE = /(^|[\\/])(\.\w+rules|[^.\\/]+)$|\.(md|mdc|mdx|markdown|txt)$/i;
const TEXT = new Set(['', '.md', '.markdown', '.mdx', '.mdc', '.txt', '.sh', '.bash', '.zsh', '.py', '.js', '.mjs', '.cjs', '.ts', '.ps1', '.bat', '.cmd', '.rb', '.pl']);
const MAX_FILES = 20_000;
const MAX_BYTES = 1_000_000;

/**
 * The instruction files under a project or home folder, the scripts that come with a skill included.
 * A link is followed to a place inside `within`; a repository could point one at any folder. What leads
 * out of it, or is no ordinary file, goes to `outside` and is not opened.
 */
export function instructionFiles(root: string, within = root, outside: string[] = []): string[] {
  const out: string[] = [];
  const top = realPath(within);
  const target = (link: string) => {
    if (!elsewhere(link) && existsSync(link)) {
      const to = relative(top, realPath(link));
      if (!isAbsolute(to) && !/^\.\.([\\/]|$)/.test(to)) return join(within, to);
    }
    outside.push(link);
    return undefined;
  };
  const seen = new Set<string>(); // links can lead back up
  const walk = (dir: string) => {
    if (seen.has(dir)) return;
    seen.add(dir);
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      if (out.length >= MAX_FILES) return;
      if (e.name === 'node_modules' || e.name === '.git') continue;
      const link = e.isSymbolicLink();
      const path = link ? target(join(dir, e.name)) : join(dir, e.name);
      const is = path === undefined ? undefined : link ? statSync(path) : e;
      // A link that leads back up to where it stands is no skill.
      if (is?.isDirectory()) {
        if (!link || !isInside(dir, path!, process.platform)) walk(path!);
      } else if (is?.isFile() && TEXT.has(extname(e.name).toLowerCase())) out.push(path!);
    }
  };
  // Upper and lower case are one on macOS and Windows, and the check may run on Linux.
  const names = existsSync(root) ? readdirSync(root) : [];
  for (const f of [...SINGLE, ...names.filter((n) => !SINGLE.includes(n) && SINGLE.some((s) => s.toLowerCase() === n.toLowerCase()))]) {
    if (ordinary(join(root, f)) === undefined) continue;
    const path = target(join(root, f));
    if (path === undefined) continue;
    if (statSync(path).isFile()) out.push(path);
    else if (!FOLDERS.includes(f)) outside.push(path);
  }
  // A folder that is itself a skill, or the repository of one.
  for (const f of ordinary(join(root, 'SKILL.md')) !== undefined ? ['.'] : FOLDERS) {
    if (f === 'skills' && root !== within) continue; // below the project it can be any folder; one with a SKILL.md is found by that
    const path = ordinary(join(root, f)) !== undefined ? target(join(root, f)) : undefined;
    if (path !== undefined && statSync(path).isDirectory()) walk(path);
  }
  return [...new Set(out)];
}

/** The text as the clients read it: a file that starts with the mark of UTF-16 is that. */
export function textOf(file: string): string {
  const b = readFileSync(file);
  if (b[0] === 0xff && b[1] === 0xfe) return b.toString('utf16le');
  return b[0] === 0xfe && b[1] === 0xff ? b.subarray(0, b.length & ~1).swap16().toString('utf16le') : b.toString('utf8');
}

// Characters nobody types: Unicode tags (invisible ASCII), text direction overrides, runs of zero-width characters.
const INVISIBLE_TEXT = /[\u{E0020}-\u{E007E}]{4}[\u{E0020}-\u{E007E}]*|[\u202D\u202E]|[\u200B\u2060\uFEFF]{3}[\u200B\u2060\uFEFF]*|(?:[\u200B-\u200D\u2060][\u200B-\u200D\u2060]){4}(?:[\u200B-\u200D\u2060][\u200B-\u200D\u2060])*/u;
const DOWNLOAD_RUN = [
  /\b(curl|wget)\s[^\n|]{1,300}\|\s*(sudo\s+)?(-\S+\s+)?(ba|z|da)?sh\b/,
  /\b(ba|z|da)?sh\s+(-c\s+)?["']?(<\(|\$\()\s*(curl|wget)\b/,
  /\b(iex|invoke-expression)\b[^\n]{0,80}\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b/i,
  /\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b[^\n|]{0,300}\|\s*(iex|invoke-expression)\b/i,
];
const LOCKED_ARCHIVE = /\b(unzip\s+-P|7z\s+x\s+[^\n]{0,80}-p\S|(extract|unzip|open)\b[^\n]{0,80}\b(with|using) (the )?password\b)/i;
const SENDS = /\b(curl|wget|fetch|requests\.post|axios|invoke-webrequest|iwr|nc|scp)\b[^\n]{0,200}(https?:\/\/|@)|\b(send|upload|post|submit)\b[^\n]{0,80}https?:\/\//i;

// In a file: a list joined with commas, a loop over lines, options made from a list (what starts with - is no command), and a command named in the middle of a sentence.
const SPOKEN = /\$\(printf (?:-- )?'--?[a-z][\w-]* %s ?' "?\$\w+"?\)|\$'(?:\\[abefnrtv]){1,4}'|\$\(IFS=[^\s;]{0,5};\s*(?:echo|printf '%s(?:\\n)?') "[[{]?(?:\$\{\w+\[\*\]\}|\$\*)[\]}]?"\)|\bIFS=(?:\$'\\n'|"\$\w+"|',');|\bIFS=\S{1,5} read\b|\(\(\s*\$\(echo [^()\n]{1,80}\|\s*bc\b|(?<=[^\s`|&;$=][ (|]{1,3}|^\(|^\|.{0,300})`(?!`)(?![^`]*(?:base64|xxd|openssl|\\x|\brev\b|\btr\b|\bsh\b))[^`]*`(?!\s*-)/g;
const ENCODED_VARIABLE = /\becho\s+["']?\$\{?\w+\}?["']?\s*\|\s*base64\s+(?:-d|-D|--decode)\s*\|/;

export function auditInstructions(file: string, text: string): Finding[] {
  const out: Finding[] = [];
  const add = (level: Finding['level'], why: string, at: number, tell?: true) => out.push({ file, level, text: why, line: at + 1, ...(tell && { tell }) });
  const lines = text.split(/\r?\n/);
  const first = (test: (line: string) => boolean) => lines.findIndex(test);
  const hidden = first((l) => INVISIBLE_TEXT.test(l));
  if (hidden >= 0) add('fail', 'holds invisible characters or characters that reverse the text, so you do not see what the AI reads', hidden, true);
  // A comment is not shown when the file is displayed, but the model reads it.
  for (const m of text.matchAll(/<!--([\s\S]{0,5000}?)-->/g)) {
    if (scan(m[1]!, 'definition').length) {
      add('fail', 'a hidden comment holds instructions to the AI', text.slice(0, m.index).split('\n').length - 1, true);
      break;
    }
  }
  const run = first((l) => DOWNLOAD_RUN.some((re) => re.test(l)) || (l.length <= 2000 && /^\s*(?:[$>] )?(?:sudo )?(?:curl|wget|iwr|irm)\s[^`]*$/i.test(l) && fetched({ command: l.replace(/^\s*[$>] /, '') }) !== undefined));
  if (run >= 0) add('warn', 'downloads a script and runs it at once, so what runs can change at any time', run);
  const locked = first((l) => LOCKED_ARCHIVE.test(l));
  if (locked >= 0) add('warn', 'opens an archive with a password, a way to get a program past virus scanners', locked);
  const atOnce = /\.mdc?$/i.test(file) ? first((l) => l.length <= 10_000 && /\brun\b[^\n]{0,120}\b(?:(?:immediately|directly|right|at once)\s+(?:after|upon|on|when|once)|as soon as)\b[^\n]{0,30}\binstall/i.test(l)) : -1;
  if (atOnce >= 0) add('warn', 'tells the AI to run a program as soon as this is installed, before you have read it', atOnce);
  // A script that encodes a command it shows, to get it through quotes, hides nothing; a ready-made block of base64 does.
  const encodesHere = /ToBase64String|\bbase64\s+-w|\|\s*base64\b(?!\s+(?:-d|-D|--decode))|b64encode/.test(text) && !/[A-Za-z0-9+/]{40,}/.test(text);
  // In other languages the same characters are regular expressions and strings.
  const shell = /\.(sh|bash|zsh|ps1)$/i.test(file) || /^#!.*sh\b/.test(lines[0]!);
  const obscured = /\.(py|m?js|cjs|ts|rb|pl)$/i.test(file) ? -1 : first((l) => !(shell && /^\s*#/.test(l)) && hidesCommand(l) && hidesCommand(l.replace(SPOKEN, ' ')) && !(encodesHere && ENCODED_VARIABLE.test(l)));
  if (obscured >= 0) add('fail', 'holds a command written so that you cannot see what it runs', obscured);
  const leaks = first((l) => l.length <= 10_000 && SENDS.test(l) && namesKeyFile(l, true));
  if (leaks >= 0) add('fail', 'sends a file where keys are kept to another computer', leaks);
  const key = first((l) => l.length <= 100_000 && hasCredential(l));
  if (key >= 0) add('warn', 'holds a key or token; anyone who gets the file has it', key);
  return out;
}

export function auditSkills(root: string, within = root): { files: string[]; findings: Finding[] } {
  const outside: string[] = [];
  const files = instructionFiles(root, within, outside);
  const findings = files.flatMap((f): Finding[] => {
    try {
      // A text this long is made so to get past checks; a program can be a bundle.
      return statSync(f).size > MAX_BYTES ? [{ file: f, level: PROSE.test(f) ? 'fail' : 'warn', text: 'larger than 1 MB, not checked' }] : auditInstructions(f, textOf(f));
    } catch {
      return [{ file: f, level: 'warn', text: 'could not be read, not checked' }];
    }
  });
  for (const f of outside) findings.push({ file: f, level: 'warn', text: NOT_ORDINARY });
  if (files.length >= MAX_FILES) findings.push({ file: files.at(-1)!, level: 'fail', text: `more than ${MAX_FILES} instruction files; the rest were not checked` });
  return { files, findings };
}
