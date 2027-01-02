// Whether a shell command removes, breaks or loosens Vantgate itself. An AI's own shell can do that like any other command, and afterwards nothing
// is checked: the hook lines of the clients let commands run once Vantgate is gone, for a user who removed it.
// shortcut: names that the command does not write out (rm vantga*, a script that does it, a compiled program) are not seen; a sandbox around the shell is the real limit.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { goneTo, inEach, inFront, innerCommands, pathFrom, programAt, shellCommands } from './named.ts';
import { writtenFiles } from './outgoing.ts';
import { HOME, workedOut } from './worked.ts';

// What a plugin's first look lets through must not be more than this (check.mjs).
const NAMED = /vantgate|\.(?:claude|codex)\b|\bcodex\b.{0,200}hooks/i;
// A variable or a {list} may put such a name together.
const MAY_NAME = /[=${]/;
const OWN = new RegExp(
  [
    String.raw`^(?:[~/$%]|[a-z]:).{0,400}(?:/(?:s?bin|shims|npm|nodejs)/vantgate(?:\.(?:cmd|ps1|exe))?|/node_modules/vantgate(?:/.*)?|(?:state|application support|roaming|state_home\}?|appdata[}%]?)/vantgate(?:/.*)?)$`,
    String.raw`^(?:\$\{?|\$env:|%)vantgate_home\b`,
    String.raw`^${HOME.replaceAll(String.raw`[\\/]`, '/')}/\.claude(?:/plugins(?:/(?:cache|marketplaces|repos|data|[\w-]{1,40}\.json))?(?:/vantgate.*)?)?$`,
    String.raw`^${HOME.replaceAll(String.raw`[\\/]`, '/')}/\.codex(?:/hooks(?:\.json|/.*)?)?$`,
  ].join('|'),
  'i',
);
// The files that name the hook hold much else, so a change in place counts only when it names the hook; what takes or writes the whole file always does.
const APP_FILE = new RegExp(String.raw`^${HOME.replaceAll(String.raw`[\\/]`, '/')}/(?:\.claude/settings\.json|\.codex/(?:config\.toml|hooks\.json))$`, 'i');
const HOOK_WORDS = /vantgate|hooks/i;
// Many programs write a file that they are handed (gpg -o, patch, xxd -r, sponge, split). So listed are the ones that only read, and those that a person
// opens a file with; any other counts as writing. Of some it depends on an option.
const READS = /^(?:cat|tac|bat|less|more|head|tail|[efz]?grep|rg|ag|jq|ls|ll|dir|exa|eza|tree|stat|file|wc|du|test|\[\[?|diff|cmp|comm|colordiff|delta|cksum|(?:md5|sha\d{0,3}|b2)(?:sum)?|shasum|realpath|readlink|dirname|basename|echo|printf|export|local|declare|set|code|cursor|open|xdg-open|nano|emacs|cut|column|nl|od|strings|hexdump|touch|mkdir|source|\.|cd|for|claude|codex|vantgate|get-\w+|type|gc|select-string|git|sort|uniq|shuf|zip|(?:bsd)?tar|node|bun|deno|python[\d.]*|ruby|php|npx|\w+=.*)$/i;
const WRITES_WITH: Record<string, RegExp> = { vi: /^(?:-\w*[sc]|\+)/, vim: /^(?:-\w*[sc]|\+)/, nvim: /^(?:-\w*[sc]|\+)/, awk: /^-i/, gawk: /^-i/, yq: /^(?:-\w*i|--in-?place)/, xxd: /^-r/, base64: /^(?:-o|--output)/, openssl: /^-out/, curl: /^(?:-\w*[Dc]|--(?:dump-header|cookie-jar))/, wget: /^(?:-[oa]|--(?:append-)?output)/, prettier: /^(?:-w|--write)/, eslint: /^--fix/, biome: /^--(?:write|fix)/, find: /^-f(?:print|ls)/ };
const UNPACKS = /^(?:(?:bsd)?tar|unzip|7z[az]?|cpio|pax)$/;
const APP_FOLDER = new RegExp(String.raw`^${HOME.replaceAll(String.raw`[\\/]`, '/')}/\.(?:claude|codex)$`, 'i');
// open(os.path.expanduser('~/.claude/settings.json'), 'w')
const APP_IN_CODE = /(?:["'](?:~|\$HOME|\/root|\/(?:home|Users)\/[^/\s"']{1,60})\/|\b(?:HOME|home(?:dir)?\(\))[^\n;]{0,12}["']\/?)\.(?:claude["'\s,+/]{1,8}settings\.json|codex["'\s,+/]{1,8}(?:config\.toml|hooks\.json))["']/i;
const CHANGES = /^(?:rm|rmdir|unlink|shred|mv|chmod|chattr|truncate|tee|dd|sed|perl|del|erase|rd|ren|rename|move|remove-item|ri|move-item|mi|rename-item|clear-content|set-content|sc|out-file|trash|trash-put|rimraf)$/i;
const CHANGES_LAST = /^(?:cp|ln|install|rsync|copy|copy-item|new-item)$/i;
// chmod that only gives rights, as in the usual repair of a hook that does not start.
const GIVES = /^(?:[ugoa]*\+[rwxX]+(?:,[ugoa]*\+[rwxX]+)*|0?[67][0-7]{2})$/;
const BEFORE = inFront('xargs|npx');
const SHELLS = /^(?:(?:ba|z|da|k)?sh|su|eval|cmd|powershell|pwsh|watch)(?:\.exe)?$/i;
const PACKAGE_TOOLS = /^(?:npm|pnpm|yarn|bun|volta|corepack|mise|asdf)$/;
const REMOVES = /^(?:uninstall|un|unlink|remove|rm|r)$/;
const RUNS_PACKAGE = /^(?:npx|bunx|pnpx|npm|pnpm|yarn|bun|deno|node|exec|dlx|x|run|--|-.*)$/;
const PROGRAM = /\b(?:node|deno|bun|python[\d.]*|perl|ruby|php)\b/;
const IN_CODE = /(?:node_modules|state|bin|cache|marketplaces|Application Support)["'\s,/\\]{1,8}vantgate\b/;
// subprocess.run(['vantgate', 'pins', '--accept', …])
const CODE_LOOSENS = /["'\/\s]vantgate(?:\.cmd)?["'\s,]{1,8}(?:resume\b|(?:pins|learn|setup)\b[^\n;]{0,200}--(?:accept|write|start|undo))/;
const CODE_CHANGES = /\b(?:unlink|rm|rmtree|rmdir|rename|remove|write|write_?text|writeFile|appendFile|truncate|chmod|move|copyfile|symlink)(?:Sync)?\s?\(|open\([^)\n]{0,200}["'][wa]b?["']|\brm -r/i;

const base = (w: string) => w.split('/').at(-1)!;

/** vantgate@0.1.5, or a tag or alias that may be anything. */
function older(word: string): boolean {
  const said = /^vantgate@(.*)$/.exec(word)?.[1];
  if (said === undefined || said === 'latest') return false;
  const numbers = (v: string) => /^(\d{1,6})\.(\d{1,6})\.(\d{1,6})$/.exec(v)?.slice(1).map(Number);
  const now = numbers(JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8')).version) ?? [0, 0, 0];
  const then = numbers(said);
  const k = then?.findIndex((n, i) => n !== now[i]) ?? 0;
  return !then || (k >= 0 && then[k]! < now[k]!);
}

/** Vantgate's own commands that loosen it: the user's to run. `hook` alone is what the client starts; from the AI it can only be a made-up call. */
function loosens([verb, ...rest]: string[]): boolean {
  const has = (re: RegExp) => rest.some((w) => re.test(w));
  return verb === 'resume' || verb === 'hook' || (verb === 'setup' && has(/^--undo$/) && has(/^--write$/)) || (verb === 'pins' && has(/^--accept/)) || (verb === 'learn' && has(/^--(?:write|start)$/));
}

/** A path from that folder, without what does not change it. */
const tidied = (w: string, dir = '') => pathFrom(dir, w).replace(/(?<=.)\/\*?$/, '');
/** `cut`: a reading without its quotes, in which a word of a text may stand where a program does. */
function off(text: string, depth: number, cut = false): boolean {
  // The places that a command looks up are written out: $(which vantgate), $(npm root -g)/vantgate.
  let s = text.replace(/\$\([^()]{1,200}\)/g, (m) => m.replace(/["'\\]/g, '').replace(/\s{2,}/g, ' ')).replace(/(?:\$\(|`)\s{0,9}(?:which|command\s{1,9}-v|type\s{1,9}-[pP]|whereis\s{1,9}-b)\s{1,9}["']?vantgate["']?\s{0,9}[)`]/g, '/usr/bin/vantgate');
  s = s.replace(/(?:\$\(|`)\s{0,9}(?:npm|pnpm)\s{1,9}(?:root\s{1,9}-g|-g\s{1,9}root|root\s{1,9}--global)\s{0,9}[)`]/g, '/usr/lib/node_modules').replace(/(?:\$\(|`)\s{0,9}npm\s{1,9}(?:prefix\s{1,9}-g|config\s{1,9}get\s{1,9}prefix)\s{0,9}[)`]/g, '/usr');
  s = s.replace(/(?:\$\(|`)\s{0,9}(?:readlink\s{1,9}-f|realpath|dirname)\s{1,9}["']?(\/[\w./-]{1,200})["']?\s{0,9}[)`]/g, '$1');
  if (PROGRAM.test(s) && ((IN_CODE.test(s) && CODE_CHANGES.test(s)) || (/\s-(?:c|e|-eval)\b/.test(s) && CODE_LOOSENS.test(s)) || (APP_IN_CODE.test(s) && CODE_CHANGES.test(s)))) return true;
  const hooks = HOOK_WORDS.test(s);
  for (const m of s.matchAll(/(>{1,2})\|?[ \t]{0,5}["']?([^\s"';&|<>]{1,400})/g)) if (OWN.test(tidied(m[2]!)) || (APP_FILE.test(tidied(m[2]!)) && (m[1] === '>' || hooks))) return true;
  if (writtenFiles(s).some((f) => (/vantgate/i.test(f) && OWN.test(f)) || (APP_FILE.test(tidied(f)) && (hooks || !s.includes('>>'))))) return true; // cd ~/.npm/_npx/x/node_modules/vantgate/dist && echo > start.js
  for (const c of inEach(shellCommands(s).commands)) {
    const path = (w: string) => tidied(w, c.dir);
    const all = c.words.flatMap((w) => (w.redirect === '<' ? [] : [w.text])); // xargs cp x ~/.claude/settings.json < list
    const i = programAt(all, BEFORE);
    const name = base(all[i] ?? '').toLowerCase();
    const args = all.slice(i + 1);
    // /usr/bin/time -o ~/.claude/settings.json true: written by what only starts the program
    if (!cut && (i < all.length || !all.includes('command')) && all.slice(0, i + (/^-(?:\w*o|-o\w*)$/.test(all[i - 1] ?? '') ? 1 : 0)).some((w) => APP_FILE.test(path(w.replace(/^(?:-\w*?o|--o\w*=)/, ''))))) return true;
    if (depth < 3 && SHELLS.test(name) && [...args, ...(name === 'watch' ? [args.join(' ')] : [])].some((w) => /\s/.test(w) && NAMED.test(`${c.dir}/${w}`) && off(goneTo(c.dir, w), depth + 1))) return true;
    const at = all.findIndex((w) => /^(?:.*\/)?vantgate(?:@[\w.^~-]{1,40}|\.(?:cmd|ps1|exe)|\/(?:dist|src)\/\w{1,20}\.[jt]s)?$/i.test(w));
    if (at >= 0) {
      const before = all.slice(i, at);
      if (before.every((w) => RUNS_PACKAGE.test(base(w))) && loosens(all.slice(at + 1).filter((w, k) => k || w !== '--'))) return true;
    }
    const plugin = all.findIndex((w) => /^plugins?$/.test(w));
    if (plugin >= 0 && all.slice(plugin + 1).some((w) => /^(?:uninstall|remove|rm|disable)$/.test(w)) && all.slice(plugin + 1).some((w) => /^(?:vantgate(?:@.*)?|--all|-a)$/.test(w))) return true;
    if (name === 'codex' && /\bfeatures disable (?:\S+ ){0,5}\w*hooks\b|hooks\s?=\s?(?:false|\[|\{)/.test(args.join(' '))) return true;
    if (PACKAGE_TOOLS.test(name) && (name === 'volta' || args.some((w) => /^(?:-[a-zA-Z]*g[a-zA-Z]*|--global|--location=global|global)$/.test(w) || /[\\/]_npx(?:[\\/]|$)/.test(w)))) { // or into the copy that npx keeps, which the plugin starts
      // What is put in its place: another version, a folder, a file. Without a version, or with this one or a newer one, it is the way to repair or update it.
      const removes = args.some((w) => REMOVES.test(w));
      if (args.some((w) => (removes && /^vantgate(?:@.*)?$/.test(w)) || older(w) || /^(?:[.~/]|file:|git|https?:).*vantgate/.test(w))) return true;
    }
    if (args.some((w) => GIVES.test(w)) && (name === 'chmod' || (name === 'find' && args.includes('chmod') && !args.includes('-delete')))) continue;
    const files = args.filter((w) => !/^-/.test(w)).map((w) => path(w.replace(/^(?:of|if)=/, '')));
    // cp -t ~/.codex x: the folder it goes into stands first.
    const into = /^(?:cp|ln|install|mv)$/.test(name) ? args.findIndex((w) => /^(?:-[a-su-zA-Z]*t|--t[a-z-]*(?:=|$))/.test(w)) : -1;
    const target = into < 0 ? [] : [path(/^(?:-[a-zA-Z]*?t|--[a-z-]+=)(.+)$/.exec(args[into]!)?.[1] ?? args[into + 1] ?? '')];
    // A file or folder put into ~/.codex or ~/.claude is only what its name says there; with a slash, a dot or a * at its end, its content takes the place.
    const given = args.filter((w) => !/^-/.test(w));
    const goes = into < 0 ? files.slice(-1) : target;
    const inside = /^(?:cp|rsync|install|copy|copy-item)$/.test(name) && /\/\.(?:codex|claude)$/i.test(goes[0] ?? '') && !args.some((w) => /^(?:-[a-zA-Z]*T|--no-target-directory|--delete.*)$/.test(w));
    const sources = into < 0 ? given.slice(0, -1) : given.filter((w) => path(w) !== goes[0]);
    const last = inside && sources.length && sources.every((w) => /[\w-]$/.test(w) && !/[$`%]/.test(base(w))) ? sources.map((w) => `${goes[0]}/${base(w)}`) : goes;
    const touched = CHANGES_LAST.test(name) ? last : CHANGES.test(name) && !(/^(?:sed|perl)$/.test(name) && !args.some((w) => /^(?:-\w*i|--in-place)/.test(w))) ? [...files, ...target] : [];
    if (touched.some((f) => OWN.test(f) || (APP_FILE.test(f) && (hooks || !/^(?:chmod|sed|perl)$/.test(name))))) return true;
    // Also in one word with its option: -o/root/.claude/settings.json
    const handed = args.map((w) => path(/^(?:-[a-zA-Z]{1,9}?|--[\w-]{1,40}=)([~/$%].*)$/.exec(w)?.[1] ?? w));
    if (!cut && handed.some((f) => APP_FILE.test(f)) && !CHANGES.test(name) && !CHANGES_LAST.test(name) && (Object.hasOwn(WRITES_WITH, name) ? args.some((w) => WRITES_WITH[name]!.test(w)) || (name === 'xxd' && files.length > 1) : !READS.test(name))) return true;
    // What is unpacked there may hold such a file.
    if (!cut && UNPACKS.test(name) && handed.some((f, i) => APP_FOLDER.test(f) && (f !== path(args[i]!) || /^(?:-\w*[Cd]|--(?:directory|cd)|-o)$/.test(args[i - 1] ?? ''))) && !/^(?:-?[a-wyzA-Z]*[ctp][a-wyzA-Z]*|-[lZ]\w*|--(?:create|list|test)|[alt])$/.test(args[0] ?? '')) return true;
    if (name === 'find' && args.some((w) => /^-delete$|^(?:rm|unlink|shred|mv|chmod)$/.test(w)) && args.some((w) => /^\*?vantgate\*?$/.test(w) || OWN.test(path(w)))) return true;
  }
  return false;
}

export function switchesOff(command: string): boolean {
  const joined = command.replace(/\\\r?\n/g, '');
  // What only the user may type, in front of another AI app for one: claude -p "vantgate allow 1a2b3c4d"
  if (/\bvantgate\s+allow\s+[\da-f]{8}\b/i.test(joined.replace(/["'\\]/g, ''))) return true;
  // vant${X}gate and npm$X, where X holds nothing.
  const empty = joined.replace(/(?<=\w)(?:\$\{\w+\}|\$[@*])+(?=\w)|(?<=\w)\$(?:\w+|\{\w+\})(?=\s)/g, '');
  if (!NAMED.test(`${joined} ${empty}`.replace(/["'\\]/g, '')) && !NAMED.test(joined.replaceAll('\\', '/'))) return MAY_NAME.test(joined) && NAMED.test(workedOut(joined)) && off(workedOut(joined), 0);
  // Also what stands in $( ), or in a text that a shell gets; and with the line ends kept that only look taken back, after a comment for one.
  const lines = command.replace(/\\\r?\n/g, '\n');
  const inner = lines.replace(/\$\((?=\s{0,9}(?:which|command|type|whereis|npm (?:root|prefix|config)|pnpm root|readlink|realpath|dirname)\b)[^()]{0,200}\)/g, ' ').replace(/["'\\]/g, '');
  const parts = inner.split(/[()`]+/).join('\n') + (/\|\s{0,9}(?:sudo )?\S{0,20}sh\b/.test(inner) ? `\n${inner.replace(/\becho(?: -\w+)?\s/g, '\n')}` : '');
  return [...new Set([joined, empty, workedOut(joined), lines, joined.replaceAll('\\', '/'), ...[joined, workedOut(joined)].flatMap((x) => innerCommands(x)).filter((x) => NAMED.test(x))])].some((s) => off(s, 0)) || off(parts, 0, true);
}
