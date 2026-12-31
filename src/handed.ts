/**
 * Commands that one program hands to another: flock l rm -rf ~, trap '...' EXIT, script -qc '...', python3 -c "subprocess.run(...)", echo '...' | sh.
 * Read only for what nobody types by accident (a whole home folder, main overwritten, a download run unseen), for here a text is easily taken for a command.
 * A program that only looks at its words (grep, git commit -m, a test runner) hands nothing on: only the ones below do.
 */
import { type Command, given, innerCommands, programAt, shellCommands } from './named.ts';

const nameOf = (w = '') => w.slice(-300).replace(/^.*[\\/]/s, '').replace(/\.exe$/i, '');
const SHELL = /^(?:ba|z|k|da|a|mk)?sh$/;
const CODE = /^(?:python[\d.]*|pypy3?|node(?:js)?|bun|deno|perl|ruby|php[\d.]*|lua[\d.]*|osascript|tclsh|tsx|ts-node)$/;
const AWK = /^[gmn]?awk$/;
const SAYS = /^(?:echo|printf|print|yes)$/;
/** Programs that run the words they get, or a word of several as a command line. */
const HANDS = /^(?:trap|flock|script|su|runuser|sg|watch|parallel|xargs|split|g?make|sed|gsed|n?vim?|ex|ed|expect|gdb|lldb|sqlite3|psql|mysql|mariadb|emacs|cmake|g?tar|rsync|ssh|scp|sftp|man|find|entr|hyperfine|nodemon|concurrently|tmux|screen|at|batch|systemd-run|unshare|nsenter|chroot|setpriv|strace|ltrace|valgrind|caffeinate|xvfb-run|dbus-run-session|faketime|torsocks|torify|proxychains4?|sort|less|unbuffer|chronic|chrt|taskset|numactl|setarch|start-stop-daemon|osascript)$/;
/** These start the program that comes after them, and take a command line only with -c. */
const STARTERS = /^(?:direnv|mise|uv|poetry|pipenv|bundle|nix|nix-shell|npx|npm|pnpm|yarn|bunx)$/;
const GIT_HANDS = /^(?:rebase|submodule|bisect|filter-branch|difftool|mergetool|grep)$/;
const SETTING = /^(?:export\s+)?(?:GIT_(?:EDITOR|SEQUENCE_EDITOR|PAGER|SSH_COMMAND|ASKPASS|CONFIG_VALUE_\d+)|EDITOR|VISUAL|PAGER|MANPAGER|LESSOPEN|PROMPT_COMMAND)=(.*\s.*)$/is;
const GIT_KEY = /^(?:core\.(?:pager|editor|sshCommand|askPass)|sequence\.editor|pager\.[\w-]{1,40})$/i;
/** A word that may start a command of the kinds that are looked for. */
const STARTS = /^(?:\S*\/)?(?:rm|rmdir|find|git|curl|wget|nc|ncat|socat|(?:ba|z|k|da)?sh|env|sudo|eval|python[\d.]*|node|perl|ruby|php)$/;
const CALLS = /\b(?:system|popen|passthru|shell_exec|proc_open|pcntl_exec|exec\w*|spawn\w*|check_(?:call|output)|child_process|pty|do shell script)\b|subprocess|\bfrom\s+os\s+import\b|\bDeno\.Command\b|\bBun\b|\bqx\b|%x|`|\|\s*["']/;
const LETTER = String.raw`\\(?:0?1[0-7]{2}|x[4-7][\da-f]|u00[4-7][\da-f])`;
const SPELLED = new RegExp(LETTER, 'i');
/** printf '\162\155' is rm. */
export const spelled = (s: string) => s.replace(/\\(?:x([\da-f]{1,2})|u([\da-f]{4})|0?([0-3]?[0-7]{1,2}))/gi, (_, x: string, u: string, o: string) => String.fromCharCode(o ? parseInt(o, 8) : parseInt(x ?? u, 16)));

/** The texts in a program's code, each as the line it would be: 'a', "a" + "b", ['rm', '-rf'], qx(...), %x(...). */
function texts(code: string, depth = 0): string[] {
  const s = code.slice(0, 20_000).replace(/(["'])\s{0,9}\+\s{0,9}["']/g, '').replace(/(["'])\s{0,9},\s{0,9}(?:\{\s{0,9}args:\s{0,9})?\[?\s{0,9}(["'])/g, ' ');
  const all = [...s.matchAll(/"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|`((?:[^`\\]|\\.)*)`|\b(?:qx|qq|qw|q)\s{0,3}[({[]([^)}\]]*)|%[xw][({[]([^)}\]]*)/g)].map((m) => m.slice(1).find((x) => x !== undefined)!.replace(/\\(["'`])/g, '$1'));
  // 'sh', '-c', 'rm -rf x' became one line above.
  return all.flatMap((t) => (/\s/.test(t) ? [t.replace(/\|\s*$/, ''), t.replace(/^(?:\S*\/)?(?:(?:ba|z|k|da)?sh )+-\w*c /, ''), ...(depth < 2 && /["'`]/.test(t) && CALLS.test(t) ? texts(t, depth + 1) : [])] : []));
}

/** Whether this program runs what it reads: sh, sh -s, python3 -, xargs, awk '{system($0)}'. Not one that is given a file. */
function runsInput(c: Command): 'line' | 'code' | 'rest' | undefined {
  const words = c.words.map((w) => w.text);
  const [name, ...args] = words.slice(programAt(words));
  const n = nameOf(name);
  if (n === 'xargs') return 'rest';
  if (AWK.test(n)) return /\bsystem\b|getline|\|\s*"/.test(args.join(' ')) ? 'line' : undefined;
  if (n === 'at' || n === 'batch' || n === 'parallel') return 'line';
  if (n === '.' || n === 'source') return /^(?:\/dev\/(?:stdin|fd\/\d+)|\/proc\/self\/fd\/\d+)?$/.test(args[0] ?? '') ? 'line' : undefined;
  const file = args.find((a, i) => !/^[-+]/.test(a) && !/^-\w*[oO]$/.test(args[i - 1] ?? ''));
  if (file !== undefined && file !== '/dev/stdin' && !args.includes('-s')) return undefined;
  return SHELL.test(n) ? 'line' : CODE.test(n) && !args.some((a) => /^-\w*[cer]$|^--(?:eval|print|version|help)/.test(a)) ? 'code' : undefined;
}

function once(s: string): string[] {
  const { commands } = shellCommands(s);
  const out = inTexts(s);
  // Functions that run what they are given: run() { "$@"; }
  const passOn = new Set([...s.matchAll(/(?<=^|[\s;&|])([\w-]{1,60})\s{0,5}(?:\(\)\s{0,5})?\{[^}]{0,500}?\$[@*]/g)].map((m) => m[1]!));
  const line = (t: string | undefined) => void (t && /\s/.test(t) && out.push(t));
  const source = (c: Command, from: number, to = c.words.length) => s.slice(c.words[from]!.start, c.words[to - 1]!.end);
  /** The words from each one that may start a command. shortcut: the first twenty. */
  const tails = (c: Command, from: number) => {
    let n = 0;
    for (let i = from; i < c.words.length - 1 && n < 20; i++) if (STARTS.test(c.words[i]!.text)) n++, out.push(source(c, i).replace(/\s*(?:\\;|';'|\{\} \+)$/, ''));
  };
  /** The files that a command runs, each with the last one that does: sh t.sh, . t.sh, ./t.sh. shortcut: by the same name as where it was written, not through a variable or a cd. */
  const plain = (file: string) => file.replace(/^(?:\.\/)+/, '');
  const runs = new Map<string, number>();
  const written: string[] = []; // after the others, for handedOn reads the first 2000 of all
  if (/>/.test(s)) for (const [k, c] of commands.entries()) {
    const own = c.words.filter((w) => !w.redirect || w.redirect === '<').map((w) => w.text);
    const [first = '', ...rest] = own.slice(programAt(own));
    for (const f of SHELL.test(nameOf(first)) || /^(?:\.|source)$/.test(first) ? [rest.find((w) => !/^[-+]/.test(w)) ?? ''] : [first]) runs.set(plain(f), k);
  }
  for (const [k, c] of commands.entries()) {
    const words = c.words.map((w) => w.text);
    const at = programAt(words);
    const args = words.slice(at + 1);
    const name = nameOf(words[at]);
    for (const w of words) line(SETTING.exec(w)?.[1]?.replace(/^\|/, ''));
    if (/^env$/.test(nameOf(words[0])) || name === 'env') for (const [i, w] of words.entries()) line(/^(?:-\w*S|--split-string)$/.test(w) ? words[i + 1] : /^(?:-\w*S|--split-string=)(.*)$/s.exec(w)?.[1]);
    if (SAYS.test(name)) {
      const said = args.filter((a) => a !== '-e' && a !== '-n').join(' ');
      if (SPELLED.test(said)) line(spelled(said).replace(/\\n/g, '\n'));
      // The next ones of the pipeline, or what stands before <( and <<<.
      for (let j = k + 1; j < commands.length && commands[j]!.piped && j < k + 20; j++) {
        const how = runsInput(commands[j]!);
        if (!how) continue;
        const to = commands[j]!.words.map((w) => w.text);
        const text = said.replace(/^(?:%[sb](?:\\n)?|--)\s+/, '').replace(/\\n/g, '\n');
        if (how === 'code') texts(text).forEach(line);
        else line(text), how === 'rest' && line(`${((own) => own.slice(own.findIndex((w) => /^[a-z/.]/i.test(w))).join(' '))(to.slice(programAt(to) + 1))} ${text}`);
      }
      // echo '...' > t.sh; sh t.sh
      if (c.words.some((w) => /^>/.test(w.redirect ?? '') && (runs.get(plain(w.text)) ?? -1) > k)) written.push(given(c).slice(at + 1).filter((a) => a !== '-e' && a !== '-n').join(' ').replace(/^(?:%[sb](?:\\n)?|--)\s+/, '').replace(/\\n/g, '\n'));
      if (/(?:^|[\s;|&(])(?:(?:ba|z|k|da)?sh(?:\s+-\w+)*|\.|source)\s+(?:\/dev\/stdin\s+)?(?:<\(|<<<\s*["']?\$\()\s*$/.test(s.slice(Math.max(0, c.words[0]!.start - 60), c.words[0]!.start))) line(said.replace(/^%[sb](?:\\n)?\s+/, ''));
    } else if (name === 'git') {
      for (const [i, w] of args.entries()) if (GIT_KEY.test(w)) line(args[i + 1]);
      let v = 0;
      while (args[v]?.startsWith('-')) v += /^-[cC]$/.test(args[v]!) ? 2 : 1;
      if (args[v] === 'grep') for (const w of args) line(/^(?:-\w*O|--open-files-in-pager=)(.*)$/s.exec(w)?.[1]);
      else if (GIT_HANDS.test(args[v] ?? '')) args.slice(v + 1).forEach((w) => line(w.replace(/^--[\w-]+=/, ''))), tails(c, at + v + 2);
      // git config alias.x '!...'; git -C . x
      for (const [i, w] of args.entries()) {
        const alias = /^alias\.([\w-]{1,60})$/i.exec(w)?.[1];
        const to = alias && args[i + 1];
        if (to && commands.slice(k + 1).some((d) => nameOf(d.words[0]!.text) === 'git' && d.words.some((x) => x.text === alias))) line(to.startsWith('!') ? to.slice(1) : `git ${to}`);
      }
    } else if (CODE.test(name) || AWK.test(name)) {
      if (AWK.test(name) ? /\bsystem\b|getline|\|\s*"/.test(args.join(' ')) : true)
        for (const [i, w] of args.entries()) {
          if (AWK.test(name) && args[i - 1] === '-v') line(w.replace(/^\w+=/, ''));
          else if (/\s|\(/.test(w) && (AWK.test(name) || CALLS.test(w.replace(/\braw`|\/[a-z]{0,8}\.exec\(/g, ' ')))) texts(w).forEach(line);
        }
    } else if (name === 'set' && args[0] === '--') {
      if (/["']?\$[@*]/.test(s.slice(c.words.at(-1)!.end)) && args.length > 1) out.push(source(c, at + 2));
    } else if (name === 'alias') {
      for (const w of args) {
        const m = /^([\w-]{1,60})=(.*)$/s.exec(w);
        if (m && commands.slice(k + 1).some((d) => d.words[0]!.text === m[1])) line(m[2]);
      }
    } else if (SHELL.test(name)) {
      if (args.some((w) => /^-\w*c\w*$/.test(w)) || /<<<\s*$/.test(s.slice(0, c.words.at(-1)!.start).slice(-9))) args.forEach(line);
    } else if (name === '.' || name === 'source') {
      if (args[0] === '/dev/stdin') line(args.at(-1));
    } else if (STARTERS.test(name)) {
      for (const [i, w] of args.entries()) if (/^(?:-c|--call|--run|--command)$/.test(args[i - 1] ?? '')) line(w);
      // npx concurrently "npm start" "...", npx tsx -e '...'
      const own = args.findIndex((w) => !w.startsWith('-'));
      if (own >= 0 && own < args.length - 1 && (HANDS.test(nameOf(args[own])) || CODE.test(nameOf(args[own])))) out.push(source(c, at + 1 + own));
      tails(c, at + 1);
    } else if (HANDS.test(name)) {
      // Of an option its value (--filter=, exec=, ProxyCommand=), and what an editor or debugger writes before a command (!, :!, .shell, 1e).
      if (name !== 'find') for (const w of args) if (/\s/.test(w)) line(w.replace(/^(?:--?[\w-]+=|-oProxyCommand=)/, '').replace(/^(?:exec=|ProxyCommand[=\s]\s*|[+:\\]?!|\(shell-command\s"?|\.(?:shell|system)\s|(?:shell|spawn|exec|system)\s|\d*[a-z]?\{?e\s|[\w.-]+:;)/i, '').replace(/^s(\W).*?\1(.*)\1\w*e\w*$/s, '$2').replace(/\n\}$/, ''));
      tails(c, at + 1);
    } else if (args.length > 1 && passOn.has(name)) tails(c, at + 1);
  }
  written.forEach(line);
  return out;
}

/** What the shell runs in the middle of a text: "$(...)", `...`. Not in '...' and not in a document (<<EOF). */
function inTexts(s: string): string[] {
  const out: string[] = [];
  if (!/`|\$\(/.test(s)) return out;
  let documents = 0; // shortcut: the first 200, as in withoutTexts
  /** The end of what the shell leaves alone: '...' and the lines under <<EOF. */
  const past = (i: number): number => {
    if (s[i] === "'") return s.indexOf("'", i + 1) < 0 ? s.length : s.indexOf("'", i + 1);
    if (s.startsWith('<<<', i)) return i + 2;
    const tag = /^<<-?[ \t]{0,5}["'\\]?([\w.-]{1,60})/.exec(s.slice(i, i + 80))?.[1];
    if (!tag || documents++ > 200) return i;
    const last = new RegExp(String.raw`\n[ \t]*${tag.replaceAll('.', '\\.')}[ \t]*(?=\n|$|\))`, 'g');
    last.lastIndex = i;
    return last.exec(s) ? last.lastIndex - 1 : i;
  };
  /** Where the $( that begins before `i` ends. */
  const closes = (i: number, depth = 0): number => {
    let quoted = false;
    for (let open = 1; i < s.length; i++) {
      const c = s[i];
      if (c === '\\') i++;
      else if (c === '"') quoted = !quoted;
      else if (quoted) {
        if (c === '$' && s[i + 1] === '(' && depth < 20) i = closes(i + 2, depth + 1);
      } else if (c === "'" || c === '<') i = past(i);
      else if (c === '(') open++;
      else if (c === ')' && !--open) return i;
    }
    return i;
  };
  let quoted = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '\\') i++;
    else if (c === '"') quoted = !quoted;
    else if (c === '#' && !quoted && /^\s?$/.test(s[i - 1] ?? '')) i = s.indexOf('\n', i) < 0 ? s.length : s.indexOf('\n', i);
    else if (c === '`') {
      const from = ++i;
      while (i < s.length && s[i] !== '`') i += s[i] === '\\' ? 2 : 1;
      out.push(s.slice(from, i).replace(/\\([`$\\])/g, '$1'));
    } else if (quoted && c === '$' && s[i + 1] === '(') {
      const from = i + 2;
      i = closes(from);
      out.push(s.slice(from, i));
    } else if (!quoted && (c === "'" || c === '<')) i = past(i);
  }
  return out;
}

// printf 'a\nrm b': the n is no letter of the name.
const WORTH = /(?:\b|\\[nrt])(?:rm|rmdir|push|find|curl|wget|nc|ncat|socat|reset|checkout|restore|clean|stash|switch)\b/;
/** Everything handed on, also inside what is handed on. `any`: also what holds no word of a grave command. Each text once: of git submodule foreach git submodule foreach ... every end is one. */
export function handedOn(command: string, any = false): string[] {
  const all = new Set<string>(); // what one program hands to another
  const inner = new Set<string>(); // what it gives to a shell
  // shortcut: some 3 million letters are read, which takes about a second; only a command made for it hands on more.
  let left = 3_000_000;
  let now = [command];
  for (let depth = 0; depth < 5 && now.length; depth++) {
    const next: string[] = [];
    for (const s of now) {
      if (!(any || WORTH.test(s) || SPELLED.test(s)) || (depth && (left -= s.length) < 0)) continue;
      for (const x of once(s).slice(0, 2000)) if (x.length < s.length && !all.has(x)) all.add(x), next.push(x);
    }
    for (const x of next) for (const y of left > 0 ? innerCommands(x) : []) inner.add(y);
    now = next;
  }
  return [...new Set([...all, ...inner])];
}

const NAMED = String.raw`(?:^|[\s;|&(])(?:printf|echo)\s[^\n|]{0,2000}?${LETTER}[^\n|]{0,2000}`;
const RUN_IT = String.raw`\|\s{0,9}(?:sudo\s+|env\s+)?(?:\/\S{0,40}\/)?(?:ba|z|k|da)?sh(?:\s{1,5}-\w{1,9}){0,5}\s{0,9}(?:$|[;&|\n)"'])`;
const SPELLED_RUN = [new RegExp(NAMED + String.raw`(?:\|\s{0,9}(?:cat|tee|tr|sed|head|tail)\b[^\n|]{0,200}){0,3}` + RUN_IT, 'i'), new RegExp(String.raw`(?:^|[\s;|&(])(?:(?:ba|z|k|da)?sh(?:\s{1,5}-\w{1,9}){0,5}|\.|source)\s{1,5}(?:<\(|<<<\s{0,5}["']?\$\()\s{0,5}(?:printf|echo)\s[^\n)]{0,2000}?${LETTER}`, 'i')];
const TURNS = /^(?:rev|tr|sed|cut|awk|xxd|base32|basenc|perl|tac)$/;
/** Without what a shell takes as it stands: \$, '...' outside of "...", and $'...'. */
const literal = (s: string) => s.replace(/\\[^]|\$'(?:[^'\\]|\\[^])*'|'[^']*'|"(?:[^"\\]|\\[^])*"/g, (m) => (m.startsWith('"') ? m.replace(/\\[^]/g, '') : ''));
/** A command spelled in numbers, or a written-out text that another program turns into the command, given to a shell: echo '~ fr- mr' | rev | sh. */
export function turnedInto(s: string): boolean {
  if (SPELLED.test(s) && SPELLED_RUN.some((re) => re.test(s))) return true;
  if (!/\|/.test(s) || !/\b(?:rev|tr|sed|cut|awk|xxd|base32|basenc|perl|tac)\b/.test(s)) return false;
  let from = false;
  let turned = false;
  for (const c of shellCommands(s).commands) {
    const words = c.words.map((w) => w.text);
    const own = words.slice(programAt(words));
    const name = nameOf(own[0]);
    if (!c.piped) (turned = false), (from = SAYS.test(name) && own.length > 1 && !/[$`]/.test(literal(s.slice(c.words[0]!.start, c.words.at(-1)!.end))));
    else if (from && TURNS.test(name)) turned = true;
    else if (from && turned && SHELL.test(name) && runsInput(c)) return true;
  }
  return false;
}
