/** A shell that takes its orders from another computer (a reverse shell), in the ways people write one. */
import { programAt, shellCommands } from './named.ts';

const SH = String.raw`(?:\/\S{0,40}\/|env\s+|busybox\s+)?(?:(?:ba|z|k|da|a)?sh|\$\{?(?:SHELL|BASH|0)\}?|python[\d.]*|perl|ruby|node)`;
const OPTIONS = String.raw`(?:\s{1,5}-\w{1,9}){0,5}`;
const BEFORE = String.raw`(?:^|[\s;|&(!"'])`;
const NC = String.raw`(?:nc|ncat|netcat|nc64|nc\.\w{1,20})(?:\.exe)?`;
const LINE = String.raw`(?:\/\S{0,40}\/)?(?:${NC}|telnet|openssl\s+s_client|socat)`;
const re = (s: string, flags = '') => new RegExp(s, flags);

const NC_RUNS = re(String.raw`(?:^|[\s;|&(\/"'])${NC}["']?\s(?:[^\n;|]{0,200}?\s)?(?:-[a-z]{0,9}e\s{0,5}|--(?:sh-|lua-)?exec[\s=]{1,5})["']?(?=([\w.\/~$\\-]{1,100}))`);
const LISTENS = re(String.raw`${NC}(?=\s)[^\n;|]{0,200}?(?:\s-[a-z]{0,9}l|\s--listen)`);
const IS_SHELL = /(?:^|\/)(?:(?:ba|z|k|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|python[\d.]*)$/i;
const ON_CONNECTION = re(String.raw`${BEFORE}${SH}${OPTIONS}\s{0,5}\d{0,3}(?:<>|>&|&>|<|>)\s{0,5}["']?\/dev\/(?:tcp|udp)\/([\w.:$\{\}-]{1,100}\/[\w$\{\}]{1,40})`);
const OPENED = /\bexec\s{1,5}(?:(\d{1,3})|\{(\w{1,40})\})?\s{0,3}(?:<>|<)\s{0,5}\/dev\/(?:tcp|udp)\/([\w.:${}-]{1,100}\/[\w${}]{1,40})/g;
const FIFO = /\b(?:mkfifo\s{1,5}(?:-m\s{0,3}\d{1,4}\s{1,5})?|mknod\s{1,5})([\w.\/~$-]{1,200})/;
const FIFO_RUNS = re(String.raw`(?:^|[\s;|&(])${SH}${OPTIONS}\s{0,5}(?:\d?[<>]|\||&|$|;|\n)`);
const SOCAT = /\bsocat\s([^\n;|]{0,1000})/i;
const SOCAT_RUNS = /\b(exec|system|shell):["']{0,2}([^\s,"']{0,200})/gi;
const SOCAT_CALLS = /\b(?:tcp[46]?|udp[46]?|openssl|ssl|sctp[46]?)(?:-connect)?:(?!(?:localhost|127\.|\[::1\]))/i;

/** `v` is read from the other side and then run: read v <&5; eval "$v", while read v <&5; do $v; done. */
function runsWhatItReads(s: string, from: RegExp): boolean {
  for (const m of [...s.matchAll(/\bread(?:\s{1,5}-\w{1,5}){0,5}\s{1,5}(\w{1,60})([^\n;]{0,100})/g)].slice(0, 50)) {
    if (!from.test(m[2]!) && !from.test(s.slice(m.index).split(/\bdone\b/)[1]?.slice(0, 60) ?? '')) continue;
    if (re(String.raw`(?:[;&|({\n]|\bdo\b|\bthen\b)\s{0,20}["']?\$\{?${m[1]}\b|(?:\beval|\s-\w{0,5}c)\s{1,5}["']{0,3}\$\{?${m[1]}\b`).test(s)) return true;
  }
  return false;
}

const CONNECTS = /\bsocket\.(?:socket|create_connection|tcp)\b|\bPF_INET\b|IO::Socket|\bTCPSocket\b|\bf?sockopen\b|stream_socket_client|require\(\s{0,3}["'`](?:node:)?net["'`]\s{0,3}\)|from\s+["'](?:node:)?net["']|\/inet\/(?:tcp|udp)\/|Sockets\.TCPClient|\bztcp\b/i;
const RUNS = /\bpty\b|\bdup2\b|subprocess|\bos\.(?:system|popen|exec\w*)|child_process|\b(?:proc_open|popen|shell_exec|system|exec|spawn)\b|os\.execute|IO\.popen|\biex\b|invoke-expression|getline|\bzsh\s*[<>]/i;
const SHELL_NAMED = /["'`\/](?:(?:ba|z|k|da)?sh|cmd|powershell)(?:\.exe)?(?=["'`\s])|\bzsh\s*[<>]/i;
const READS_LINE = /\brecv\b|\bgets\b|while\s*<|getline|\.Read\(|\bfgets\b/i;
/** Code that connects to a computer and gives it a shell. shortcut: in a one-liner only; a long script does both apart too often. */
const inCode = (s: string) => CONNECTS.test(s) && shellCommands(s).commands.some((c) => {
  const words = c.words.map((w) => w.text);
  return /^(?:\S*\/)?(?:python[\d.]*|pypy3?|perl|ruby|php[\d.]*|node(?:js)?|bun|deno|lua[\d.]*|[gmn]?awk|zsh|powershell|pwsh)(?:\.exe)?$/i.test(words[programAt(words)] ?? '') && words.some((w) => /\s|\(/.test(w) && CONNECTS.test(w) && RUNS.test(w) && (SHELL_NAMED.test(w) || READS_LINE.test(w)));
});

/** Where the orders come from ('' when it cannot be read here), or undefined. */
export function takesOrders(s: string): string | undefined {
  const plain = /\/dev|["']/.test(s) ? s.replace(/(?<=[\w\/])["']{1,2}(?=[\w\/])/g, '') : s;
  if (/\/dev\/(?:tcp|udp)\//.test(plain)) {
    const on = ON_CONNECTION.exec(plain);
    if (on) return on[1]!;
    const loop = /\bdone\s{0,5}<\s{0,5}\/dev\/(?:tcp|udp)\/([\w.:${}-]{1,100}\/[\w${}]{1,40})/.exec(plain);
    if (loop && runsWhatItReads(plain, /<\s{0,5}\/dev\/(?:tcp|udp)\//)) return loop[1]!;
    for (const m of [...plain.matchAll(OPENED)].slice(0, 20)) {
      const rest = plain.slice(m.index + m[0].length);
      const n = m[1] ?? (m[2] ? String.raw`\$\{?${m[2]}\}?` : '0');
      const fd = re(String.raw`<&\s{0,5}${n}(?!\d)`);
      if (n === '0' && re(String.raw`(?:^|[;&|\n(]|\bexec\s)\s{0,20}${SH}${OPTIONS}\s{0,5}(?:$|[;&|\n)<>])`).test(rest)) return m[3]!;
      if (re(String.raw`${BEFORE}${SH}${OPTIONS}\s{0,5}0?<&\s{0,5}${n}(?!\d)|(?:${BEFORE}${SH}|[;&|\n]\s{0,20}(?:\.|source))\s{1,5}\/(?:dev|proc\/self)\/fd\/${n}(?!\d)|(?:\beval|\s-\w{0,5}c)\s{1,5}["']?(?:\$\(|\x60)\s{0,5}(?:cat|head[^)\n]{0,40})\s{0,5}<&\s{0,5}${n}(?!\d)|<&\s{0,5}${n}\s{0,5}\|\s{0,5}${SH}${OPTIONS}\s{0,5}(?:$|[;&|\n)<>])`).test(rest)) return m[3]!;
      if (runsWhatItReads(rest, fd) || (/<&/.test(rest) && re(String.raw`<&\s{0,5}${n}\s{0,5}\|`).test(rest) && runsWhatItReads(rest, /(?:)/))) return m[3]!;
    }
  }
  const nc = NC_RUNS.exec(plain);
  if (nc && (!LISTENS.test(plain) || IS_SHELL.test(nc[1]!))) return '';
  if (re(String.raw`${BEFORE}${LINE}\s`).test(plain)) {
    const fifo = FIFO.exec(plain);
    // sh -i < f, or the pipe itself as the script: bash f.
    if (fifo && (FIFO_RUNS.test(plain) || re(String.raw`${BEFORE}${SH}${OPTIONS}\s{1,5}${fifo[1]!.replace(/[^\w\/]/g, '\\$&')}(?![\w.\/-])`).test(plain))) return '';
    if (/\bcoproc\b/.test(plain) && FIFO_RUNS.test(plain)) return '';
    if (re(String.raw`(?:^|[\s;|&(\/])(?:ba|z|k|da)?sh${OPTIONS}\s{0,5}(?:2>&1\s{0,5})?\|&?\s{0,5}${LINE}\s`).test(plain)) return '';
    // nc h 4 | while read l; do $l; done
    if (re(String.raw`${BEFORE}${LINE}\s[^\n;|]{0,300}\|\s{0,5}while\b`).test(plain) && runsWhatItReads(plain, /(?:)/)) return '';
    const socat = SOCAT.exec(s)?.[1];
    if (socat) for (const m of [...socat.matchAll(SOCAT_RUNS)].slice(0, 20)) if (/shell/i.test(m[1]!) || IS_SHELL.test(m[2]!) || SOCAT_CALLS.test(socat)) return '';
  }
  return inCode(s) ? '' : undefined;
}
