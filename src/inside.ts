// Where a tool can go and a stranger cannot: this computer, the network it stands in, and the folders of the system. A planted text has the AI open
// http://127.0.0.1:9009/ or attach /etc/passwd, and the server does it with your rights.
// shortcut: seen are single addresses and paths in arguments of their own, not those inside a command, code or a longer text, not the address of a
// database, not a page that hands on to an address inside, and not a public name whose DNS answer is one; server.sandbox and `hosts` or `under`
// rules are the real limit.

import { statSync } from 'node:fs';
import { isIP } from 'node:net';
import { posix } from 'node:path';
import { HIDDEN } from './detect.ts';
import { insideAddress } from './http.ts';
import { CODE_ARG, COMMAND_ARG, leaves, percent, WORDS_ARG } from './outgoing.ts';
import { homeDir, isObj } from './paths.ts';
import { realPath } from './setup.ts';

const URL_KEY = /ur[il]|link|href|endpoint|website|proxy/i;
/** Holds a host by itself, with the port beside it: { host: "10.0.0.5", port: 6379 }. */
const HOST_KEY = /^(?:(?:\w+_)?(?:host|host_?name|ip)|(?:remote|target|server)?_?(?:address|ip_?address)|target|server|domain|site|proxy)s?$/i;
const PATH_KEY = /path|file|dir|folder|ur[il]|save|dest|target|output|location/i;
/** Holds a text or a command that may talk about an address or a path, or the name of an argument itself (''). */
const words = (key: string) => key === '' || COMMAND_ARG.test(key) || CODE_ARG.test(key) || (WORDS_ARG.test(key) && !/output/i.test(key)) || /^old_?/i.test(key);
/** Of those, the ones that some tools take an address or a path in, when there is nothing else in them. */
const ALSO_ONE = /^(?:query|value|text|prompt|template|title|label)s?$/i;
/** Addresses that are written down, not opened. */
const NOT_OPENED = /redirect|callback|home_?page|(?:^|_)origins?$|allowed_?origin|referr?er/i;
/** What a program that opens an address takes, besides http. An address of a database is what its tool was set up for. */
const SCHEME = /^((?:http|ws|ftp|gopher|dict|git|ssh|sftp|scp|smb|ldap|telnet|tftp|imap|smtp|rtsp)s?|git\+\w+|svn(?:\+\w+)?):/i;
/** Names that only a local network knows; the last ones are public names that stand for this computer or for the IP address written in them. */
const LOCAL_NAME = /^(?:[^.]+|.+\.(?:localhost|localdomain|localnet|local|internal|intranet|private|lan|corp|home|home\.arpa|svc|consul|fritz\.box)|(?:.+\.)?(?:localtest\.me|lvh\.me|vcap\.me|fuf\.me|lacolhost\.com|localho\.st|local\.gd|nip\.io|sslip\.io|xip\.io|rbndr\.us|1u\.ms))$/;
const LOOP = /^(?:localhost|.+\.localhost|127\.[\d.]+|0\.0\.0\.0|::1?|::ffff:7f[\da-f]{2}:[\da-f]{1,4})$/;
/** Tools that drive a browser open the page somebody is building all day. */
const BROWSER = /browser|navigate|playwright|puppeteer|chrome|new_?page/i;
/** Tools that take such an address to listen on. */
const LISTENS = /start|serve|listen|launch|bind/i;

/** Whether only this computer or its network knows the host, also by an IP address written in its name (10-0-0-5.example.com). */
const isInside = (host: string): boolean => {
  if (isIP(host)) return insideAddress(host);
  const [, a, b] = /(?:^|[.-])(\d{1,3})((?:[.-]\d{1,3}){3})(?=[.-]|$)/.exec(host) ?? [];
  return LOCAL_NAME.test(host) || (a !== undefined && Number(a) > 0 && Number(a) < 224 && isIP(a + b!.replaceAll('-', '.')) === 4 && insideAddress(a + b!.replaceAll('-', '.')));
};

/** The host and port of an address, each way that a program may read it. */
function readings(address: string): [string, string][] {
  const scheme = SCHEME.exec(address)?.[1]?.toLowerCase();
  if (scheme === undefined) return [];
  // Always read as http, the only kind that URL reads like the programs do: 0x7f.1, 127.1. A zone (fe80::1%eth0) is not part of the address.
  const rest = address.slice(scheme.length + 1).replace(/^[\\/]*/, '//').replace(/\[([\da-f:.]+)%[^\]\\/]*\]/i, '[$1]');
  // curl and Python take "a.example\@127.0.0.1" for a user name and a host; browsers and Node take the backslash for the end of the host.
  return [rest, rest.replaceAll('\\', '%5C')].flatMap((r): [string, string][] => {
    if (!URL.canParse(`http:${r}`)) return [];
    const { hostname, port } = new URL(`http:${r}`);
    return [[hostname.replace(/^\[|\]$|\.$/g, ''), port || scheme]];
  });
}

/** The host and port of each address inside this computer or its network that the call opens. */
export function insideAddresses(tool: string, args: unknown): string[] {
  const found = new Set<string>();
  const port = isObj(args) && /^\d{1,5}$/.test(String(args.port)) ? String(args.port) : undefined;
  for (const [key, given] of leaves(args)) {
    if (NOT_OPENED.test(key)) continue;
    // Without what a program drops: <http://...>, URL:http://..., letters that nobody sees. A long tail changes nothing about the host.
    const v = given.slice(0, 4000).replace(HIDDEN, '').replace(/^[\0- <"'(]+/, '').replace(/^(?:(?:url|view-source|feed|jar):)+(?=\w)/i, '').trim();
    const plain = v.replace(/[\t\r\n]/g, '');
    if (words(key) && !(ALSO_ONE.test(key) && SCHEME.test(plain) && !/\s/.test(v))) continue;
    const addresses: string[] = [];
    if (/^\\\\(?![?.]\\)[^\\/\s]/.test(v)) addresses.push(`smb:${v}`); // \\host\share
    else if (SCHEME.test(plain)) {
      if (URL_KEY.test(key)) addresses.push(...v.split(/[\s,]+(?=(?:https?|wss?|ftp):\/\/)/i).map((a) => a.replace(/[\t\r\n]/g, '')));
      else if (!/\s/.test(v)) addresses.push(plain);
    } else if (URL_KEY.test(key) || HOST_KEY.test(key)) {
      // Written without http://, which many fetch tools add. A single word is a name in a list, not a host, and "12:34" is one only in a URL.
      const host = URL_KEY.test(key)
        ? /^(?:[\\/]{2})?(?:[^\s\\/]{0,100}@)?(?:localhost|\[[\da-f:.]+\]|[\da-fx.]*\d[\da-fx.]{5,}|[\w.-]+(?=:\d))(?::\d{1,5})?(?:[\\/?#]|$)/i
        : /^(?:localhost|\[[\da-f:.]+\]|[\da-f:]*::[\da-f:.]*|(?!v?[\d.]+$)[\w-]+(?:\.[\w-]+)+|\d+(?:\.\d+){3})(?::\d{1,5})?$/i;
      if (!host.test(v)) continue;
      const bare = HOST_KEY.test(key) && !/[\\/]/.test(v);
      const at = isIP(v) === 6 ? `[${v}]` : v;
      const to = readings(`http:${at}${bare && port && !/:\d+$/.test(at) ? `:${port}` : ''}`);
      if (bare && LISTENS.test(tool) && to.some(([h]) => LOOP.test(h))) continue;
      addresses.push(...to.map(([h, p]) => `http://${h.includes(':') ? `[${h}]` : h}${/^\d/.test(p) ? `:${p}` : ''}`));
    }
    for (const [host, p] of addresses.flatMap(readings)) if (host && isInside(host) && !(LOOP.test(host) && BROWSER.test(tool))) found.add(`${host}:${p}`);
  }
  return [...found];
}

/** The addresses as a question names them. The end of a long host tells whose it is. */
export const leadsTo = (addresses: readonly string[]): string => {
  const shown = addresses.slice(0, 3).map((a) => a.replace(/:https?$/, '')).map((a) => (a.length > 60 ? `...${a.slice(-57)}` : a)).join(', ');
  return addresses.length ? `It leads to ${shown}${addresses.length > 3 ? ` and ${addresses.length - 3} more` : ''}.` : '';
};

const SYSTEM = /^(?:\/private)?\/(?:etc|proc|sys|boot|root|run(?!\/media\/)|system(?!\/volumes\/data\/(?!private\/))|library\/launch(?:agents|daemons)|var(?!\/(?:folders|tmp|www)(?:\/|$)))(?:\/|$)|^(?:\/mnt|\/cygdrive)?\/?[a-z](?::\/?|\$?\/)(?:windows|window~\d|programdata)[. ]*(?:\/|$)/i;

/**
 * The folders that the user gave the server when they set it up: `npx -y server-filesystem /var/log/nginx`. A path in them is what the server is for.
 * Not the value of an option: `--data-dir /var/lib/x` is where a server keeps its own things.
 */
export function givenFolders(args: readonly string[]): string[] {
  return args.filter((a, i) => {
    if (!(a.startsWith('/') || /^[a-z]:[\\/]/i.test(a)) || args[i - 1]?.startsWith('-')) return false;
    try {
      return statSync(a, { throwIfNoEntry: false })?.isDirectory();
    } catch {
      return false; // not a path at all, or one that the user may not open
    }
  }).flatMap((a) => [a, realPath(a)]);
}

/** Whether an argument is a path into a folder of the system or on a computer elsewhere, or one that climbs out of where it starts ("../../x"). */
export function leavesFolder(args: unknown, own: readonly string[] = [homeDir(), realPath(homeDir()), process.cwd()], folders: readonly string[] = [], skip?: (key: string, value: string) => boolean): boolean {
  const mine = [...own, ...folders].map((p) => posix.normalize(p.replaceAll('\\', '/')).replace(/(?<=[^:])\/$/, '')).filter((p) => !/^(?:[a-z]:)?\/$/i.test(p));
  const out = (given: string): boolean => {
    const v = given.replace(HIDDEN, '').trim().replace(/^["'`]+|["'`]+$/g, '').replace(/^@(?=[~/.])/, '').replace(/\0[^]*/, '');
    // \\host\share: Windows sends the login of the user there. Names of the own network are addresses (see insideAddresses).
    const host = /^\\\\(?![?.]\\)([^\\/]+)/.exec(v)?.[1];
    if (host && !isInside(host.toLowerCase())) return true;
    // \\.\pipe\docker_engine and the like: a device, not a file.
    if (/^\\\\[?.]\\(?![a-z]:|UNC\\)/i.test(v)) return true;
    let p = v.replaceAll('\\', '/').replace(/^(?:(?:url|view-source|jar|zip):)*(?:file|local_file|netdoc):(?:\/\/[^/]*(?=\/))?/i, '').replace(/^\/(?=[a-z]:\/)/i, '');
    if (/^[a-z][\w+.-]+:\/\//i.test(p)) return false;
    p = p.replace(/^(?:%SYSTEMDRIVE%|\$(?:env:|\{env:)SYSTEMDRIVE\}?)(?=\/|$)/i, 'C:').replace(/^(?:%(?:SystemRoot|WINDIR)%|\$(?:env:|\{env:)(?:SystemRoot|WINDIR)\}?)(?=\/|$)/i, 'C:/Windows').replace(/^(?:%(?:ProgramData|ALLUSERSPROFILE)%|\$(?:env:|\{env:)ProgramData\}?)(?=\/|$)/i, 'C:/ProgramData');
    if (v.startsWith('\\') && /^\/(?:windows|programdata)\//i.test(p)) p = `C:${p}`; // \Windows\win.ini, on the drive in use
    if (/^~[a-z][\w-]*\//i.test(p)) return true; // the home of somebody else
    // From a folder that is the user's own: ~, $HOME, $PWD, %APPDATA%.
    const from = /^(?:~[+-]?|\$\w+|\$\{\w+\}|\$env:\w+|%\w+%)(?=\/)/i.exec(p)?.[0];
    const start = from ? `.${p.slice(from.length)}` : p.replace(/^\/\/(?:[?.]\/(?:UNC\/)?)?(?:[^/]+(?=\/[a-z]\$\/)\/)?/i, (x) => (x.length > 2 ? '' : x));
    // "....//" and "..././" are "../" once a server has taken "../" out of them.
    return [start, start.replaceAll('../', '')].some((s) => {
      const plain = posix.normalize(s);
      return /^\.\.(?:\/|$)/.test(plain) || (SYSTEM.test(plain) && !mine.some((m) => plain === m || plain.startsWith(`${m}/`)));
    });
  };
  for (const [key, v] of leaves(args)) {
    if (v.length > 4200 || v.includes('\n') || (words(key) && !(ALSO_ONE.test(key) && !/\s/.test(v))) || (/\s/.test(v) && !PATH_KEY.test(key))) continue;
    if ((out(v) || (v.includes('%') && out(percent(v))) || (/[^\x00-\x7f]/.test(v) && out(v.normalize('NFKC')))) && !skip?.(key, v)) return true;
  }
  return false;
}
