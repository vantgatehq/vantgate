// Who is at the other end of a connection to one of vantgate's own pages. The address that opens a page holds its
// token, and it goes to the browser on a command line, which every account on the computer can read. So the token
// alone does not say that it is the user: on Linux the kernel's table of connections does.

import { timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Socket } from 'node:net';

const OPEN = ' 01 '; // only the state column is written this way
// An address as the table writes it: the bytes in memory order, so 127.0.0.1 port 80 is 0100007F:0050.
// shortcut: little-endian machines only (every common one); on others every caller is refused.
const hex = (bytes: number[]) => bytes.map((n) => n.toString(16).toUpperCase().padStart(2, '0')).join('');
const end = (ip = '', port = 0) => `${hex(ip.split('.').map(Number).reverse())}:${hex([port >> 8, port & 255])}`;

/** /proc/net/tcp and tcp6 (an IPv6 socket can reach 127.0.0.1 too), or undefined where they cannot be read. */
export function connections(): string | undefined {
  const read = ['/proc/net/tcp', '/proc/net/tcp6'].map((f) => {
    try {
      return readFileSync(f, 'utf8');
    } catch {
      return undefined;
    }
  });
  return read.some((t) => t !== undefined) ? read.join('\n') : undefined;
}

/** Whether this account, or root, is at the other end. True where the system does not tell. */
export function sameUser(s: Pick<Socket, 'remoteAddress' | 'remotePort' | 'localAddress' | 'localPort'>, table = connections, me = process.getuid?.()): boolean {
  // macOS never puts the address on a command line, and Windows does not show command lines to other accounts (approve.ts, opener).
  if (process.platform !== 'linux') return true;
  const theirs = end(s.remoteAddress, s.remotePort);
  const ours = end(s.localAddress, s.localPort);
  // Read again when only our end is listed: either the caller is outside this Linux (a Windows browser and WSL), or it
  // hung up between two lines of the table, and then our end is gone the second time.
  for (let i = 0; i < 2; i++) {
    const text = table();
    if (text === undefined) return true;
    const rows = text.split('\n').filter((l) => l.includes(OPEN)).map((l) => l.trim().split(/\s+/));
    const find = (from: string, to: string) => rows.find((r) => r[1]!.endsWith(from) && r[2]!.endsWith(to));
    const caller = find(theirs, ours);
    if (caller) return caller[7] === '0' || caller[7] === String(me);
    if (!find(ours, theirs)) return false;
  }
  return true;
}

/** What both local pages answer with, and whether a request brings the token of the page. */
export const json = (res: ServerResponse, status: number, body: unknown) => res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' }).end(JSON.stringify(body));
export function tokenOk(req: IncomingMessage, token: string): boolean {
  const got = Buffer.from(String(req.headers['x-vantgate-token'] ?? ''));
  return got.length === token.length && timingSafeEqual(got, Buffer.from(token));
}

export const OTHER_USER = 'this page answers only to the account that started vantgate';
