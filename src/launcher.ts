// The small program that `vantgate setup` writes into client configs where the name "vantgate" alone would not do.
// An app opened from the desktop does not read ~/.bashrc or ~/.zshrc, so it does not find what nvm, fnm, volta,
// Homebrew or a changed npm prefix added to PATH there: it would start no server at all.

import { existsSync, realpathSync } from 'node:fs';
import { delimiter, dirname, join } from 'node:path';

// Where every app looks, however it was opened. macOS leaves /usr/local/bin and /opt/homebrew/bin out.
const EVERYWHERE = (platform: NodeJS.Platform) => new Set(['/usr/bin', '/bin', ...(platform === 'darwin' ? [] : ['/usr/local/bin'])]);

/** The folder on PATH that holds a program; undefined when none does. */
export const folderOnPath = (name: string, env: NodeJS.ProcessEnv, platform: NodeJS.Platform) =>
  (env.PATH ?? env.Path ?? '').split(delimiter).find((d) => d && (platform === 'win32' ? ['.cmd', '.exe'] : ['']).some((ext) => existsSync(join(d, name + ext))));

const quote = (s: string) => `'${s.replaceAll("'", `'\\''`)}'`;
/** For the shell: the folder, with its version number open, so that another Node.js of the same manager is found too. */
const anyVersion = (dir: string) => dir.split(/(?<=\/)v?\d+\.\d+\.\d+[^/]*(?=\/)/).map(quote).join('*');

/**
 * The text of the program, and undefined where the name alone is enough. PATH goes first, so whoever has vantgate there
 * gets the same one as before. Nothing found means no server: it never starts one without vantgate.
 */
export function launcherText(env: NodeJS.ProcessEnv, platform: NodeJS.Platform, node = process.execPath): string | undefined {
  // shortcut: npm's folder is on the PATH of every Windows app; look at Windows when someone there moved the npm prefix.
  const found = platform === 'win32' ? undefined : folderOnPath('vantgate', env, platform);
  if (!found || EVERYWHERE(platform).has(found)) return undefined;
  const at = realpathSync(found); // fnm puts a folder on PATH that is gone when the terminal closes
  return `#!/bin/sh
# Written by "vantgate setup", and used by your MCP client configs. It finds vantgate for apps that do not read your
# shell's settings, also after you switch to another version of Node.js.
newest() { # program, folders: the folder with that program that something was installed into last
  program=$1; best=; shift
  for d; do
    if [ -x "$d/$program" ] && { [ -z "$best" ] || [ "$d" -nt "$best" ]; }; then best=$d; fi
  done
}
found=$(command -v vantgate)
if [ -z "$found" ] || [ "$found" = "$0" ]; then
  newest node ${anyVersion(dirname(node))}
  PATH="\${best:+$best:}$PATH"
  newest vantgate ${anyVersion(at)}
  PATH="\${best:+$best:}$PATH"
  export PATH
  found=\${best:+$best/vantgate}
fi
if [ -z "$found" ]; then
  echo 'vantgate: not found, so this server was not started. Install it (npm install -g vantgate), then run: vantgate setup --write' >&2
  exit 127
fi
exec "$found" "$@"
`;
}
