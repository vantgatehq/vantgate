// The plugin's hook. Most shell commands install nothing and are let through here, without starting Vantgate.
// The others go to `vantgate hook`. When that gives no answer (no network, an error, too slow) the user is asked:
// Claude Code itself lets a call go on when a hook fails.

import { spawn, spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const VERSION = '0.1.13';
const LIMIT_MS = 45_000; // less than the timeout in hooks.json
const MOST_BYTES = 32e6;

/** Whether a command may install something: it names a package tool, or puts words together so that one cannot tell. */
export const mayInstall = (command) => {
  const plain = command.replace(/\\\r?\n|["'`\\^]/g, '');
  return /np[mx]|\bpn(pm|x|px)?\b|yarn|bun|pip|uv|poetry|pdm|rye|cargo|deno|\balias\b/i.test(plain) || (/\$/.test(plain) && /=/.test(plain));
};

const ask = (why) => JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: `Vantgate could not check the packages this command installs (${why}). Allow it only if you know them.` } });

/** What the hook prints for one call; '' lets it go on. */
export async function check(text, { command = 'npx', args = ['-y', '--prefix', '.', `vantgate@${VERSION}`, 'hook'], limit = LIMIT_MS } = {}) {
  let input;
  try {
    input = JSON.parse(text);
  } catch {
    return ask('the call could not be read');
  }
  const prompt = input?.hook_event_name === 'UserPromptSubmit';
  const silent = prompt || /^PostToolUse/.test(input?.hook_event_name); // only told: an answer would reach the model
  if (!prompt && (typeof input?.tool_input?.command !== 'string' || !mayInstall(input.tool_input.command))) return '';
  const answer = await new Promise((done) => {
    const win = process.platform === 'win32';
    // Started in the plugin's own folder: in the project npx would run the project's copy of vantgate, or get one from
    // the registry its .npmrc names. On Windows cmd.exe would even start an npx.cmd that lies there.
    const child = spawn(command, args, { cwd: dirname(fileURLToPath(import.meta.url)), shell: win, windowsHide: true, detached: !win, stdio: ['pipe', 'pipe', 'ignore'], env: { ...process.env, npm_config_fetch_retries: '1', npm_config_fetch_retry_mintimeout: '1000', npm_config_fetch_timeout: '20000' } });
    let out = '';
    const end = (why) => {
      clearTimeout(timer);
      done(why === undefined ? out.trim() : ask(why));
    };
    const timer = setTimeout(() => {
      try {
        // cmd.exe is the child there; stopping only that leaves npx and node running. taskkill by its full path, so that a program of that name on PATH is not used.
        if (win) spawnSync(join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'taskkill.exe'), ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
        else process.kill(-child.pid, 'SIGKILL');
      } catch {}
      end(`no answer within ${limit / 1000} seconds`);
    }, limit);
    child.on('error', (e) => end(`${command} did not start: ${e.code}`));
    child.stdin.on('error', () => {});
    child.stdin.end(text);
    child.stdout.setEncoding('utf8').on('data', (d) => (out += d));
    child.on('close', (code) => {
      if (code !== 0) return end('Vantgate stopped with an error; is the npm registry reachable?');
      try {
        if (out.trim()) JSON.parse(out);
        end();
      } catch {
        end('its answer could not be read');
      }
    });
  });
  return silent ? '' : answer;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const parts = [];
  let size = 0;
  for await (const c of process.stdin) if ((size += c.length) <= MOST_BYTES) parts.push(c);
  // Longer than any command: cut off, so it cannot be read, and the user is asked.
  const out = await check(Buffer.concat(parts).toString()).catch(() => ask('an error'));
  process.stdout.write(out, () => process.exit(0));
}
