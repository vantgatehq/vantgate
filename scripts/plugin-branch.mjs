// Puts the Claude Code plugin of a released commit on the branch "claude-plugin", where the marketplace file sends
// Claude Code. The plugin starts vantgate from npm by its exact version, so it must not reach users before that version
// does: main names a new version some minutes before npm has it, this branch moves only afterwards.
// Usage: node scripts/plugin-branch.mjs [commit or tag]   (HEAD unless given; release.yml runs it after npm publish)
// The branch holds the files of plugins/vantgate and nothing else: GitHub does not let a workflow push a branch
// whose commits change files under .github/workflows.

import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

export const BRANCH = 'claude-plugin';
const WAIT_MS = 10_000;

/** Pushes the plugin of `rev`, if npm's newest vantgate is that version. `newest` asks npm. */
export async function movePluginBranch(rev, { cwd, newest, tries = 120, wait = WAIT_MS }) {
  const git = (...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }).trim();
  const { version } = JSON.parse(git('show', `${rev}:plugins/vantgate/.claude-plugin/plugin.json`));
  // npm took 8 minutes to show 0.1.15, so this waits up to 20. Another newest version means this is an old release run again: users must not go back.
  let seen;
  for (let i = 0; i < tries && seen !== version; i++) {
    if (i) await new Promise((r) => setTimeout(r, wait));
    seen = newest();
  }
  if (seen !== version) throw new Error(`the newest vantgate on npm is ${seen}, not ${version}; the branch ${BRANCH} was left as it is`);

  const tree = git('rev-parse', `${rev}:plugins/vantgate`);
  const parent = git('ls-remote', 'origin', `refs/heads/${BRANCH}`).split(/\s/)[0];
  if (parent) {
    git('fetch', '-q', '--depth=1', 'origin', `refs/heads/${BRANCH}`);
    if (git('rev-parse', `${parent}^{tree}`) === tree) return `${BRANCH} already has the plugin of ${version}`;
  }
  const who = ['-c', 'user.name=vantgate release', '-c', 'user.email=noreply@github.com'];
  const commit = git(...who, 'commit-tree', tree, ...(parent ? ['-p', parent] : []), '-m', `Claude Code plugin ${version}`);
  git('push', '-q', 'origin', `${commit}:refs/heads/${BRANCH}`);
  return `${BRANCH} now has the plugin of ${version}`;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  // shell: npm is a .cmd file on Windows.
  const newest = () => execFileSync('npm', ['view', 'vantgate', 'version', '--prefer-online'], { encoding: 'utf8', shell: process.platform === 'win32' }).trim();
  process.stdout.write(`${await movePluginBranch(process.argv[2] ?? 'HEAD', { cwd: join(import.meta.dirname, '..'), newest })}\n`);
}
