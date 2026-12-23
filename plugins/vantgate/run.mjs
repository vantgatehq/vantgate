// Starts the vantgate of the plugin's version for a skill: node run.mjs doctor
// npx puts the node_modules/.bin of the folder it is started in before all others on the PATH, and a project could hold
// a node or sh of its own there. So it is started in the plugin's folder. This is one command, because "cd there, then npx"
// goes on in the project when the cd did nothing: `;` after any failure, `&&` after an empty name, and Windows PowerShell 5.1 has no `&&`.

import { spawnSync } from 'node:child_process';
import { VERSION } from './hooks/check.mjs';

const words = ['-y', '--prefix', '.', `vantgate@${VERSION}`, ...process.argv.slice(2)];
const options = { cwd: import.meta.dirname, stdio: 'inherit' };
// On Windows npx is a .cmd file, which only a shell starts.
const { status } = process.platform === 'win32' ? spawnSync(`npx ${words.join(' ')}`, { ...options, shell: true }) : spawnSync('npx', words, options);
process.exitCode = status ?? 1;
