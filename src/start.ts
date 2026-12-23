#!/usr/bin/env node
// What npm installs as `vantgate`. An old Node stops while it loads cli.ts, before any line of it runs, so only a
// file with no imports can say why. A Node that is a little too old still gets through; `vantgate doctor` names it.
const [major = 0, minor = 0] = process.versions.node.split('.').map(Number);
const old = major < 22 || (major === 22 && minor < 18);
try {
  await import('./cli.ts');
} catch (e) {
  if (!old) throw e;
  console.error(`vantgate: needs Node.js 22.18 or newer, and this is ${process.versions.node}. Install the current version from https://nodejs.org, open a new terminal, then run: npm install -g vantgate`);
  process.exit(2);
}
