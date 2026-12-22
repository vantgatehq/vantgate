// Builds the Claude Desktop extension: dist-mcpb/vantgate-<version>.mcpb, with this checkout's vantgate inside.
// Usage: node scripts/build-mcpb.mjs   (needs network for the mcpb packer; `--no-pack` only fills the folder)
import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';

const root = join(import.meta.dirname, '..');
const out = join(root, 'dist-mcpb');
const stage = join(out, 'stage');
// shell: npm and npx are .cmd files on Windows.
const sh = (cmd, args, cwd) => execFileSync(cmd, args, { cwd, stdio: 'inherit', shell: process.platform === 'win32' });

rmSync(out, { recursive: true, force: true });
mkdirSync(stage, { recursive: true });
sh('npm', ['pack', '--pack-destination', out], root);
const tarball = join(out, readdirSync(out).find((f) => f.endsWith('.tgz')));
cpSync(join(root, 'desktop-extension'), stage, { recursive: true });
cpSync(join(root, 'LICENSE.md'), join(stage, 'LICENSE.md'));
// The packed files of this checkout, not the published release, with its one dependency (yaml).
sh('npm', ['install', '--omit=dev', '--no-package-lock', '--no-save', '--ignore-scripts', tarball], stage);
if (!process.argv.includes('--no-pack')) {
  const { version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  sh('npx', ['-y', '@anthropic-ai/mcpb@2.1.2', 'validate', join(stage, 'manifest.json')], root);
  sh('npx', ['-y', '@anthropic-ai/mcpb@2.1.2', 'pack', stage, join(out, `vantgate-${version}.mcpb`)], root);
}
