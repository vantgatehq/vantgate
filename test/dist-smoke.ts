// Runs the end-to-end tests against the built package (dist/cli.js) instead of the sources.
import { join } from 'node:path';

process.env.MCPWARDEN_CLI = join(import.meta.dirname, '..', 'dist', 'cli.js');
await import('./e2e.test.ts');
