// Runs the end-to-end tests against the built package (dist/start.js, what npm installs) instead of the sources.
import { join } from 'node:path';

process.env.VANTGATE_CLI = join(import.meta.dirname, '..', 'dist', 'start.js');
await import('./e2e.test.ts');
