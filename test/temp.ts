// Loaded before the tests (npm test): one run makes its folders in one folder and removes it at the end, also when a test fails or is stopped.
// `node --test` loads this first and hands the folder on to the process of each file. No test file: its name does not end in .test.ts.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

if (!process.env.VANTGATE_TEST_TEMP) {
  const dir = mkdtempSync(join(tmpdir(), 'vgt-'));
  Object.assign(process.env, { VANTGATE_TEST_TEMP: dir, TMPDIR: dir, TEMP: dir, TMP: dir });
  process.on('exit', () => {
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
    } catch (e) {
      console.error(`could not remove ${dir}: ${(e as Error).message}`);
    }
  });
  for (const s of ['SIGINT', 'SIGTERM'] as const) process.once(s, () => process.exit(1));
}
