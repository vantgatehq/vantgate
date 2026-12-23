import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

test('docs: the packed README has no link to a file that is not in the package', async () => {
  // @ts-expect-error a plain script, without types
  const { packedReadme } = await import('../scripts/pack-readme.mjs');
  const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
  const out: string = packedReadme(readFileSync('README.md', 'utf8'), pkg.version, pkg.files);
  const local = [...out.matchAll(/\]\(((?!https?:|#|mailto:)[^)#\s]+)/g)].map((m) => m[1]);
  // README.md and LICENSE.md are always packed.
  for (const f of local) assert.ok([...pkg.files, 'LICENSE.md'].includes(f), f);
  assert.ok(pkg.files.every((f: string) => !/^(USAGE|README\.ko)\.md$/.test(f)));
  assert.match(out, new RegExp(`blob/v${pkg.version.replaceAll('.', '\\.')}/USAGE\\.md#`));
  assert.doesNotMatch(out, /blob\/main\//);
  // Messages of the program name the guide by its address, not as a file beside it.
  for (const f of ['src/cli.ts', 'src/configs.ts', 'src/onboard.ts']) assert.doesNotMatch(readFileSync(f, 'utf8'), /in USAGE\.md/, f);
});
