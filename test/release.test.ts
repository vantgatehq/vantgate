// How a version gets from this repository to npm and to the users of the plugin.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';
// @ts-expect-error plain JavaScript: release.yml runs it without a build
import { onNpm } from '../scripts/on-npm.mjs';

const REPO = 'https://github.com/vantgatehq/vantgate';
const provenance = (more: object = {}, commit = 'c1') => ({
  attestations: [
    {
      predicateType: 'https://slsa.dev/provenance/v1',
      bundle: { dsseEnvelope: { payload: Buffer.from(JSON.stringify({ predicate: { buildDefinition: { externalParameters: { workflow: { repository: REPO, path: '.github/workflows/release.yml', ref: 'refs/tags/v1.2.3', ...more } }, resolvedDependencies: [{ digest: { gitCommit: commit } }] } } })).toString('base64') } },
    },
  ],
});
const npm = (integrity: string, said: unknown) => async (url: string) => (url.includes('/attestations/') ? said : { dist: { integrity } });

test('release: users are moved only to the package that was built from the tagged commit', async () => {
  assert.match(await onNpm('1.2.3', 'sha512-a', 'c1', { get: npm('sha512-a', provenance()) }), /is the package built from c1/);
  await assert.rejects(onNpm('1.2.3', 'sha512-a', 'c1', { get: npm('sha512-b', provenance()) }), /not the package built here/);
  // The tag was moved to another commit after the release: the same package, maybe another plugin.
  await assert.rejects(onNpm('1.2.3', 'sha512-a', 'c2', { get: npm('sha512-a', provenance()) }), /not from c2/);
  for (const w of [{ repository: 'https://github.com/other/vantgate' }, { path: '.github/workflows/ci.yml' }, { ref: 'refs/heads/main' }]) await assert.rejects(onNpm('1.2.3', 'sha512-a', 'c1', { get: npm('sha512-a', provenance(w)) }), /was built by/);
  await assert.rejects(onNpm('1.2.3', 'sha512-a', 'c1', { get: npm('sha512-a', undefined) }), /no provenance/);
});

test('release: a version that npm does not show yet is waited for, also when npm fails to answer once', async () => {
  let asked = 0;
  const get = async (url: string) => {
    if (url.includes('/attestations/')) return provenance();
    if (++asked === 1) throw new Error('503');
    return asked < 4 ? undefined : { dist: { integrity: 'sha512-a' } };
  };
  await onNpm('1.2.3', 'sha512-a', 'c1', { get, tries: 5, wait: 1 });
  assert.equal(asked, 4);
  await assert.rejects(onNpm('1.2.3', 'sha512-a', 'c1', { get: async () => undefined, tries: 2, wait: 1 }), /is not on npm/);
  // npm shows the provenance later than the version: at first nothing, then only its own signature.
  const said = [undefined, { attestations: [{ predicateType: 'https://github.com/npm/attestation/tree/main/specs/publish/v0.1' }] }, provenance()];
  const late = () => { let n = 0; return async (url: string) => (url.includes('/attestations/') ? said[n++] : { dist: { integrity: 'sha512-a' } }); };
  await onNpm('1.2.3', 'sha512-a', 'c1', { get: late(), tries: 3, wait: 1 });
  await assert.rejects(onNpm('1.2.3', 'sha512-a', 'c1', { get: late(), tries: 2, wait: 1 }), /no provenance/);
  // An answer without the list it should have is asked for again, and a wait that is no number is no endless one.
  let half = 0;
  await onNpm('1.2.3', 'sha512-a', 'c1', { get: async (url: string) => (!url.includes('/attestations/') ? { dist: { integrity: 'sha512-a' } } : half++ ? provenance() : { attestations: {} }), tries: 2, wait: 1 });
  await assert.rejects(onNpm('1.2.3', 'sha512-a', 'c1', { get: async () => undefined, tries: Number.NaN, wait: 1 }), /is not on npm/);
});

test('workflows: actions are fixed to a commit, nothing runs for strangers with a permission, and no code of ours or a tool runs where npm trusts us', () => {
  const dir = join(import.meta.dirname, '..', '.github', 'workflows');
  for (const f of readdirSync(dir)) {
    const text = readFileSync(join(dir, f), 'utf8');
    for (const [, used] of text.matchAll(/\buses:\s*(\S+)/g)) assert.match(used!, /^(?:\.\/|[\w./-]+@[0-9a-f]{40}$)/, `${f}: ${used}`);
    assert.doesNotMatch(text, /pull_request_target|workflow_run|issue_comment/, f);
    const flow = parse(text) as { permissions?: Record<string, string>; jobs: Record<string, { permissions?: Record<string, string>; steps: { uses?: string; run?: string; with?: Record<string, unknown> }[] }> };
    assert.ok(flow.permissions, `${f}: without this line the token gets what the repository's settings say`);
    assert.ok(!Object.values(flow.permissions).includes('write'), `${f}: a permission to write belongs to the one job that needs it, not to jobs added later`);
    for (const [name, job] of Object.entries(flow.jobs)) {
      // Otherwise the token stays in .git/config, where every later step can read it.
      for (const s of job.steps) if (/checkout/.test(s.uses ?? '')) assert.equal(s.with?.['persist-credentials'], false, `${f}: ${name}`);
      if ((job.permissions ?? flow.permissions)['id-token'] !== 'write') continue;
      for (const s of job.steps) assert.doesNotMatch(s.run ?? '', /\bnpm (?:ci|install|i|test|run|pack)\b|\bnode [^-]|\bnpx\b/, `${f}: ${name}`);
      if (f === 'release.yml') assert.ok(!job.steps.some((s) => /checkout/.test(s.uses ?? '')), name);
    }
  }
});

test('package: what an install brings along is one fixed version, so a taken-over dependency does not reach the users of a release', () => {
  const read = (f: string) => JSON.parse(readFileSync(join(import.meta.dirname, '..', f), 'utf8'));
  for (const [name, range] of Object.entries(read('package.json').dependencies)) assert.match(range as string, /^\d+\.\d+\.\d+$/, name);
  for (const [name, p] of Object.entries<{ resolved?: string; integrity?: string; hasInstallScript?: boolean }>(read('package-lock.json').packages)) {
    if (name) assert.deepEqual([p.resolved?.startsWith('https://registry.npmjs.org/'), Boolean(p.integrity), p.hasInstallScript], [true, true, undefined], name);
  }
});
