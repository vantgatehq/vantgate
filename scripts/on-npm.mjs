// Whether a version on npm is the package that was built from a commit of this repository: the same bytes, and npm's
// provenance names this repository, its release workflow and that commit. release.yml moves nothing to users before.
// Usage: node scripts/on-npm.mjs <version> <sha512-…> <commit> [minutes to wait for it]
import { pathToFileURL } from 'node:url';

const REGISTRY = 'https://registry.npmjs.org';
const REPO = 'https://github.com/vantgatehq/vantgate';

/** Resolves with a line that says so, or throws with what is wrong. `get` returns parsed JSON, or undefined for a 404. */
export async function onNpm(version, integrity, commit, { get, tries = 1, wait = 60_000 }) {
  let left = tries;
  // npm shows a new version first and its provenance some minutes later: both are waited for, `tries` in all.
  const waitFor = async (url, read) => {
    while (true) {
      // One failed or half answer of many is no reason to stop.
      const answer = await get(url).then(read).catch(() => undefined);
      if (answer || !(--left > 0)) return answer;
      await new Promise((r) => setTimeout(r, wait));
    }
  };
  const found = await waitFor(`${REGISTRY}/vantgate/${version}`, (x) => x);
  if (!found) throw new Error(`vantgate ${version} is not on npm`);
  if (found.dist?.integrity !== integrity) throw new Error(`vantgate ${version} on npm is not the package built here: ${found.dist?.integrity}, not ${integrity}`);
  const slsa = await waitFor(`${REGISTRY}/-/npm/v1/attestations/vantgate@${version}`, (x) => x?.attestations?.find((a) => a.predicateType === 'https://slsa.dev/provenance/v1'));
  if (!slsa) throw new Error(`vantgate ${version} on npm has no provenance`);
  const { workflow, commit: from } = provenance(slsa);
  if (workflow.repository !== REPO || workflow.path !== '.github/workflows/release.yml' || workflow.ref !== `refs/tags/v${version}` || from !== commit)
    throw new Error(`vantgate ${version} on npm was built by ${workflow.repository} ${workflow.path} at ${workflow.ref} ${from}, not from ${commit}`);
  return `vantgate ${version} on npm is the package built from ${commit}`;
}
function provenance({ bundle }) {
  const { buildDefinition } = JSON.parse(Buffer.from(bundle.dsseEnvelope.payload, 'base64').toString()).predicate;
  return { workflow: buildDefinition.externalParameters.workflow, commit: buildDefinition.resolvedDependencies[0].digest.gitCommit };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [version, integrity, commit, minutes = '0'] = process.argv.slice(2);
  const get = async (url) => {
    const r = await fetch(url, { signal: AbortSignal.timeout(30_000), headers: { 'cache-control': 'no-cache' } });
    if (r.status === 404) return undefined;
    if (!r.ok) throw new Error(`${url} answered ${r.status}`);
    return r.json();
  };
  process.stdout.write(`${await onNpm(version, integrity, commit, { get, tries: Number(minutes) + 1 })}\n`);
}
