// Before a server started with npx, uvx and the like runs, asks the public malware list (OSV, which carries
// the OpenSSF malicious-packages reports) whether that release is known to be malicious. Such code runs the
// moment the server starts, before any message Vantgate could check. Also warns about a release so new that
// nobody may have reported it yet. Only the package's name and version are sent.
// shortcut: the package itself only, not what it depends on; scan a lock file when that is needed.

import { type RunnerPackage, runnerPackages } from './configs.ts';
import { readLimited } from './http.ts';

export interface PackageVerdict {
  /** name@version, as looked up. */
  what: string;
  /** Ids of the malware reports. */
  malware: string[];
  /** Hours since the release was published, when it is younger than NEW_HOURS. */
  newHours?: number;
  /** The malware list could not be asked. */
  unknown?: true;
}

const NEW_HOURS = 72;
const NAME = { npm: /^(?:@[a-z0-9~_.-]+\/)?[a-z0-9~_.-]+$/i, PyPI: /^[a-z0-9][a-z0-9._-]*$/i };

type Json = Record<string, unknown>;
const obj = (v: unknown): Json => (typeof v === 'object' && v !== null ? (v as Json) : {});

async function getJson(doFetch: typeof fetch, url: string, body: unknown, signal: AbortSignal): Promise<Json> {
  const r = await doFetch(url, { signal, redirect: 'error', ...(body ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : {}) });
  if (!r.ok || !r.body) throw new Error('no answer');
  const text = await readLimited(r.body, 32 * 1024 * 1024);
  if (text === undefined) throw new Error('answer too large');
  return obj(JSON.parse(text));
}

/** The release a runner would fetch (the newest one unless it is written down) and when it was published. */
async function release(doFetch: typeof fetch, { ecosystem, name, version: wanted, exact }: RunnerPackage, signal: AbortSignal): Promise<{ version?: string; at?: number }> {
  if (ecosystem === 'npm') {
    const d = await getJson(doFetch, `https://registry.npmjs.org/${name.replace('/', '%2f')}`, undefined, signal);
    const tags = obj(d['dist-tags']);
    const version = exact ? wanted!.replace(/^v/, '') : (tags[wanted ?? 'latest'] ?? tags.latest);
    return typeof version === 'string' ? { version, at: Date.parse(String(obj(d.time)[version])) } : {};
  }
  const d = await getJson(doFetch, `https://pypi.org/pypi/${name}/${exact ? `${wanted}/` : ''}json`, undefined, signal);
  const file = obj(Array.isArray(d.urls) ? d.urls[0] : undefined);
  return { version: String(obj(d.info).version), at: Date.parse(String(file.upload_time_iso_8601)) };
}

/** Looks up every package a server command would fetch. Empty when the command is not a package runner. */
export async function checkPackages(cmd: string[], { doFetch = fetch, timeoutMs = 5000, now = Date.now() }: { doFetch?: typeof fetch; timeoutMs?: number; now?: number } = {}): Promise<PackageVerdict[]> {
  return Promise.all(
    runnerPackages(cmd)
      .filter((p) => p.ecosystem !== 'image' && NAME[p.ecosystem].test(p.name))
      .map(async (p) => {
        const { name } = p;
        const signal = AbortSignal.timeout(timeoutMs);
        // An exact version is looked up at once; the registry is then only asked for its age.
        const ask = async (version: string | undefined): Promise<string[]> => {
          const vulns = (await getJson(doFetch, 'https://api.osv.dev/v1/query', { package: { ecosystem: p.ecosystem, name }, version }, signal)).vulns;
          return (Array.isArray(vulns) ? vulns.map(obj) : []).filter((v) => !v.withdrawn).flatMap((v) => [v.id, ...(Array.isArray(v.aliases) ? v.aliases : [])].filter((id): id is string => typeof id === 'string' && /^MAL-[\d-]+$/.test(id)).slice(0, 1));
        };
        const known = release(doFetch, p, signal).catch((): { version?: string; at?: number } => ({}));
        const version = p.exact ? p.version!.replace(/^v/, '') : (await known).version;
        const verdict: PackageVerdict = { what: version ? `${name}@${version}` : name, malware: [] };
        if (version === undefined) return { ...verdict, unknown: true as const };
        try {
          verdict.malware = await ask(version);
        } catch {
          verdict.unknown = true;
        }
        const hours = (now - ((await known).at ?? NaN)) / 36e5;
        if (hours < NEW_HOURS) verdict.newHours = Math.max(0, Math.floor(hours));
        return verdict;
      }),
  );
}
