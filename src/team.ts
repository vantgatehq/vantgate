// Team policy: an admin signs one policy with the team's own Ed25519 key, and every member's
// Vantgate uses it in place of the local policy file. Members trust only the public key they
// joined with, so whoever hosts the file (a shared drive, a git repo, a web server) cannot change
// the rules, and an older signed policy is refused so nobody can roll the team back.
// No server of ours is involved: the admin publishes the signed file wherever the team can read it.

import { createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { isNewer, keyId, verifySigned } from './pack.ts';
import { loadPolicy, parsePolicy, type Policy } from './policy.ts';

export interface TeamConfig {
  /** The team's raw Ed25519 public key (base64). */
  key: string;
  /** Where the signed policy is fetched from: an https URL or a file path. */
  source: string;
  /** This member's name, written into exported logs so the admin can tell members apart. */
  member: string;
}

export interface TeamPolicy {
  team: string;
  version: string;
  created: string;
  policy: string;
}

export const teamFile = (dir: string) => join(dir, 'team.json');
export const teamPolicyFile = (dir: string) => join(dir, 'team-policy.json');

/** A new team key pair: the private key as PEM, the public key as raw base64. */
export function teamKeygen(): { privatePem: string; publicKey: string } {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  return { privatePem: privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(), publicKey: raw.toString('base64') };
}

/** The raw base64 public key that belongs to a private key PEM. */
export function publicKeyOf(privatePem: string): string {
  return createPublicKey(createPrivateKey(privatePem)).export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');
}

/** Signs a policy for the team. The policy is checked first, so a broken one is never published. */
export function signTeamPolicy(team: string, policyYaml: string, privatePem: string, version: string, created = new Date()): string {
  if (!/^[A-Za-z0-9 ._-]{1,64}$/.test(team)) throw new Error('the team name may use letters, digits, spaces, dots, dashes and underscores (at most 64)');
  if (!/^\d{4}\.\d{1,2}\.\d{1,2}(\.\d+)?$/.test(version)) throw new Error('the version must look like 2026.12.19 or 2026.12.19.2');
  parsePolicy(policyYaml);
  const payload = Buffer.from(JSON.stringify({ format: 1, kind: 'team-policy', team, version, created: created.toISOString(), policy: policyYaml }));
  const signature = sign(null, payload, createPrivateKey(privatePem));
  return JSON.stringify({ payload: payload.toString('base64'), signature: signature.toString('base64') }, null, 2) + '\n';
}

/** Checks a signed team policy against the team key; throws with the reason if anything is wrong. */
export function verifyTeamPolicy(text: string, key: string): TeamPolicy {
  const { payload } = verifySigned(text, [key], 'team policy');
  const p = JSON.parse(payload.toString('utf8')) as Record<string, unknown>;
  if (p.format !== 1 || p.kind !== 'team-policy') throw new Error('not a team policy this version of vantgate understands');
  if (typeof p.version !== 'string' || !/^\d{4}\.\d{1,2}\.\d{1,2}(\.\d+)?$/.test(p.version)) throw new Error('team policy version is invalid');
  if (typeof p.policy !== 'string' || typeof p.team !== 'string') throw new Error('team policy is incomplete');
  parsePolicy(p.policy);
  return { team: p.team, version: p.version, created: String(p.created), policy: p.policy };
}

export function readTeam(dir: string): TeamConfig | undefined {
  const f = teamFile(dir);
  if (!existsSync(f)) return undefined;
  const t = JSON.parse(readFileSync(f, 'utf8')) as TeamConfig;
  if (typeof t.key !== 'string' || typeof t.source !== 'string' || typeof t.member !== 'string') throw new Error(`${f} is damaged; run "vantgate team leave" and join again`);
  return t;
}

/** The team policy in use, checked again on every read (fail closed: a bad file stops the caller). */
export function installedTeamPolicy(dir: string, team: TeamConfig): TeamPolicy {
  const f = teamPolicyFile(dir);
  if (!existsSync(f)) throw new Error(`this folder is in a team but has no team policy yet; run "vantgate team update"`);
  try {
    return verifyTeamPolicy(readFileSync(f, 'utf8'), team.key);
  } catch (e) {
    throw new Error(`the team policy ${f} failed its check (${(e as Error).message}); run "vantgate team update"`);
  }
}

/**
 * Stores a newly fetched team policy if it is valid and not older than the one in use.
 * Returns what happened, for the user.
 */
export function installTeamPolicy(dir: string, team: TeamConfig, text: string): string {
  const next = verifyTeamPolicy(text, team.key);
  const f = teamPolicyFile(dir);
  if (existsSync(f)) {
    let now: TeamPolicy | undefined;
    try {
      now = verifyTeamPolicy(readFileSync(f, 'utf8'), team.key);
    } catch {
      // the stored one is broken; the new valid one replaces it
    }
    if (now && now.version === next.version) return `team policy ${now.version} of "${now.team}" is already in use`;
    if (now && !isNewer(next.version, now.version)) throw new Error(`the fetched team policy (${next.version}) is older than the one in use (${now.version}); refused, so the team cannot be rolled back`);
  }
  const tmp = `${f}.${process.pid}.tmp`;
  writeFileSync(tmp, text, { mode: 0o600 });
  renameSync(tmp, f);
  return `team policy ${next.version} of "${next.team}" is now in use`;
}

/** Reads the signed team policy from an https URL or a local file. */
export async function fetchTeamPolicy(source: string): Promise<string> {
  if (/^https:\/\//.test(source)) {
    const res = await fetch(source, { signal: AbortSignal.timeout(30_000) });
    if (!res.ok) throw new Error(`could not download the team policy (HTTP ${res.status})`);
    return res.text();
  }
  if (/^[a-z]+:/i.test(source) && !/^[a-z]:[\\/]/i.test(source)) throw new Error('only https URLs and local files are accepted');
  return readFileSync(source, 'utf8');
}

/**
 * The policy the proxy enforces: the team policy when this folder joined a team, else the local file.
 * shortcut: a team policy replaces the local file whole; per-member additions on top of it come later.
 */
export function effectivePolicy(dir: string, policyFile: string): { policy: Policy; from: string } {
  const team = readTeam(dir);
  if (!team) return { policy: loadPolicy(policyFile), from: policyFile };
  const t = installedTeamPolicy(dir, team);
  return { policy: parsePolicy(t.policy), from: `team "${t.team}" policy ${t.version} (key ${keyId(team.key)})` };
}
