// Prints how many people fetch and look at Vantgate, from public npm data and the GitHub API.
// Usage: node scripts/stats.mjs [--save <file.jsonl>]
// GitHub keeps traffic (views, clones, referrers) for 14 days only, so run this with --save at
// least once a week to keep a history. Traffic needs the GitHub CLI (`gh`) signed in with push
// access to the repository; without it only the public numbers are shown.
// Nothing here reaches any user's machine: these are counts npm and GitHub already keep.

import { execFileSync } from 'node:child_process';
import { appendFileSync } from 'node:fs';

const PKG = 'vantgate';
const REPO = 'bider-web/vantgate';

const npm = async (path) => {
  const res = await fetch(`https://api.npmjs.org/downloads/${path}/${PKG}`);
  const body = await res.json();
  return body.error ? undefined : body;
};

const gh = (path) => {
  try {
    return JSON.parse(execFileSync('gh', ['api', path], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }));
  } catch {
    return undefined;
  }
};

const today = new Date().toISOString().slice(0, 10);
const since = new Date(Date.now() - 30 * 864e5).toISOString().slice(0, 10);
const [week, month, range] = await Promise.all([npm('point/last-week'), npm('point/last-month'), npm(`range/${since}:${today}`)]);
const repo = gh(`repos/${REPO}`) ?? (await fetch(`https://api.github.com/repos/${REPO}`).then((r) => r.json()));
const views = gh(`repos/${REPO}/traffic/views`);
const clones = gh(`repos/${REPO}/traffic/clones`);
const referrers = gh(`repos/${REPO}/traffic/popular/referrers`);
const releases = gh(`repos/${REPO}/releases`) ?? [];

const snapshot = {
  at: new Date().toISOString(),
  npm: {
    lastWeek: week?.downloads ?? null,
    lastMonth: month?.downloads ?? null,
    daily: range?.downloads.filter((d) => d.downloads > 0) ?? [],
  },
  github: {
    stars: repo.stargazers_count,
    forks: repo.forks_count,
    watchers: repo.subscribers_count,
    openIssues: repo.open_issues_count,
    views14d: views ? { count: views.count, uniques: views.uniques } : null,
    clones14d: clones ? { count: clones.count, uniques: clones.uniques } : null,
    referrers: referrers ?? null,
    releaseDownloads: releases.reduce((n, r) => n + r.assets.reduce((m, a) => m + a.download_count, 0), 0),
  },
};

const line = (label, value) => process.stdout.write(`${label.padEnd(26)}${value}\n`);
line('npm downloads, last week', snapshot.npm.lastWeek ?? 'not counted yet (npm adds new packages after a day or two)');
line('npm downloads, last month', snapshot.npm.lastMonth ?? '-');
line('GitHub stars / forks', `${snapshot.github.stars} / ${snapshot.github.forks}`);
line('GitHub views, 14 days', views ? `${views.count} (${views.uniques} people)` : 'needs gh signed in with push access');
line('GitHub clones, 14 days', clones ? `${clones.count} (${clones.uniques} people)` : '-');
if (referrers?.length) line('Top referrers', referrers.slice(0, 5).map((r) => `${r.referrer} ${r.uniques}`).join(', '));
process.stdout.write('npm downloads include CI runs and mirrors, so they are an upper bound, not a count of people.\n');

const at = process.argv.indexOf('--save');
if (at > 0 && process.argv[at + 1]) appendFileSync(process.argv[at + 1], JSON.stringify(snapshot) + '\n');
