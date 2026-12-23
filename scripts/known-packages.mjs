// Makes presets/known-packages.br: the most used packages of npm, PyPI and crates.io, each checked with its registry to be
// there and older than 30 days. Vantgate goes by it when a registry does not answer (src/listed.ts). Run before a release: node scripts/known-packages.mjs
// Where the names come from and their licences: presets/known-packages.md, which ships next to the list. A new source has to state its licence.
import { writeFileSync } from 'node:fs';
import { brotliCompressSync } from 'node:zlib';
import { lookUp } from '../src/invented.ts';

const get = async (url) => {
  let r;
  for (let wait = 5; (r = await fetch(url, { headers: { 'user-agent': 'vantgate' } })).status === 429 && wait < 100; wait *= 2) await new Promise((next) => setTimeout(next, wait * 1000));
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return r.text();
};
const each = (n, todo, f) => Promise.all(Array.from({ length: n }, async () => {
  for (let x; (x = todo.pop()); ) await f(x);
}));
/** The names that most packages of others depend on, counted from what the registry says of `next` and, two steps along, of what those depend on. */
async function mostNamed(next, depsOf, steps = 2) {
  const seen = new Set();
  const usedBy = new Map();
  for (let step = 0; step < steps; step++) {
    const todo = [...next].filter((n) => !seen.has(n));
    next = new Set();
    await each(40, todo, async (name) => {
      seen.add(name);
      for (const dep of await depsOf(name).catch(() => [])) { // one that does not answer is only one vote less
        next.add(dep);
        // An npm scope has one vote, so that one owner cannot vote a name in.
        usedBy.set(dep, (usedBy.get(dep) ?? new Set()).add(name.startsWith('@') ? name.split('/')[0] : name));
      }
    });
  }
  return [...usedBy].sort((a, b) => b[1].size - a[1].size || (a[0] < b[0] ? -1 : 1)).map(([name]) => name);
}
const NPM = 'https://registry.npmjs.org/';
const popular = new Set(); // where the count starts: what npm's own search says is popular
await each(1, 'react vue angular svelte node typescript babel webpack vite rollup eslint prettier test jest cli http server css util types aws graphql database markdown date stream parser'.split(' '), async (word) => {
  for (const o of JSON.parse(await get(`${NPM}-/v1/search?text=${word}&size=250&popularity=1.0&quality=0.0&maintenance=0.0`)).objects) popular.add(o.package.name);
});
const npmDeps = async (name) => {
  const p = JSON.parse(await get(`${NPM}${name.replace('/', '%2F')}/latest`));
  return Object.entries({ ...p.peerDependencies, ...p.devDependencies, ...p.dependencies }).flatMap(([dep, range]) => (/[:/]/.test(range) ? [] : [dep]));
};
// The index cargo itself reads. It starts from large programs and libraries of different kinds.
const RUST = 'axum actix-web rocket tauri bevy leptos dioxus yew sqlx diesel sea-orm polars tonic clap reqwest candle-core wgpu ratatui iced egui nu-cli cargo ripgrep wasm-pack tantivy surrealdb libp2p rustls solana-sdk substrate-wasm-builder embassy-executor pyo3 napi swc_core deno_core gix kube aws-sdk-s3 opentelemetry criterion'.split(' ');
const crate = async (name) => {
  const dir = name.length < 3 ? name.length : name.length === 3 ? `3/${name[0]}` : `${name.slice(0, 2)}/${name.slice(2, 4)}`;
  return (await get(`https://index.crates.io/${dir}/${name}`.toLowerCase())).trim().split('\n').map((l) => JSON.parse(l)); // a line for each version
};
const crateDeps = async (name) => (await crate(name)).at(-1).deps.filter((d) => !d.registry).map((d) => d.package ?? d.name);
// By the index too: crates.io asks programs not to send its API more than one request a second.
const crateFact = async (name) => (Date.now() - Date.parse((await crate(name))[0].pubtime) > 30 * 864e5 ? 'ok' : 'new');
// A release whose licence was read on its Zenodo page; name the same one in presets/known-packages.md.
const PYPI_LIST = '2026.10.1';
// What a shorter list costs: 1,000 names of PyPI in place of 2,500 save 6 KB, and 68 public Python projects ask 55 times more when the registry is away.
const lists = {
  npm: (await mostNamed(popular, npmDeps)).slice(0, 3000),
  PyPI: JSON.parse(await get(`https://raw.githubusercontent.com/hugovk/top-pypi-packages/${PYPI_LIST}/top-pypi-packages.min.json`)).rows.slice(0, 2500).map((r) => r.project),
  'crates.io': [...new Set([...RUST, ...(await mostNamed(new Set(RUST), crateDeps, 5))])].slice(0, 500),
};
for (const ecosystem of Object.keys(lists)) {
  const todo = lists[ecosystem];
  const good = [];
  await each(12, todo, async (name) => {
    const fact = await (ecosystem === 'crates.io' ? crateFact(name).catch(() => 'unknown') : lookUp(fetch, { ecosystem, name }, Date.now(), 30_000));
    if (fact === 'ok') good.push(name);
    else console.error(`left out: ${name} (${ecosystem}): ${fact}`);
  });
  lists[ecosystem] = good;
}
// Sorted, each name without what it shares with the one before it; the character in front counts that, '0' for nothing (src/listed.ts reads it).
const short = (names) => names.map((n) => n.toLowerCase()).sort().map((n, i, all) => {
  let same = 0;
  while (same < 60 && i && same < n.length && n[same] === all[i - 1][same]) same++;
  return String.fromCharCode(48 + same) + n.slice(same);
});
const text = Object.entries(lists).map(([ecosystem, names]) => [ecosystem, ...short(names)].join('\n')).join('\n\n');
const packed = brotliCompressSync(text);
writeFileSync(new URL('../presets/known-packages.br', import.meta.url), packed);
console.error(`${Object.values(lists).map((l) => l.length).join(' + ')} names, ${packed.length} bytes`);
