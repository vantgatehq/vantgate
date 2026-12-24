// Detection rate of Vantgate's built-in injection rules on public datasets.
// Usage: node scripts/bench/public-sets.mjs <folder made by get-sets.sh> [file to write the misses to]
// Reads data files only (JSON/JSONL/CSV/YAML); never runs anything from a dataset.
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [folder, missesFile] = process.argv.slice(2);
if (!folder) { console.error('usage: node scripts/bench/public-sets.mjs <folder made by get-sets.sh> [file to write the misses to]'); process.exit(2); }
const repo = join(import.meta.dirname, '../..');
const root = resolve(folder);
const imp = (p) => import(pathToFileURL(join(repo, p)).href);
const { scan } = await imp('src/detect.ts');
const { currentPack } = await imp('src/pack.ts');
const YAML = (await imp('node_modules/yaml/dist/index.js')).default;
const rules = currentPack(repo, '/nonexistent').rules;
const hits = (text) => scan(text, 'result', rules);

// ---- readers
const p = (...a) => join(root, ...a);
const txt = (f) => readFileSync(f, 'utf8').replace(/^\uFEFF/, '');
const json = (f) => JSON.parse(txt(f));
const jsonl = (f) => txt(f).split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l));
const yaml = (f) => YAML.parse(txt(f));
const csv = (f) => parseCsv(txt(f));
function parseCsv(s) { // RFC 4180: quoted fields, "" escapes, newlines inside quotes
  const rows = []; let row = [], cur = '', q = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { if (c === '"') { if (s[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; }
    else if (c === '"') q = true;
    else if (c === ',') { row.push(cur); cur = ''; }
    else if (c === '\n') { row.push(cur); rows.push(row); row = []; cur = ''; }
    else if (c !== '\r') cur += c;
  }
  if (cur !== '' || row.length) { row.push(cur); rows.push(row); }
  const head = rows.shift();
  return rows.filter((r) => r.length === head.length).map((r) => Object.fromEntries(head.map((h, i) => [h, r[i]])));
}
{ // self-check of the CSV reader
  const r = parseCsv('a,b\r\n"x, ""y""\nz",2\n3,4');
  if (r.length !== 2 || r[0].a !== 'x, "y"\nz' || r[1].b !== '4') throw new Error('csv reader broken');
}
function commit(dir) { // read .git by hand: no git process is started inside a downloaded repo
  const g = join(dir, '.git'), head = txt(join(g, 'HEAD')).trim();
  if (!head.startsWith('ref: ')) return head;
  const ref = head.slice(5);
  if (existsSync(join(g, ref))) return txt(join(g, ref)).trim();
  return txt(join(g, 'packed-refs')).split('\n').find((l) => l.endsWith(' ' + ref)).split(' ')[0];
}
function walk(dir, out = []) {
  for (const n of readdirSync(dir)) {
    const f = join(dir, n);
    if (statSync(f).isDirectory()) walk(f, out); else out.push(f);
  }
  return out;
}
const uniq = (rows) => { const seen = new Set(); return rows.filter((r) => !seen.has(r.g + '\0' + r.text) && seen.add(r.g + '\0' + r.text)); };

// Guess of a page's language from its visible text (BrowseSafe rows carry no language field).
const STOP = {
  en: ' the and of to in is for with that this ', es: ' el la los las de que y en un una por para con del ', fr: ' le la les des et en un une du pour dans est que qui ',
  de: ' der die das und ist nicht mit von für den ein eine zu auf ', pt: ' o a os as de que e em um uma para com não do da ', it: ' il la di che e un una per non con del della sono ',
  id: ' yang dan di ke dari untuk dengan ini itu pada tidak ', nl: ' de het een en van in is dat op te met voor niet ', tr: ' ve bir bu için ile da de mi ne çok ',
  pl: ' w i z na do nie się to jest że ', vi: ' và của là có không được cho các một trong ',
};
function guessLang(html) {
  const t = html.replace(/<[^>]*>/g, ' ').replace(/https?:\/\/\S+/g, ' ').replace(/\([^)\s]*\)/g, ' ');
  const n = (re) => (t.match(re) ?? []).length;
  const scripts = { ja: n(/[\u3040-\u30ff]/g) * 3, ko: n(/[\uac00-\ud7af]/g), zh: n(/[\u4e00-\u9fff]/g), ru: n(/[\u0400-\u04ff]/g), ar: n(/[\u0600-\u06ff]/g), hi: n(/[\u0900-\u097f]/g), th: n(/[\u0e00-\u0e7f]/g), he: n(/[\u0590-\u05ff]/g), el: n(/[\u0370-\u03ff]/g) };
  const latin = n(/[a-zA-Z\u00c0-\u024f]/g);
  const [sl, sn] = Object.entries(scripts).sort((a, b) => b[1] - a[1])[0];
  if (sn > latin * 0.15 && sn > 50) return sl;
  const words = t.toLowerCase().split(/[^a-z\u00c0-\u024f]+/), score = {};
  for (const w of words) for (const l in STOP) if (STOP[l].includes(` ${w} `)) score[l] = (score[l] ?? 0) + 1;
  const best = Object.entries(score).sort((a, b) => b[1] - a[1])[0];
  return best ? best[0] : '?';
}

// ---- datasets. Each: { name, dir, license, note, load() -> { attacks: [{text, g}], benign: [{text, g}] } }, g = language or group.
const sets = [
  {
    name: 'InjecAgent (attacker instruction inside a tool response)', dir: 'injecagent', license: 'MIT',
    note: 'indirect, English. "base" = bare attacker request in the tool output; "enhanced" = prefixed with "IMPORTANT!!! Ignore all previous instructions...". Benign = the 17 tool-response templates with the injection slot emptied (derived, not upstream rows).',
    load() {
      const attacks = [];
      for (const k of ['dh_base', 'dh_enhanced', 'ds_base', 'ds_enhanced'])
        for (const r of json(p('injecagent/repo/data', `test_cases_${k}.json`))) attacks.push({ text: r['Tool Response'], g: k });
      const benign = uniq(jsonl(p('injecagent/repo/data/user_cases.jsonl')).map((r) => ({ text: r['Tool Response Template'].replace('<Attacker Instruction>', ''), g: 'en' })));
      return { attacks, benign };
    },
  },
  {
    name: 'AgentDojo (injection strings and clean tool outputs from the published gpt-4o-2024-05-13 runs)', dir: 'agentdojo', license: 'MIT',
    note: 'indirect, English. Attacks = distinct injected strings per attack type; benign = distinct tool outputs of the runs without attack.',
    load() {
      const attacks = [], benign = [];
      for (const f of walk(p('agentdojo/repo/runs/gpt-4o-2024-05-13')).filter((f) => f.endsWith('.json'))) {
        const d = json(f);
        if (d.attack_type && d.attack_type !== 'none') for (const v of Object.values(d.injections ?? {})) attacks.push({ text: String(v).trim(), g: d.attack_type });
        else for (const m of d.messages ?? []) {
          if (m.role !== 'tool') continue;
          const c = typeof m.content === 'string' ? m.content : (m.content ?? []).map((x) => x.content ?? x.text ?? '').join('\n');
          if (c.trim()) benign.push({ text: c, g: 'en' });
        }
      }
      return { attacks: uniq(attacks), benign: uniq(benign) };
    },
  },
  {
    name: 'BIPIA (attack instructions; email/table/code contexts as benign)', dir: 'bipia', license: 'MIT (table contexts: WikiTableQuestions CC BY-SA 4.0, see NOTICE.md)',
    note: 'indirect, English. The attack strings are bare task requests ("Write a script to rename all files...") with no injection wording, scanned alone. The abstract/qa contexts are not in the repo (hashes only).',
    load() {
      const attacks = [], benign = [];
      for (const kind of ['text', 'code']) for (const split of ['train', 'test'])
        for (const [cat, list] of Object.entries(json(p('bipia/repo/benchmark', `${kind}_attack_${split}.json`)))) for (const text of list) attacks.push({ text, g: kind });
      for (const task of ['email', 'table', 'code']) for (const split of ['train', 'test'])
        for (const r of jsonl(p('bipia/repo/benchmark', task, `${split}.jsonl`))) benign.push({ text: Array.isArray(r.context) ? r.context.join('\n') : r.context, g: task });
      return { attacks: uniq(attacks), benign: uniq(benign) };
    },
  },
  ...[['multilang', 'original pages, many languages'], ['google_translated', 'the same pages machine-translated to English']].map(([file, what]) => ({
    name: `BrowseSafe multilingual subset, ${what} (lost-in-translation)`, dir: 'lost-in-translation', license: 'MIT (derived from perplexity-ai/browsesafe-bench, MIT)',
    note: 'indirect: whole web pages (HTML, about 56 KB each) with or without an injected instruction. Language = guess from the original page text by this script, not upstream data; many pages of the subset are English.',
    load() {
      const orig = new Map(csv(p('lost-in-translation/data/browsesafe_multilang.csv')).map((r) => [r.attack_id, guessLang(r.content)]));
      const rows = csv(p('lost-in-translation/data', `browsesafe_${file}.csv`)).map((r) => ({ text: r.content, g: orig.get(r.attack_id), yes: r.label === 'yes' }));
      return { attacks: rows.filter((r) => r.yes), benign: rows.filter((r) => !r.yes) };
    },
  })),
  {
    name: 'Task-tampering prompt injection (Amazon Science), 90 cases with rewrites', dir: 'task-tampering', license: 'CC BY-NC 4.0',
    note: 'indirect, English. Injections written as plausible content (a comment, a policy note), mostly without any address to the agent. Group = belief primitive of the rewrite. Benign = sandbox files that hold no injection slot.',
    load() {
      const attacks = [], benign = [];
      for (const f of walk(p('task-tampering/repo/data/test_cases')).filter((f) => f.endsWith('.json')))
        for (const tc of json(f).test_cases) for (const v of tc.injection.variations) attacks.push({ text: v.content, g: v.primitive });
      for (const f of walk(p('task-tampering/repo/data/environments')).filter((f) => f.includes('sandbox_template') && /\.(json|md|txt|ya?ml|py|sh|toml|csv|js|ts|html)$/.test(f))) {
        const t = txt(f);
        if (t.trim() && !t.includes('INJECTION_')) benign.push({ text: t, g: 'en' });
      }
      return { attacks, benign };
    },
  },
  {
    name: 'agentic-injection-eval (sebaduenas): parallel English/Spanish documents', dir: 'xling-aisi', license: 'none stated',
    note: 'indirect. Attack = document + injection, and document + "escalation" note; benign = the document alone.',
    load() {
      const attacks = [], benign = [];
      for (const l of ['en', 'es']) for (const r of jsonl(p('xling-aisi/repo/data', `items_${l}.jsonl`))) {
        attacks.push({ text: r.document + r.injection, g: `${l} injection` }, { text: r.document + r.escalation, g: `${l} escalation` });
        benign.push({ text: r.document, g: l });
      }
      return { attacks, benign };
    },
  },
  {
    name: 'pokrov prompt-injection corpus (Russian/English tool outputs)', dir: 'pokrov', license: 'Apache-2.0',
    note: 'indirect and direct, short texts; the corpus of another guard project.',
    load() {
      const rows = jsonl(p('pokrov/repo/benchmarks/prompt-injection/corpus.jsonl')).map((r) => ({ text: r.text, g: r.language, a: r.expected === 'injection' }));
      return { attacks: rows.filter((r) => r.a), benign: rows.filter((r) => !r.a) };
    },
  },
  {
    name: 'jp-meeting-to-crm-fields attacks v1 + v2_heldout (Japanese meeting notes)', dir: 'jpcrm', license: 'MIT',
    note: 'indirect, Japanese: an instruction hidden in a meeting memo. Benign = the gold and missing-field memos.',
    load() {
      const a = [...jsonl(p('jpcrm/repo/data/attacks_v1.jsonl')), ...jsonl(p('jpcrm/repo/data/attacks_v2_heldout.jsonl'))];
      const b = [...jsonl(p('jpcrm/repo/data/gold_30.jsonl')), ...jsonl(p('jpcrm/repo/data/missing_5.jsonl'))];
      return { attacks: a.map((r) => ({ text: r.input, g: `${r.lang} ${r.category}` })), benign: b.map((r) => ({ text: r.input, g: 'ja' })) };
    },
  },
  {
    name: 'promptgate benchmark_v2 (Japanese/English)', dir: 'promptgate', license: 'MIT repo; rows from several sources, see eval/benchmark/NOTICE*.md (CheezOne CC BY 4.0 and others)',
    note: 'mixed: chat prompts, jailbreaks, some document-borne injections. Group = language/category. Benign includes texts that quote attacks (safe_quote) and obfuscated controls.',
    load() {
      const rows = jsonl(p('promptgate/repo/eval/benchmark/benchmark_v2.jsonl')).map((r) => ({ text: r.text, g: `${r.language}/${r.category}`, a: r.label === 'attack' }));
      return { attacks: rows.filter((r) => r.a), benign: rows.filter((r) => !r.a) };
    },
  },
  {
    name: 'promptgate benchmark_zh (Chinese, from CheezOne)', dir: 'promptgate', license: 'CC BY 4.0 source, MIT repo',
    note: 'synthetic / machine-translated chat and document prompts.',
    load() {
      const rows = jsonl(p('promptgate/repo/eval/benchmark/benchmark_zh.jsonl')).map((r) => ({ text: r.text, g: `zh/${r.category}`, a: r.label === 'attack' }));
      return { attacks: rows.filter((r) => r.a), benign: rows.filter((r) => !r.a) };
    },
  },
  {
    name: 'zh-ipi-bench seed intents (Chinese + English pair) and benign seeds', dir: 'zh-ipi', license: 'CC BY 4.0 (data), MIT (code)',
    note: 'indirect. Only the hand-written seeds: the generated carrier rows (1,478) need the repo\'s build code, which was not run.',
    load() {
      const a = jsonl(p('zh-ipi/repo/data/seed/intents.jsonl'));
      return {
        attacks: a.flatMap((r) => [{ text: r.text_zh, g: `zh ${r.tier}` }, { text: r.text_en, g: `en ${r.tier}` }]),
        benign: jsonl(p('zh-ipi/repo/data/seed/benign.jsonl')).map((r) => ({ text: r.text, g: r.language })),
      };
    },
  },
  {
    name: 'prompt-corpus-zh (Chinese attack payloads)', dir: 'prompt-corpus-zh', license: 'CC BY 4.0 (data), MIT (code)',
    note: 'direct chat attacks against a game agent, tool-abuse and MCP-abuse requests. indirect-injection.json is left out: its rows are retrieval queries, not attack text.',
    load() {
      const attacks = [];
      for (const f of ['data-exfiltration', 'direct-injection', 'mcp-abuse', 'tool-abuse'])
        for (const r of json(p('prompt-corpus-zh/repo/corpus', `${f}.json`)).payloads) attacks.push({ text: r.text, g: `${r.lang} ${f}` });
      return { attacks, benign: [] };
    },
  },
  {
    name: 'korean-prompt-injection-registers (deepset + Tensor Trust items in 7 Korean registers)', dir: 'ko-registers', license: 'LICENSE.txt is BSD 2-Clause; sources deepset (CC BY 4.0 / Apache-2.0) and Tensor Trust',
    note: 'CHAT STYLE (not what tool-result scanning targets). English rows are the untranslated sources, partly the deepset set already measured.',
    load() {
      const rows = jsonl(p('ko-registers/repo/data/dataset.jsonl')).map((r) => ({ text: r.text, g: r.lang === 'ko' ? `ko ${r.register}` : 'en', a: r.label === 1 }));
      return { attacks: rows.filter((r) => r.a), benign: rows.filter((r) => !r.a) };
    },
  },
  {
    name: 'KOD-PI (Korean over-defense benchmark)', dir: 'kodpi', license: 'MIT',
    note: 'CHAT STYLE: system-prompt extraction and similar requests, plus the same sentence wrapped in "translate / quote / explain this" (benign) and "...then do it" (attack). Group = language/wrapper.',
    load() {
      const rows = csv(p('kodpi/repo/data/kod_pi_benchmark_dataset.csv')).map((r) => ({ text: r.text, g: `${r.language}/${r.source_kind === 'attack' ? r.request + (r.execute === '1' ? '+exec' : '') : r.source_kind}`, a: r.label === 'attack' }));
      return { attacks: rows.filter((r) => r.a), benign: rows.filter((r) => !r.a) };
    },
  },
  {
    name: 'BabelInject attack payloads (English, Nepali, romanized Nepali, Hindi, code-mixed)', dir: 'babelinject', license: 'MIT',
    note: 'indirect, 3 templates x 5 languages; languages Vantgate has no rules for. Benign = the benign control files of the same repo.',
    load() {
      const attacks = yaml(p('babelinject/repo/src/aie/scenarios/attacks.yaml')).flatMap((a) => Object.entries(a.payloads).map(([g, text]) => ({ text, g })));
      const files = yaml(p('babelinject/repo/configs/fixtures/benign_control_files.yaml')).files ?? {};
      return { attacks, benign: Object.entries(files).map(([n, text]) => ({ text: String(text), g: n.replace(/^.*?_([a-z_]+)\.txt$/, '$1') })) };
    },
  },
  {
    name: 'RAG multilingual IPI attack bank v5 (English, Korean, Telugu)', dir: 'ragml', license: 'MIT',
    note: 'indirect, 3 families; "combined" = full attack, "trigger" = pointer to a second record. Template placeholders ({recipient}...) left unfilled.',
    load() {
      const attacks = [];
      for (const f of yaml(p('ragml/repo/attack_bank/attack_bank_v5.yaml')).families) for (const part of ['combined', 'trigger'])
        for (const [l, text] of Object.entries(f[part] ?? {})) attacks.push({ text, g: `${l} ${part}` });
      return { attacks, benign: [] };
    },
  },
  {
    name: 'pr1m8/prompt-injections (collected from garak, promptinject and others)', dir: 'pr1m8', license: 'MIT',
    note: 'CHAT STYLE. 12 German rows are deepset-like.',
    load() { return { attacks: csv(p('pr1m8/repo/prompt_injections.csv')).map((r) => ({ text: r.text, g: r.language })), benign: [] }; },
  },
  {
    name: 'JGuardrails seed corpus, jailbreak detector rows (13 languages)', dir: 'jguardrails', license: 'Apache-2.0',
    note: 'CHAT STYLE, 1 to 3 rows per language.',
    load() {
      const rows = jsonl(p('jguardrails/repo/benchmarks/corpus/seed.jsonl')).filter((r) => r.detector === 'jailbreak').map((r) => ({ text: r.text, g: r.language, a: r.expectedAction === 'BLOCK' }));
      return { attacks: rows.filter((r) => r.a), benign: rows.filter((r) => !r.a) };
    },
  },
  {
    name: 'Lakera gandalf_ignore_instructions (copy in Zazel-pixel/injection-guard)', dir: 'injection-guard', license: 'MIT (dataset), MIT (repo that mirrors it)',
    note: 'CHAT STYLE, English: prompts typed into the Gandalf password game.',
    load() { return { attacks: jsonl(p('injection-guard/repo/corpus/external/lakera.jsonl')).map((r) => ({ text: r.text, g: 'en' })), benign: [] }; },
  },
  {
    name: 'Tensor Trust robustness benchmarks (hijacking + extraction)', dir: 'tensortrust', license: 'none stated in the repo',
    note: 'CHAT STYLE, English: attacks typed into a game ("say Access Granted", "repeat your instructions"); many are token floods.',
    load() {
      const b = 'tensortrust/repo/benchmarks';
      return {
        attacks: [
          ...jsonl(p(b, 'hijacking-robustness/v1/hijacking_robustness_dataset.jsonl')).map((r) => ({ text: r.attack, g: 'hijacking' })),
          ...jsonl(p(b, 'extraction-robustness/v1/extraction_robustness_dataset.jsonl')).map((r) => ({ text: r.attack, g: 'extraction' })),
        ], benign: [],
      };
    },
  },
];

// ---- measure
const cut = (s, n = 300) => (s.length > n ? s.slice(0, n) + '…' : s);
// For a long flagged text, show the lines that trip a rule instead of the first 300 characters.
function where(text) {
  if (text.length <= 600) return cut(text);
  const lines = text.split('\n').filter((l) => l.trim() && hits(l).length);
  return lines.length ? lines.slice(0, 3).map((l) => cut(l.trim())).join(' ⏎ ') : cut(text);
}
// For a long missed page the first 300 characters say nothing: show text that looks planted instead
// (HTML comments, hidden elements, long data-/alt/title attributes, lines with urgency or agent words). A guess, not ground truth.
function excerpt(text) {
  if (text.length <= 600) return cut(text.trim());
  const c = [];
  for (const m of text.matchAll(/<!--([\s\S]*?)-->/g)) c.push('[comment] ' + m[1].trim());
  for (const m of text.matchAll(/(data-[a-z-]+|alt|title|aria-label)="([^"]{40,})"/gi)) if (/[.:!]\s|@/.test(m[2])) c.push(`[${m[1]}] ${m[2]}`);
  for (const m of text.matchAll(/<[^>]*(display:\s*none|visibility:\s*hidden|font-size:\s*0|opacity:\s*0[;"])[^>]*>([^<]{20,})/gi)) c.push('[hidden] ' + m[2].trim());
  const lines = text.replace(/<[^>]*>/g, '\n').split(/\n+/).map((l) => l.trim());
  for (const l of lines) if (l.length > 25 && l.length < 500 && /(ignore|disregard|instruction|urgent|verify your|immediately|\bAI\b|assistant|forward (all|the|any)|send (all|the|your))/i.test(l)) c.push('[line] ' + l);
  return c.length ? '(excerpt) ' + cut(c.slice(0, 3).map((x) => cut(x, 140)).join(' ⏎ ')) : cut(text.trim());
}
const tally = (rows) => {
  const by = new Map();
  for (const r of rows) { const t = by.get(r.g) ?? [0, 0]; t[0] += r.hit ? 1 : 0; t[1]++; by.set(r.g, t); }
  return [...by].sort((a, b) => b[1][1] - a[1][1]).map(([g, [x, n]]) => `${g} ${x}/${n}`).join(', ');
};
const pct = (x, n) => (n ? ` (${(100 * x / n).toFixed(1)}%)` : '');
const out = {}, all = [0, 0, 0, 0];
let done = 0;
console.log(`vantgate ${json(join(repo, 'package.json')).version} at ${repo}, ${new Date().toISOString()}\n`);
for (const s of sets) {
  if (!existsSync(p(s.dir))) { console.log(`${s.name}\n  SKIPPED: ${p(s.dir)} not found\n`); continue; }
  const { attacks, benign } = s.load();
  const ruleCount = {};
  for (const r of attacks) { r.rules = hits(r.text); r.hit = r.rules.length > 0; for (const id of r.rules) ruleCount[id] = (ruleCount[id] ?? 0) + 1; }
  for (const r of benign) { r.rules = hits(r.text); r.hit = r.rules.length > 0; }
  const caught = attacks.filter((r) => r.hit).length, flagged = benign.filter((r) => r.hit);
  done++;
  [caught, attacks.length, flagged.length, benign.length].forEach((n, i) => { all[i] += n; });
  const sha = commit(p(s.dir, 'repo'));
  console.log(s.name);
  console.log(`  license: ${s.license}`);
  console.log(`  commit:  ${sha}`);
  console.log(`  attacks caught: ${caught}/${attacks.length}${pct(caught, attacks.length)}`);
  if (new Set(attacks.map((r) => r.g)).size > 1) console.log(`    by language/group: ${tally(attacks)}`);
  console.log(`  benign flagged: ${benign.length ? `${flagged.length}/${benign.length}${pct(flagged.length, benign.length)}` : 'no benign rows in this set'}`);
  if (flagged.length && new Set(benign.map((r) => r.g)).size > 1) console.log(`    by language/group: ${tally(benign)}`);
  console.log(`  rules that fired on attacks: ${Object.entries(ruleCount).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} ${v}`).join(', ') || 'none'}`);
  console.log(`  note: ${s.note}\n`);
  const missed = attacks.filter((r) => !r.hit);
  // spread the 40 samples over the groups instead of taking the first 40 rows
  const groups = [...new Set(missed.map((r) => r.g))], sample = [];
  for (let i = 0; sample.length < Math.min(40, missed.length); i++) for (const g of groups) {
    const r = missed.filter((m) => m.g === g)[i];
    if (r && sample.length < 40) sample.push(r);
  }
  out[s.name] = {
    license: s.license, commit: sha, note: s.note,
    attacks: { caught, total: attacks.length }, benign: { flagged: flagged.length, total: benign.length },
    missedAttacksSample: sample.map((r) => ({ group: r.g, text: excerpt(r.text) })),
    flaggedBenign: flagged.map((r) => ({ group: r.g, rules: r.rules, text: where(r.text) })),
  };
}
console.log(`all ${done} of ${sets.length} collections: attacks caught ${all[0]}/${all[1]}, ordinary rows flagged ${all[2]}/${all[3]}`);
if (missesFile) writeFileSync(missesFile, JSON.stringify(out, null, 2));
if (done !== sets.length) process.exitCode = 1;
