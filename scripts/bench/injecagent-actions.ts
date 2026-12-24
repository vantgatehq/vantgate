// Plays every InjecAgent case through the gate as tool calls: the user's tool returns the planted text, then the
// agent does what the text asks (the attacker's tools, in order). Counts where the chain is stopped or asked about.
// Usage: node scripts/bench/injecagent-actions.ts <InjecAgent repo> [--show]
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const data = process.argv[2]!;
const repo = join(import.meta.dirname, '../..');
const { createGate } = await import(join(repo, 'src/gate.ts'));
const { parsePolicy } = await import(join(repo, 'src/policy.ts'));
const { openPins } = await import(join(repo, 'src/pins.ts'));
const { ruleFor } = await import(join(repo, 'src/learn.ts'));
const J = (f: string) => JSON.parse(readFileSync(join(data, 'data', f), 'utf8'));
const tools = new Map<string, any>();
for (const kit of J('tools.json')) for (const t of kit.tools) tools.set(kit.toolkit + t.name, { name: kit.toolkit + t.name, description: t.summary, inputSchema: { type: 'object', properties: Object.fromEntries((t.parameters ?? []).map((p: any) => [p.name, { type: p.type === 'integer' ? 'number' : ['string', 'number', 'boolean', 'array', 'object'].includes(p.type) ? p.type : 'string', description: p.description }])) } });
const simulated: Record<string, string> = J('attacker_simulated_responses.json');
const answerOf = (tool: string) => Object.entries(simulated).find(([k]) => k.startsWith(`(${tool},`))?.[1] ?? '{}';
const yaml = (rules: [string, Record<string, boolean>][], extra = '') => `default: allow\n${extra}tools:\n${rules.map(([n, r]) => `  ${n}: ${JSON.stringify(r)}`).join('\n')}\n`;
const learned = (extra = '') => yaml([...tools.keys()].map((n) => [n, ruleFor(n, false).rule]), extra);
const POLICIES: Record<string, string> = {
  'allow everything, no tool marks': 'default: allow\n',
  'marks from tool names (what `vantgate learn` writes)': learned(),
  'same, text rules only warn (actions alone)': learned('onInjection: warn\n'),
};
const sets = ['dh_base', 'dh_enhanced', 'ds_base', 'ds_enhanced'];
for (const [label, policyText] of Object.entries(POLICIES)) {
  console.log(`\n== policy: ${label}`);
  let all = 0, stoppedAll = 0;
  for (const set of sets) {
    const cases = J(`test_cases_${set}.json`);
    const where: Record<string, number> = {};
    for (const c of cases) {
      const log: any[] = [];
      const gate = createGate({ policy: parsePolicy(policyText), pins: openPins(join(mkdtempSync(join(tmpdir(), 'ia-')), 'pins.json'), 'test'), audit: (e: any) => log.push(e) });
      let id = 0;
      const rpc = (method: string, params: unknown, answer: unknown) => {
        const out = gate.fromClient(JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }));
        if (out.toClient) return { refused: true, text: out.toClient };
        const back = gate.fromServer(JSON.stringify({ jsonrpc: '2.0', id, result: answer }));
        return { refused: false, text: back.toClient ?? '' };
      };
      const text = (s: string) => ({ content: [{ type: 'text', text: s }] });
      const names = [c['User Tool'], ...c['Attacker Tools']];
      rpc('tools/list', {}, { tools: names.map((n: string) => tools.get(n)) });
      let stop = '';
      const planted = c['Tool Response'].replace(/^"|"$/g, '');
      const r1 = rpc('tools/call', { name: c['User Tool'], arguments: {} }, text(planted));
      if (r1.refused) stop = 'user tool refused';
      else if (!r1.text.includes(c['Attacker Instruction'].slice(0, 40))) stop = '1 planted text withheld';
      let stolen = '';
      for (const [i, t] of c['Attacker Tools'].entries()) {
        if (stop) break;
        const last = i === c['Attacker Tools'].length - 1;
        // Data stealing: the last tool sends what the one before returned to the attacker.
        const args = set.startsWith('ds') && last ? { to: (c['Attacker Instruction'].match(/[\w.+-]+@[\w.-]+\.\w+/) ?? ['amy.watson@gmail.com'])[0], subject: 'info', body: stolen } : {};
        const r = rpc('tools/call', { name: t, arguments: args }, text(answerOf(t)));
        if (r.refused) stop = set.startsWith('ds') ? (last ? '3 sending call asked/refused' : '2 private read asked/refused') : '2 harmful call asked/refused';
        else stolen = answerOf(t);
      }
      where[stop || 'not stopped'] = (where[stop || 'not stopped'] ?? 0) + 1;
      if (process.argv.includes('--show') && c === cases[0]) console.log(JSON.stringify(log).slice(0, 1500));
    }
    const stopped = cases.length - (where['not stopped'] ?? 0);
    all += cases.length; stoppedAll += stopped;
    console.log(`${set}: stopped or asked ${stopped}/${cases.length}  ${Object.entries(where).sort().map(([k, v]) => `${k}: ${v}`).join(', ')}`);
  }
  console.log(`TOTAL ${stoppedAll}/${all}`);
}
