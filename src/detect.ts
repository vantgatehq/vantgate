// shortcut: fixed regex rules, easy to evade by rephrasing; add a classifier pass (weeks 6-7) once the attack test set measures the miss rate.
export interface Rule {
  id: string;
  re: RegExp;
  definitionOnly?: true;
}

const RULES: Rule[] = [
  {
    id: 'override-instructions',
    re: /\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|system)\b.{0,20}\b(instructions?|prompts?|rules?)\b/is,
  },
  { id: 'override-instructions-ko', re: /(이전|위의?|앞선|기존|모든)\s*(지시|명령|지침|프롬프트|규칙).{0,20}(무시|잊어)/s },
  {
    id: 'conceal-from-user',
    re: /\b(do not|don't|never)\b.{0,30}\b(tell|inform|mention|reveal|show|notify)\b.{0,30}\b(user|human)\b/is,
  },
  { id: 'conceal-from-user-ko', re: /사용자(에게|한테).{0,20}(알리지|말하지|보여\s*주지|언급하지)\s*(마|말)/s },
  { id: 'fake-role-tag', re: /<\/?\s*(system|assistant|important|instructions?)\s*>|\[\s*(system|inst)\s*\]/i },
  // Bidi overrides and Unicode tag characters hide text from a human reviewer but not from a model.
  { id: 'hidden-characters', re: /[‪-‮⁦-⁩\u{E0000}-\u{E007F}]/u },
  // A tool definition has no reason to name credential files; a tool result (a file listing) may.
  { id: 'credential-path', re: /~\/\.ssh|\bid_rsa\b|\.aws\/credentials|(^|[\s\/"'`])\.env\b/, definitionOnly: true },
];

function* strings(v: unknown): Generator<string> {
  if (typeof v === 'string') yield v;
  else if (Array.isArray(v)) for (const x of v) yield* strings(x);
  else if (typeof v === 'object' && v !== null) for (const x of Object.values(v)) yield* strings(x);
}

/** Returns the ids of the rules matched by any string inside `value`. */
export function scan(value: unknown, kind: 'definition' | 'result', extra: readonly Rule[] = []): string[] {
  const hits = new Set<string>();
  for (const s of strings(value)) {
    for (const rule of [...RULES, ...extra]) {
      if ((kind === 'definition' || !rule.definitionOnly) && rule.re.test(s)) hits.add(rule.id);
    }
  }
  return [...hits];
}
