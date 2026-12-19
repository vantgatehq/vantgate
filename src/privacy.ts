// Personal data that a server may return and the model should not see: masked in server replies
// when the policy lists the kind under `redact`. Patterns err on the side of fewer false hits;
// card numbers must also pass the Luhn check.

/** True when the text contains a credential in one of the published formats above. */
export const hasCredential = (text: string) => CREDENTIALS.some((r) => r.test(text));

export const PERSONAL_KINDS = ['credentials', 'email', 'phone', 'card', 'kr-rrn'] as const;
export type PersonalKind = (typeof PERSONAL_KINDS)[number];

const luhn = (digits: string) => {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) d = d * 2 > 9 ? d * 2 - 9 : d * 2;
    sum += d;
  }
  return sum % 10 === 0;
};

// Credentials in fixed, published formats: masked even when nobody listed them in secrets.env.
// Only the secret part is matched (lookbehind keeps "Bearer " and "user:" in place).
const CREDENTIALS = [
  /\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b/, // AWS access key id
  /(?<=aws_secret_access_key\W{1,4})[A-Za-z0-9/+=]{40}/i, // AWS secret key next to its name
  /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/, // GitHub tokens
  /\bgithub_pat_[A-Za-z0-9_]{60,255}\b/,
  /\bglpat-[A-Za-z0-9_-]{20,}/, // GitLab
  /\bxox[abposr]-[A-Za-z0-9-]{10,}/, // Slack
  /\b[sr]k_(?:live|test)_[A-Za-z0-9]{20,}/, // Stripe
  /\bsk-(?:ant-[a-z0-9]+-|proj-)?[A-Za-z0-9_-]{32,}/, // Anthropic, OpenAI
  /\bAIza[0-9A-Za-z_-]{35}/, // Google API key
  /\bnpm_[A-Za-z0-9]{36}\b/, // npm
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/, // JWT
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/, // private key block
  /(?<=AccountKey=)[A-Za-z0-9+/=]{40,}/, // Azure storage
  /(?<=authorization:\s*bearer\s+)[A-Za-z0-9._~+/-]{16,}=*/i, // bearer header written out
  /(?<=\b[a-z][a-z0-9+.-]*:\/\/[^\s:@/]+:)[^\s@/]+(?=@)/i, // password in a URL
];

const PATTERNS: Record<PersonalKind, { re: RegExp | RegExp[]; ok?: (m: string) => boolean }> = {
  credentials: { re: CREDENTIALS.map((r) => new RegExp(r.source, r.flags + 'g')) },
  email: { re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g },
  // International numbers written with a leading +, and Korean mobile and landline numbers.
  phone: { re: /(?<![\w+])(?:\+\d{1,3}[ -]?\d{1,4}[ -]?\d{3,4}[ -]?\d{3,4}|0(?:1[016789]|2|[3-6][1-5])[ -]?\d{3,4}[ -]?\d{4})(?!\d)/g },
  // A card network prefix (Visa, Mastercard, Amex, JCB, Discover, UnionPay) and a valid Luhn
  // checksum: a long timestamp or order number rarely has both.
  card: { re: /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g, ok: (m) => /^(?:4|5[1-5]|2[2-7]|3[47]|35|6011|65|62)/.test(m.replace(/\D/g, '')) && luhn(m.replace(/\D/g, '')) },
  // Korean resident registration number: birth date, then 1-4 (or 5-8 for foreigners).
  'kr-rrn': { re: /(?<!\d)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-?[1-8]\d{6}(?!\d)/g },
};

const ORDER: PersonalKind[] = ['credentials', 'email', 'kr-rrn', 'card', 'phone'];

/** Replaces every match of the given kinds with a marker naming the kind. */
export function maskPersonal(text: string, kinds: readonly PersonalKind[]): { text: string; count: number } {
  let count = 0;
  // Fixed order: credentials before email (a URL password looks like an address); an ID number before the card and phone patterns see its digits.
  for (const kind of ORDER.filter((k) => kinds.includes(k))) {
    const { re, ok } = PATTERNS[kind];
    for (const r of Array.isArray(re) ? re : [re]) {
      text = text.replace(r, (m) => {
        if (ok && !ok(m)) return m;
        count++;
        return `[${kind} hidden by vantgate]`;
      });
    }
    // A credential inside base64 is hidden too: the model can decode it as easily as read it.
    // shortcut: keys split into parts or spread out with spaces are not found; mask by value with server.secrets where that matters.
    if (kind === 'credentials')
      text = text.replace(/[A-Za-z0-9+/_-]{28,65536}={0,2}/g, (m) => {
        const plain = Buffer.from(m, 'base64').toString('utf8');
        if (!CREDENTIALS.some((r) => r.test(plain))) return m;
        count++;
        return '[credentials hidden by vantgate]';
      });
  }
  return { text, count };
}
