// Personal data that a server may return and the model should not see: masked in server replies
// when the policy lists the kind under `redact`. Patterns err on the side of fewer false hits;
// card numbers must also pass the Luhn check.

export const PERSONAL_KINDS = ['email', 'phone', 'card', 'kr-rrn'] as const;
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

const PATTERNS: Record<PersonalKind, { re: RegExp; ok?: (m: string) => boolean }> = {
  email: { re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g },
  // International numbers written with a leading +, and Korean mobile and landline numbers.
  phone: { re: /(?<![\w+])(?:\+\d{1,3}[ -]?\d{1,4}[ -]?\d{3,4}[ -]?\d{3,4}|0(?:1[016789]|2|[3-6][1-5])[ -]?\d{3,4}[ -]?\d{4})(?!\d)/g },
  // A card network prefix (Visa, Mastercard, Amex, JCB, Discover, UnionPay) and a valid Luhn
  // checksum: a long timestamp or order number rarely has both.
  card: { re: /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g, ok: (m) => /^(?:4|5[1-5]|2[2-7]|3[47]|35|6011|65|62)/.test(m.replace(/\D/g, '')) && luhn(m.replace(/\D/g, '')) },
  // Korean resident registration number: birth date, then 1-4 (or 5-8 for foreigners).
  'kr-rrn': { re: /(?<!\d)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-?[1-8]\d{6}(?!\d)/g },
};

const ORDER: PersonalKind[] = ['email', 'kr-rrn', 'card', 'phone'];

/** Replaces every match of the given kinds with a marker naming the kind. */
export function maskPersonal(text: string, kinds: readonly PersonalKind[]): { text: string; count: number } {
  let count = 0;
  // Fixed order: an ID number must be caught before the card and phone patterns see its digits.
  for (const kind of ORDER.filter((k) => kinds.includes(k))) {
    const { re, ok } = PATTERNS[kind];
    text = text.replace(re, (m) => {
      if (ok && !ok(m)) return m;
      count++;
      return `[${kind} hidden by vantgate]`;
    });
  }
  return { text, count };
}
