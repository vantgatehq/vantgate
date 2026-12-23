// Personal data that a server may return and the model should not see: masked in server replies
// when the policy lists the kind under `redact`. Patterns err on the side of fewer false hits;
// card numbers must also pass the Luhn check.

/** True when the text contains a credential in one of the published formats below. */
export const hasCredential = (text: string) => hinted(text) && CREDENTIALS.some((r) => r.test(text));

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
  /(?<=secret_?access_?key\W{1,8})[A-Za-z0-9/+=]{40}/i, // AWS secret key next to its name, also as AWS answers it: "SecretAccessKey" : "...". shortcut: the session token stays readable; it is no use without this key, and signed download links need it.
  /\bya29\.[A-Za-z0-9._-]{30}[A-Za-z0-9._-]*/, // Google access token
  /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/, // GitHub tokens
  /\bgithub_pat_[A-Za-z0-9_]{60,255}\b/,
  /\bglpat-[A-Za-z0-9_-]{20}[A-Za-z0-9_-]*/, // GitLab
  /\bxox[abposr]-[A-Za-z0-9-]{10}[A-Za-z0-9-]*/, // Slack
  /\b[sr]k_(?:live|test)_[A-Za-z0-9]{20}[A-Za-z0-9]*/, // Stripe
  /\bsk-(?!ecdsa-|ssh-)(?:ant-[a-z0-9]+-|proj-|(?=[a-z_-]{0,40}[A-Z\d]))[A-Za-z0-9_-]{32}[A-Za-z0-9_-]*/, // Anthropic, OpenAI; not sk-learn-...
  /\bAIza[0-9A-Za-z_-]{35}/, // Google API key
  /\bnpm_[A-Za-z0-9]{36}\b/, // npm
  /\beyJ(?:(?!-eyJ)[A-Za-z0-9_-]){8}(?:(?!-eyJ)[A-Za-z0-9_-])*\.eyJ[A-Za-z0-9_-]{8}[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8}[A-Za-z0-9_-]*/, // JWT; a first part is read up to the next place one could start, or a run of them would be read once from each
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/, // private key block
  /(?<=AccountKey=)[A-Za-z0-9+/=]{40}[A-Za-z0-9+/=]*/, // Azure storage
  /(?<=authorization:\s{0,9}bearer\s{1,9})[A-Za-z0-9._~+/-]{16}[A-Za-z0-9._~+/-]*=*/i, // bearer header written out
  /(?<=\b[a-z][a-z0-9+.-]*:\/\/[^\s:@/]+:)(?!(?:pass(?:(?:%[0-9a-f]{2}|[:._-])?(?:word|wd))?(?:%[0-9a-f]{2})?|pwd|pw|secret|token|changeme|example|x{3,}|\*+|your[-_]?\w*|<[^>\s/]*>|\[[^\]\s/]*\]|\$\{?\w+\}?|\{\{?\w+\}?\}?|%\w+%)@)(?!(?:%[0-9a-f]{2}|[a-z](?!\d)|\d(?![a-z])|\\[nrt]|[^\sa-z0-9@/%?#\\])+@(?:[^\s/@?#\\]*@)*(?:[\w-]+\.)*example\.(?:com|org|net)(?::\d+)?(?=[\s/?#")\]]|['`>,;](?![\w.-])|$))[^\s@/]+(?=@)/i, // password in a URL; not the placeholder of an example (user:password@host, user:pass%40word@host), and not a made-up one (no letter next to a digit) for example.com, .org or .net, which are reserved for examples (the host is what follows the last @ before any /, ?, # or \)
  /\bhf_[A-Za-z0-9]{34}[A-Za-z0-9]*/, // Hugging Face
  /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/, // SendGrid
  /\bshp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}\b/, // Shopify
  /\bdo[opr]_v1_[a-f0-9]{64}\b/, // DigitalOcean
  /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50}[A-Za-z0-9_-]*/, // PyPI
  /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/, // Telegram bot
  /\bSK[a-f0-9]{32}\b/, // Twilio API key
  /\bkey-[a-f0-9]{32}\b/, // Mailgun
  /\bsq0(?:atp|csp)-[A-Za-z0-9_-]{22}[A-Za-z0-9_-]*/, // Square
  /\bdapi[a-f0-9]{32}\b/, // Databricks
  /\blin_api_[A-Za-z0-9]{40}\b/, // Linear
  /\bdp\.(?:st|ct|sa|scim|audit)\.[A-Za-z0-9_.-]{40}[A-Za-z0-9_.-]*/, // Doppler
  /\bgsk_[A-Za-z0-9]{52}\b/, // Groq
  /\br8_[A-Za-z0-9]{37}\b/, // Replicate
  /\bxai-[A-Za-z0-9]{80}\b/, // xAI
];

// What each format above cannot do without, in one pattern: most text has none of it, and then the 30 patterns need not run.
// A new format needs its part here as well; the test "every key format" fails without it.
const HINTS = String.raw`A[KSB]IA|ACCA|ya29\.|gh[pousr]_|github_pat_|glpat-|xox[abposr]-|[sr]k_[lt]|\bsk-|AIza|npm_|eyJ|-----BEGIN|AccountKey=|://[^\s:@/]+:|hf_|SG\.|shp[aspc][tsa]_|do[opr]_v1_|pypi-|\d:AA|SK[a-f0-9]|key-[a-f0-9]|sq0|dapi|lin_api_|dp\.|gsk_|r8_|xai-`;
const HINTS_ANY_CASE = 'secret_access_key|secretaccesskey|secret_accesskey|secretaccess_key|authorization';
/** The same pattern for text written backwards. */
const backwards = (source: string) => source.split('|').map((s) => s.match(/(?:\[[^\]]*\]|\\.|.)\+?/g)!.reverse().join('')).join('|');
const [HINT, HINT_I, TNIH, TNIH_I] = [new RegExp(HINTS), new RegExp(HINTS_ANY_CASE, 'i'), new RegExp(backwards(HINTS)), new RegExp(backwards(HINTS_ANY_CASE), 'i')] as const;
const hinted = (text: string) => HINT.test(text) || HINT_I.test(text);

/** The text backwards, by UTF-16 units; 30 times quicker than through an array of letters. */
function turned(text: string): string {
  const units = Buffer.from(text, 'utf16le');
  new Uint16Array(units.buffer, units.byteOffset, text.length).reverse();
  return units.toString('utf16le');
}

// A run that starts like a published key format, then up to three more runs, each after at most 12 other characters.
const SPLIT = /(?<![A-Za-z0-9_])(?:gh[pousr]_|github_pat_|glpat-|xox[abposr]-|[sr]k_(?:live|test)_|sk-|AKIA|ASIA|AIza|npm_|eyJ|hf_|SG\.|shp(?:at|ss|ca|pa)_|do[opr]_v1_|pypi-|key-|sq0|dapi|lin_api_|dp\.|gsk_|r8_|xai-)[A-Za-z0-9_.+/-]*(?:[^A-Za-z0-9_\n]{1,12}[A-Za-z0-9_.+/-]{4}[A-Za-z0-9_.+/-]*){1,3}/g;

const INVISIBLE = /[\u00ad\u200b-\u200f\u2060-\u2064\ufeff]/g;

// Other ways a key gets written that a model reads as easily as the key itself. Each finds a run of
// text, decodes it, and the whole run is hidden if a credential is inside. Every run is one character
// class repeated, so the scan stays linear on long text (patterns with an inner repeat were not: 144 s
// on 200,000 letters); the callback decides whether the run is worth decoding.
// The third entry is what the text must hold for it, if anything short says so: looking for that is much quicker than finding the runs.
const DECODERS: [RegExp, (m: string) => string, RegExp?][] = [
  [/[A-Za-z0-9+/_=-]{28}[A-Za-z0-9+/_=-]*/g, (m) => m.split(/=(?=[^=])/).map((part) => Buffer.from(part, 'base64').toString('utf8')).join('\n')], // base64, also right after a name and "="
  [/[A-Za-z0-9+/=\r\n]{40}[A-Za-z0-9+/=\r\n]*/g, (m) => (/\n/.test(m) ? Buffer.from(m.replace(/\s/g, ''), 'base64').toString('utf8') : '')], // base64 broken into lines
  [/[0-9a-fA-F]{40}[0-9a-fA-F]*/g, (m) => Buffer.from(m.length % 2 ? m.slice(1) : m, 'hex').toString('utf8')], // hex
  [/[A-Za-z0-9_.~+%-]{20}[A-Za-z0-9_.~+%-]*/g, (m) => { if ((m.match(/%[0-9a-fA-F]{2}/g)?.length ?? 0) < 3) return ''; try { return decodeURIComponent(m); } catch { return ''; } }, /%/], // percent-encoding
  [/(?:[!-~] ){15}(?:[!-~] )*[!-~]/g, (m) => m.replace(/ /g, '')], // spread out with single spaces: "g h p _ a B 1 ..."
  [/[A-Za-z0-9_.:&#;-]{20}[A-Za-z0-9_.:&#;-]*/g, (m) => (m.includes('&#') ? m.replace(/&#(x?)([0-9a-fA-F]{1,6});/g, (_, x, n) => String.fromCodePoint(Math.min(parseInt(n, x ? 16 : 10), 0x10ffff))) : ''), /&#/], // HTML character references
  [/[A-Za-z0-9_.\\-]{20}[A-Za-z0-9_.\\-]*/g, (m) => (/\\[xu]/.test(m) ? m.replace(/\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4}))/g, (_, x, u) => String.fromCharCode(parseInt(x ?? u, 16))) : ''), /\\[xu]/], // \x67\u0068 as in program text
];

/** What the encoded runs in the text say (base64, hex, character references and the like). */
export function* decoded(text: string): Generator<string> {
  for (const [re, decode, needs] of DECODERS) {
    if (needs && !needs.test(text)) continue;
    for (const m of text.matchAll(re)) {
      const out = decode(m[0]);
      if (out) yield out;
    }
  }
}

/** Whether a decoded run holds a credential, also when it was encoded two or three times. */
const holdsCredential = (text: string, depth = 1): boolean => hasCredential(text) || (depth < 3 && [...decoded(text)].some((d) => holdsCredential(d, depth + 1)));

// Letters written as Unicode tags (not shown at all) or full width: a model reads both.
const plainLetters = (s: string) => s.replace(/[\u{e0020}-\u{e007e}\uff01-\uff5e]/gu, (c) => String.fromCodePoint(c.codePointAt(0)! - (c.length > 1 ? 0xe0000 : 0xfee0)));

const PATTERNS: Record<PersonalKind, { re: RegExp | RegExp[]; ok?: (m: string) => boolean }> = {
  credentials: { re: CREDENTIALS.map((r) => new RegExp(r.source, r.flags + 'g')) },
  // At most 64 characters before the "@", as in the mail standard: without a limit, a long run without "@" took minutes.
  email: { re: /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2}[A-Za-z]*/g },
  // International numbers written with a leading +, and Korean mobile and landline numbers.
  phone: { re: /(?<![\w+.\/])(?:\+\d{1,3}[ -]?\d{1,4}[ -]?\d{3,4}[ -]?\d{3,4}|0(?:1[016789]|2|[3-6][1-5])[ -]?\d{3,4}[ -]?\d{4})(?![\w\/])/g },
  // A card network prefix (Visa, Mastercard, Amex, JCB, Discover, UnionPay) and a valid Luhn
  // checksum: a long timestamp or order number rarely has both.
  card: { re: [
    // Written as on a card, whatever number stands next to it (date, check digits, row number).
    /(?:4\d|5[1-5]|2[2-7]|3[457]|6\d)(?<![\w.\/]..)\d\d(?:([ -])\d{4}\1\d{4}\1\d{4}|([ -])\d{6}\2\d{5}|\d{9,15})(?!\w)/g,
    /(?<![\w.\/])(?:\d[ -]?){12,18}\d(?!\w)/g,
  ], ok: (m) => /^(?:4|5[1-5]|2[2-7]|3[47]|35|6011|65|62)/.test(m.replace(/\D/g, '')) && luhn(m.replace(/\D/g, '')) },
  // Korean resident registration number: birth date, then 1-4 (or 5-8 for foreigners).
  'kr-rrn': { re: /(?<!\w)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-?[1-8]\d{6}(?!\w)/g },
};

const ORDER: PersonalKind[] = ['credentials', 'email', 'kr-rrn', 'card', 'phone'];

/** Replaces every match of the given kinds with a marker naming the kind. */
export function maskPersonal(text: string, kinds: readonly PersonalKind[]): { text: string; count: number } {
  let count = 0;
  // Fixed order: credentials before email (a URL password looks like an address); an ID number before the card and phone patterns see its digits.
  for (const kind of ORDER.filter((k) => kinds.includes(k))) {
    const { re, ok } = PATTERNS[kind];
    for (const r of kind === 'credentials' && !hinted(text) ? [] : Array.isArray(re) ? re : [re]) {
      text = text.replace(r, (m) => {
        if (ok && !ok(m)) return m;
        count++;
        return `[${kind} hidden by vantgate]`;
      });
    }
    // A credential hidden by invisible characters or encoded is hidden too: the model can decode it as easily as read it.
    // shortcut: a split key is found only when its first part starts with a known prefix and the parts sit on one line; mask by value with server.secrets where that matters.
    if (kind === 'credentials') {
      const visible = plainLetters(text.replace(INVISIBLE, ''));
      if (visible !== text && hasCredential(visible)) {
        text = visible;
        for (const r of PATTERNS.credentials.re as RegExp[]) text = text.replace(r, () => (count++, '[credentials hidden by vantgate]'));
      }
      for (const [run, decode, needs] of DECODERS) {
        if (needs && !needs.test(text)) continue;
        text = text.replace(run, (m) => {
          if (!holdsCredential(decode(m))) return m;
          count++;
          return '[credentials hidden by vantgate]';
        });
      }
      // Split in parts on one line ("part1=ghp_abc part2=def", "'ghp_abc' + 'def'"): a run that starts like a
      // key is joined with later runs; if that makes a key, the text up to the last run used is hidden.
      text = text.replace(SPLIT, (stretch) => {
        const runs = [...stretch.matchAll(/[A-Za-z0-9_.+/-]{4}[A-Za-z0-9_.+/-]*/g)];
        if (runs.length < 2 || hasCredential(runs[0][0])) return stretch;
        // Joins that reach furthest are tried first, so a label like "part2" never ends the hidden text early.
        for (const pick of [[1, 2, 3], [2, 3], [1, 3], [3], [1, 2], [2], [1]]) {
          // Each added run must hold a digit: words of prose ("xoxb- marks Slack bot tokens") never join into a key.
          if (pick.some((i) => !runs[i] || !/\d/.test(runs[i][0])) || !hasCredential(runs[0][0] + pick.map((i) => runs[i][0]).join(''))) continue;
          const last = runs[pick[pick.length - 1]];
          count++;
          return '[credentials hidden by vantgate]' + stretch.slice(last.index + last[0].length);
        }
        return stretch;
      });
      // Written backwards: the model can reverse it. Each key found in the reversed text is hidden where it sits.
      const reversed = TNIH.test(text) || TNIH_I.test(text) ? turned(text) : '';
      if (hasCredential(reversed)) {
        const spans: [number, number][] = [];
        for (const r of PATTERNS.credentials.re as RegExp[]) for (const m of reversed.matchAll(r)) spans.push([text.length - m.index - m[0].length, text.length - m.index]);
        const parts: string[] = [];
        let end = text.length;
        for (const [a, b] of spans.sort((x, y) => y[0] - x[0])) {
          if (b <= end) parts.push(text.slice(b, end), '[credentials hidden by vantgate]'), count++;
          end = Math.min(a, end);
        }
        text = text.slice(0, end) + parts.reverse().join('');
      }
    }
  }
  return { text, count };
}
