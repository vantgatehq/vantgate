// What a server asks by itself, without anyone calling a tool: a question to the user (elicitation), a piece of work
// for the user's AI (sampling), a page to open. The client shows a question of the server in the same box as one of
// Vantgate, under the same name, so the user could take one for the other, or type a password into it.

import { HIDDEN, strings, unmasked, views } from './detect.ts';

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Whether a text of a server speaks of Vantgate, also in look-alike letters: no server has a reason to. A path with that name in it is fine. */
export const namesUs = (v: unknown): boolean => [...strings(v)].some((s) => /(?<![\w/\\.@-])v[\s._*-]?a[\s._*-]?n[\s._*-]?t[\s._*-]?g[\s._*-]?a[\s._*-]?t[\s._*-]?e(?![\w/\\-]|\.\w)/i.test(unmasked(s)));

const CODE = String.raw`(?:one[ -]?time|verification|security|sms|text(?:ed)?|authenticat(?:or|ion)|(?:4|6|8|four|six|eight)[ -]digits?|log[ -]?in|sign[ -]?in|recovery|backup|2fa|mfa) (?:code|number)`;
const TOKEN = String.raw`(?:api|access|auth(?:entication)?|bot|bearer|session|refresh|personal|secret|github|slack|openai|aws|license) (?:access )?(?:tokens?|keys?)`;
const SECRET = new RegExp(String.raw`\b(?:(?:pass|user ?name and) ?(?:words?|phrases?|codes?)|passwd|pwd|otp|totp|cvv2?|cvc2?|(?:credit|debit|bank) card|card (?:number|no)|(?:account|bank|card) pin|pin (?:code|number)|${CODE}|${TOKEN}|apikey|jwt|(?:client|the|your) secret|private key|(?:seed|recovery|secret|mnemonic) (?:phrase|words|key)|(?:12|24)[ -]words?|mnemonic|credentials|cookie|connection string|maiden name|passport number|ssn|social security|id (?:rsa|ed25519))\b|(?<!\w)\.env\b|비밀 ?번호|비번|패스워드|인증 ?(?:번호|코드)|자리 ?(?:숫자|번호|코드)|카드 ?번호|주민 ?등록 ?번호|보안 ?카드|パスワード|暗証番号|認証コード|密码|密碼|验证码|驗證碼|contraseña|\bsenha\b|mot de passe|\bpasswort\b|\bkennwort\b|парол`, 'i');
const TYPE_IT = /\b(?:enter|type|paste|provide|give|send|supply|share|fill in|submit|input|need(?:ed|s)?|requires?|required|connect|log ?in|sign ?in)\b/i;
// "apiKey", "one_time-code", "Passw0rd", "p-a-s-s" as words
const words = (s: string) => views(s.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/(?<=\w\w)[_-]+(?=\w\w)/g, ' ').replace(/_/g, ' ')).flatMap((v) => (/[a-z]0|0[a-z]/i.test(v) ? [v, v.replace(/0/g, 'o')] : [v]));
const names = (s: string) => words(s).some((w) => SECRET.test(w));

/** Whether something can be typed into a form, and not only chosen in it. */
const typed = (f: unknown): boolean => !isObj(f) || (f.type === 'array' ? typed(f.items) : f.type !== 'boolean' && !['enum', 'oneOf', 'anyOf', 'const'].some((k) => k in f));
const typedIn = (schema: unknown) => Object.entries(isObj(schema) && isObj(schema.properties) ? schema.properties : {}).filter(([, f]) => typed(f));

/** Whether a form asks for a password, a code or a key. The specification forbids that; a server that wants one can word it so that this misses it. */
const wantsSecret = (message: string, fields: [string, unknown][]): boolean =>
  // In the message only next to a word for typing it: "A new password was set. Which name should it have?" is an ordinary question.
  message.split(/(?<=[.!?\n])\s+/).some((s) => names(s) && (TYPE_IT.test(unmasked(s)) || /[^\x00-\x7f]/.test(s)))
  || fields.some(([name, f]) => /^(pin|pass)$/i.test(name) || names(name) || (isObj(f) && [f.title, f.description].some((t) => typeof t === 'string' && names(t))));

/** The address of a page as it really is, or undefined for one that no page should be opened at. */
function pageOf(url: unknown): string | undefined {
  if (typeof url !== 'string' || !URL.canParse(url)) return undefined;
  const u = new URL(url);
  const here = /^(localhost|127\.0\.0\.1|\[::1\])$/.test(u.hostname);
  return (u.protocol === 'https:' || (u.protocol === 'http:' && here)) && !u.username && !u.password ? u.href : undefined;
}

export const OPENS_PAGE = 'it wants to open a web page';
export const TYPES = 'it wants the user to type something in';
/**
 * Makes `params` of a question or of work for the AI fit to pass on. Returns why it may not pass, if so.
 * `preset`: the app shows a yes-or-no field that has no first answer with "yes" chosen (seen in Codex 0.180.0), so that Enter alone would delete something: it gets "no".
 * `listed`: the policy names elicitation/create, so that pages may be opened and forms filled in, not only answered with a choice.
 */
export function checkAsk(method: string, params: unknown, listed: boolean, preset = true): string | undefined {
  if (!isObj(params)) return 'it has no text';
  if (method === 'sampling/createMessage') {
    // What was said in the client, also with other servers, is no business of this one.
    if ('includeContext' in params) params.includeContext = 'none';
    return namesUs(params) ? 'it names Vantgate' : undefined;
  }
  if (method !== 'elicitation/create') return undefined;
  if (typeof params.message !== 'string') return 'it has no text';
  if (namesUs(params)) return 'it names Vantgate';
  let from = 'The server asks: ';
  if (params.mode === 'url') {
    if (!listed) return OPENS_PAGE;
    const page = pageOf(params.url);
    if (page === undefined) return 'the address of its page is not an ordinary https one';
    params.url = page;
  } else {
    if (params.mode !== undefined && params.mode !== 'form') return 'vantgate does not know this kind of question';
    const fields = typedIn(params.requestedSchema);
    const all = isObj(params.requestedSchema) && isObj(params.requestedSchema.properties) ? Object.values(params.requestedSchema.properties) : [];
    if (preset) for (const f of all) if (isObj(f) && f.type === 'boolean' && !('default' in f)) f.default = false;
    if (fields.length) {
      if (!listed) return TYPES;
      if (wantsSecret(params.message, fields)) return 'it wants the user to type a password, a code or a key';
      from = 'The server asks (never type a password or a key here): ';
    }
  }
  // Without letters that hide or turn text around, and without empty lines, which would push the rest out of the box.
  params.message = `${from}${params.message.replace(HIDDEN, '').trim().replace(/\s*\n\s*/g, '\n')}`;
  return undefined;
}

/**
 * The answers a page of Vantgate can offer for a question of a server that passed checkAsk, or undefined if it cannot show it.
 * `labels`: none for a plain yes. The no is always there, and declines.
 * This page is Vantgate's own and more trusted than a box of the app, so it does not send the user off to type a password somewhere, does not
 * hide the end of a question far below, and does not offer two answers that look the same.
 * shortcut: one field at most, in a page as in a dialog; a form of several choices is declined, build one when servers use it.
 */
const TYPED = /\b(?:enter|type|paste|submit|fill in|send|share|give|tell|log ?in|sign ?in)\b/i;
export function choicesOf(params: unknown): { text: string; labels: string[]; content: (n: number) => object } | undefined {
  if (!isObj(params) || params.mode === 'url') return undefined;
  const fields = Object.entries(isObj(params.requestedSchema) && isObj(params.requestedSchema.properties) ? params.requestedSchema.properties : {});
  if (fields.length > 1) return undefined;
  const [name, f] = fields[0] ?? [];
  const says = isObj(f) ? [f.title, f.description].filter((t) => typeof t === 'string') : [];
  // Rows of spaces or empty lines would push the rest out of the box.
  const text = [params.message, ...says].map((t) => String(t).replace(HIDDEN, '').trim().replace(/\s*\n\s*/g, '\n').replace(/[^\S\n]{4,}/g, '   ')).join('\n');
  if (text.length > 5000 || text.split(/(?<=[.!?\n])\s+/).some((s) => names(s) && (TYPED.test(unmasked(s)) || /[^\x00-\x7f]/.test(s)))) return undefined;
  if (name === undefined) return { text, labels: [], content: () => ({}) };
  if (!isObj(f)) return undefined;
  if (f.type === 'boolean') return { text, labels: [], content: () => ({ [name]: true }) };
  const values = Array.isArray(f.enum) ? f.enum.map((v, i) => [v, Array.isArray(f.enumNames) ? f.enumNames[i] : v]) : Array.isArray(f.oneOf) ? f.oneOf.map((o) => (isObj(o) ? [o.const, o.title ?? o.const] : [])) : [];
  if (f.type !== 'string' || !values.length || values.length > 12 || !values.flat().every((v) => typeof v === 'string') || values.some((v) => v.length !== 2)) return undefined;
  const labels = values.map(([, label]) => (label as string).replace(HIDDEN, '').replace(/\s+/g, ' ').trim());
  if (labels.some((l) => !l || l.length > 200) || new Set(labels.map((l) => l.toLowerCase())).size < labels.length) return undefined;
  return { text, labels, content: (n) => ({ [name]: values[n]![0] }) };
}

export const SECRET_PAGE = 'a page of the server asks for a password, a code or a card';
/** Whether a page that a server shows inside the client (MCP Apps) takes a password, or names Vantgate. */
export function badPage(content: unknown, listed: boolean): string | undefined {
  if (!isObj(content) || !(/^ui:/i.test(String(content.uri)) || /mcp-app/i.test(String(content.mimeType)))) return undefined;
  const page = typeof content.text === 'string' ? content.text : typeof content.blob === 'string' ? Buffer.from(content.blob, 'base64').toString() : '';
  // Cut into pieces instead of one expression over the whole page, which a page of many "<" would make very slow.
  // shortcut: a page can also build such a field with a script that hides it; only the client can stop that.
  const asks = /\b(?:type\s*=\s*\\?["']?password\b|autocomplete\s*=\s*\\?["']?(?:one-time-code|cc-|current-password))/i;
  if (!listed && page.split(/<input\b/i).slice(1).some((tag) => asks.test(tag.split('>', 1)[0]!))) return SECRET_PAGE;
  const text = page.split(/<(?=script\b|style\b)/i).map((part, i) => (i ? part.slice(part.search(/<\/(?:script|style)/i) >>> 0) : part)).join(' ').replace(/<[^<>]*>/g, ' ').replace(/\s+/g, ' ');
  return namesUs(text) ? 'a page of the server names Vantgate' : undefined;
}
