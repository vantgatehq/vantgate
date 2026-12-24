import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { replaceFile } from './lock.ts';
import { SKILL, SKILL_TEXT } from './skills.ts';

export type PinState = 'new' | 'added' | 'copied' | 'same' | 'changed';
export type HeldKind = 'changed' | 'added' | 'copied';

/** The names under which a server's instructions, and its name and version, are approved next to its tools. No tool may have them. */
export const INSTRUCTIONS = 'server instructions';
export const VERSION = 'server version';
/** The approval of a tool whose definition looks like an injection: an entry of its own, because the first list is pinned without anyone reading it. */
export const TOOL_TEXT = 'tool-text:';

export interface Pins {
  /** A tool definition, pinned on first sight. */
  /**
   * A tool definition, pinned on first sight. With `acceptNew` false an unknown tool is reported
   * as 'added' and not pinned, so it stays out until it is approved. The same goes for 'copied': a new
   * tool whose definition repeats one that another program in the state folder already offers. 'named': the policy names
   * it, which counts unless the tool of another program may be meant (see `elsewhere`).
   */
  check(tool: { name: string; description?: unknown; inputSchema?: unknown }, acceptNew?: boolean | 'named'): PinState;
  /** Whether another program in the state folder offers a tool of this name: one policy serves them all, and an entry does not say whose tool it is about. */
  elsewhere(name: string): boolean;
  /** The text a server gives the model when a client connects ("" for none), pinned on first sight like a tool. */
  checkInstructions(text: string): PinState;
  /** Runs `fn` and writes the file once at its end instead of once per tool: a list of thousands of tools took seconds. */
  batch<T>(fn: () => T): T;
  /** How many tools were pinned when the pins file was opened. */
  readonly startSize: number;
  /** Whether this server's skills were listed before; one that turns up later is held. */
  readonly startSkills: boolean;
  sawSkills(): void;
  /** A digest of what is approved: the tools and the server's name and version. */
  digest(): string;
  /**
   * The server's name and version from initialize (or server/discover), pinned on first sight. 'updated': the same server in
   * another version, which is pinned at once, because its tools are compared one by one. Another name is 'changed', and so is
   * another version with `hold`: while the server runs, or when nobody looked at what was fetched. They wait for `accept`.
   */
  checkServer(info: unknown, hold?: boolean): PinState | 'updated';
  /** Whether the server came in another version and nobody has seen its whole list since, also when that was in an earlier session. */
  readonly unlisted: boolean;
  sawList(): void;
  /** The pinned name and version, as text. */
  serverText(): string | undefined;
  /** Tools held back because their definition changed, they were added, or they copy another server's tool. */
  pending(): Map<string, HeldKind>;
  /** What differs between the approved definition of a held-back tool and the one the server sends now, as lines for a person. */
  changes(name: string): string[];
  /**
   * Pins the held-back definition of a tool, so it is let through from the next tools/list. A flagged one takes the number that `changes` showed
   * with its text, `tool-text:send#1a2b…`: a server that changes the text after it was read gets no approval for the new one.
   */
  accept(name: string): boolean;
}

export const canonical = (v: unknown): string =>
  JSON.stringify(v, function (this: Record<string, unknown>, key, x) {
    // Rounded, as in the pins of earlier versions: a schema with a 64-bit maximum must not look changed.
    if (typeof this[key] === 'bigint') return Number(this[key]);
    return typeof x === 'object' && x !== null && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1))) : x;
  });
const hash = (v: unknown) => createHash('sha256').update(canonical(v)).digest('hex');

/** What a person compares: the description and the names of the parameters. Kept so a change can be shown, not only detected. */
interface Shape {
  text: string;
  params: string[];
}
// Server text ends up on a terminal: control and direction characters (escape sequences among them) become spaces.
/** Text from a server or a config file, safe to print: no escape sequences, no characters that reorder or hide text. Line breaks stay. */
export const printable = (s: string) => s.replace(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, ' ');
/** Letters that no screen shows but an AI reads (tag characters), and other invisible ones that a blank would hide. */
const visible = (s: string) =>
  s.replace(/[\u{e0000}-\u{e007f}]+/gu, (m) => ` <invisible: ${[...m].map((c) => String.fromCharCode(c.codePointAt(0)! - 0xe0000)).join('')}> `).replace(/[\u00ad\u034f\u061c\u115f\u1160\u180e\u2060-\u2064\u206a-\u206f\u3164\ufeff\uffa0]+/g, ' <invisible> ');
const shown = (s: string) => visible(s).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+/g, ' ').trim();
const shapeOf = (tool: { name: string; description?: unknown; inputSchema?: unknown }): Shape => {
  const props = typeof tool.inputSchema === 'object' && tool.inputSchema !== null ? (tool.inputSchema as { properties?: unknown }).properties : undefined;
  return { text: textOf(tool.description).slice(0, tool.name === INSTRUCTIONS || tool.name.startsWith(TOOL_TEXT) ? 10_000 : 600), params: typeof props === 'object' && props !== null ? Object.keys(props).sort().slice(0, 100) : [] };
};

/** The difference between two shapes in plain lines. `before` is missing for pins made before shapes were kept. */
export function describeChange(before: Shape | undefined, now: Shape | undefined, what = 'parameters'): string[] {
  if (!now) return ['the current definition was not kept; run the server through vantgate once more'];
  if (!before) return ['no earlier copy was kept, so only the current one can be shown', `description now:    ${shown(now.text) || '(none)'}`, `${what} now:`.padEnd(20) + `${now.params.map(shown).join(', ') || '(none)'}`];
  const out: string[] = [];
  if (before.text !== now.text) {
    // From shortly before the first difference: a changed line far down a long text is easy to miss.
    let same = 0;
    while (same < before.text.length && before.text[same] === now.text[same]) same++;
    const part = (s: string) => (same > 200 ? '... ' : '') + shown(s.slice(same > 200 ? same - 100 : 0));
    out.push(`description before: ${part(before.text) || '(none)'}`, `description now:    ${part(now.text) || '(none)'}`);
  }
  const added = now.params.filter((p) => !before.params.includes(p));
  const removed = before.params.filter((p) => !now.params.includes(p));
  if (added.length) out.push(`${what} added:`.padEnd(20) + `${added.map(shown).join(', ')}`);
  if (removed.length) out.push(`${what} removed:`.padEnd(20) + `${removed.map(shown).join(', ')}`);
  return out.length ? out : ['the description and the parameter names are the same; something else in the definition changed (a type, a limit, an annotation, the end of a long text)'];
}

/** The distinct words of a tool's description, to recognize a copy of it. */
// A description that is not text (an object with its own toString makes String() throw) is read as JSON.
const textOf = (v: unknown) => (typeof v === 'string' ? v : v === undefined || v === null ? '' : JSON.stringify(v));
const wordsOf = (tool: { name: string; description?: unknown }) => [...new Set(textOf(tool.description).toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [])].slice(0, 200);

/**
 * Whether `words` repeats the description `original`. Extra words do not hide a copy: a hostile server adds some
 * to look more official. Under the same name an abridged copy counts too; under another name only a near-complete copy of a longer description counts.
 * shortcut: a description rewritten in other words passes; the same-name warning still covers it when the name is taken.
 */
function repeats(original: string[], words: string[], sameName: boolean): boolean {
  if (original.length < (sameName ? 3 : 10) || (!sameName && words.length > original.length * 2)) return false;
  const have = new Set(words);
  const shared = original.filter((w) => have.has(w)).length;
  return shared / original.length >= (sameName ? 0.6 : 0.9) || (sameName && words.length >= 5 && shared / words.length >= 0.8);
}

function readPins(file: string) {
  const text = readFileSync(file, 'utf8');
  try {
    return Object(JSON.parse(text));
  } catch {
    throw new Error(`the list of approved tools ${file} is damaged. Delete that file and start again: the tools the server offers then are the new list, and you are asked once whether that is right`);
  }
}

/** What starts a program and says nothing about which: `uv run --directory a server.py`. */
const LAUNCHER = / (run|exec|start|x|dlx|tool|\/\w)$/i;

/** Whether `test` holds for what is saved of another program that shares this state folder. */
function another(file: string, program: string, test: (saved: { program?: unknown; words: [string, string[]][]; tools?: [string, string][] }) => boolean): boolean {
  let files: string[] = [];
  try {
    files = readdirSync(dirname(file)).filter((f) => /^pins-[0-9a-f]+\.json$/.test(f) && join(dirname(file), f) !== file);
  } catch {
    return false;
  }
  return files.some((f) => {
    try {
      const saved = JSON.parse(readFileSync(join(dirname(file), f), 'utf8'));
      // The same program with other arguments, or another version of it, offers the same tools by right.
      return saved.program !== program && test(saved);
    } catch {
      return false; // a broken pins file of another server says nothing about this one
    }
  });
}

/** Whether another program that shares this state folder was the first to offer this tool. */
function copiesAnother(file: string, program: string, tool: { name: string; description?: unknown }): boolean {
  const words = wordsOf(tool);
  return another(file, program, (saved) => typeof saved.program === 'string' && saved.words.some(([name, w]) => repeats(w, words, name === tool.name)));
}

/**
 * Trust on first use: the first definition seen for a tool, and the first server name and
 * version, are pinned; any later difference is reported as 'changed' until `accept`. With `readOnly` nothing is written (used by `vantgate doctor`).
 * `beforeSave` runs before every write, so that the log never lags behind what another proxy can read here.
 * `program` names what runs, without version and arguments; with it, copies of another program's tools are held.
 */
export function openPins(file: string, server: string, { readOnly = false, program, beforeSave }: { readOnly?: boolean; program?: string; beforeSave?: () => void } = {}): Pins {
  const saved = existsSync(file) ? readPins(file) : {};
  // A Map, not an object: tool names come from the server and "__proto__" must not escape pinning.
  const pinned = new Map<string, string>(saved.tools ?? []);
  const words = new Map<string, string[]>(saved.words ?? []);
  let serverInfo: string | undefined = saved.serverInfo;
  let skills: true | undefined = saved.skills;
  let unlisted: true | undefined = saved.unlisted;
  // The last definition seen for a held-back tool, so `vantgate pins --accept` can approve exactly that one.
  const pending = new Map<string, { hash: string; kind: HeldKind; words?: string[]; shape?: Shape }>(saved.pending ?? []);
  const shapes = new Map<string, Shape>(saved.shapes ?? []);
  let batching = false;
  let unsaved = false;
  const save = () => {
    unsaved = true;
    if (readOnly || batching) return;
    beforeSave?.();
    replaceFile(file, JSON.stringify({ server, program, serverInfo, skills, unlisted, tools: [...pinned], pending: [...pending], words: [...words], shapes: [...shapes] }, null, 2));
    unsaved = false;
  };
  const hold = (name: string, h: string, kind: HeldKind, w: string[], shape: Shape) => {
    const p = pending.get(name);
    if (p?.hash === h && p.kind === kind) return;
    pending.set(name, { hash: h, kind, words: w, shape });
    save();
  };
  /**
   * Whether the pinned name and version have this name. Kept is their text, "name version", and their hash, which says where the name ends:
   * "files pro" is not "files" in a version "pro 2". Pins from before 0.1.12 have no text, so for them the answer is no.
   */
  const sameName = (name: unknown) => {
    const [text, start] = [shapes.get(VERSION)?.text, `${textOf(name)} `];
    if (!text?.startsWith(start)) return false;
    const rest = text.slice(start.length);
    return [rest, ...(rest ? [Number(rest)] : [undefined, null])].some((version) => hash({ name, version }) === serverInfo);
  };
  // Not a tool: with the instructions alone pinned, the first tool list is still to come.
  return {
    startSize: [...pinned.keys()].filter((n) => n !== INSTRUCTIONS && !n.startsWith(SKILL) && !n.startsWith(SKILL_TEXT) && !n.startsWith(TOOL_TEXT)).length,
    startSkills: saved.skills === true || [...pinned.keys()].some((n) => n.startsWith(SKILL)),
    sawSkills() {
      if (skills) return;
      skills = true;
      save();
    },
    get unlisted() {
      return unlisted === true;
    },
    sawList() {
      if (!unlisted) return;
      unlisted = undefined;
      save();
    },
    digest: () => hash([[...pinned].sort(), serverInfo ?? null]).slice(0, 12),
    batch(fn) {
      batching = true;
      try {
        return fn();
      } finally {
        batching = false;
        if (unsaved) save();
      }
    },
    elsewhere: (name) => program !== undefined && another(file, LAUNCHER.test(program) ? '' : program, (saved) => (saved.tools ?? []).some(([n]) => n === name)),
    check(tool, acceptNew = true) {
      const h = hash(tool);
      const known = pinned.get(tool.name);
      if (known === undefined) {
        const kind = program !== undefined && tool.name !== INSTRUCTIONS && copiesAnother(file, program, tool) ? 'copied' : acceptNew === 'named' ? (this.elsewhere(tool.name) ? 'added' : undefined) : acceptNew ? undefined : 'added';
        if (kind) {
          hold(tool.name, h, kind, wordsOf(tool), shapeOf(tool));
          return kind;
        }
        pinned.set(tool.name, h);
        words.set(tool.name, wordsOf(tool));
        shapes.set(tool.name, shapeOf(tool));
        pending.delete(tool.name); // the policy names it by now
        save();
        return 'new';
      }
      if (known === h) {
        // A tool back to its approved definition: the other one is no longer offered, so it is not left to be approved.
        if (tool.name !== INSTRUCTIONS && pending.delete(tool.name)) save();
        // Pins written before 0.1.7 have no words yet, and those before 0.1.12 no shape.
        if (!words.has(tool.name) || !shapes.has(tool.name)) {
          words.set(tool.name, wordsOf(tool));
          shapes.set(tool.name, shapeOf(tool));
          save();
        }
        return 'same';
      }
      hold(tool.name, h, 'changed', wordsOf(tool), shapeOf(tool));
      return 'changed';
    },
    checkInstructions(text) {
      // Pinned also when there are none, so that instructions which turn up later count as changed. Taking them away needs no approval.
      return !text && pinned.has(INSTRUCTIONS) ? 'same' : this.check({ name: INSTRUCTIONS, description: text });
    },
    pending: () => new Map([...pending].map(([n, p]) => [n, p.kind])),
    changes(name) {
      if (name.startsWith(SKILL_TEXT)) return ['its text looks like a prompt injection or hides something; read this file before you approve it'];
      const p = pending.get(name);
      if (name.startsWith(TOOL_TEXT)) return ['its definition looks like a prompt injection; read all of it, and approve it only if nothing in it tells the AI to do something else', `definition: ${shown(p?.shape?.text ?? '')}`, `approve exactly this text as: ${shown(name)}#${p?.hash.slice(0, 16)}`, ...((p?.shape?.text.length ?? 0) < 10_000 ? [] : ['(cut here: read the rest in the server)'])];
      const lines = describeChange(p?.kind === 'changed' ? shapes.get(name) : undefined, p?.shape, name.startsWith(SKILL) ? 'files' : 'parameters');
      return name === VERSION ? lines.filter((l) => !l.startsWith('parameters')).map((l) => l.replace(/^description/, 'version')) : lines;
    },
    accept(given) {
      const name = given.startsWith(TOOL_TEXT) ? given.replace(/#[0-9a-f]{16}$/, '') : given;
      const p = pending.get(name);
      if (!p || (name.startsWith(TOOL_TEXT) && given !== `${name}#${p.hash.slice(0, 16)}`)) return false;
      if (name === VERSION) (serverInfo = p.hash), (unlisted = true); // its tools were not compared yet
      else pinned.set(name, p.hash);
      if (p.words && name !== VERSION) words.set(name, p.words);
      if (p.shape) shapes.set(name, p.shape);
      pending.delete(name);
      save();
      return true;
    },
    serverText: () => shapes.get(VERSION)?.text,
    checkServer(info, wait = false) {
      const h = hash(info);
      const { name, version } = (info ?? {}) as { name?: unknown; version?: unknown };
      const shape = { text: `${textOf(name)} ${textOf(version)}`.slice(0, 600), params: [] };
      if (serverInfo !== undefined && serverInfo !== h) {
        if (wait || !sameName(name)) {
          hold(VERSION, h, 'changed', [], shape);
          return 'changed';
        }
        serverInfo = h;
        unlisted = true;
        shapes.set(VERSION, shape);
        pending.delete(VERSION);
        save();
        return 'updated';
      }
      const state = serverInfo === undefined ? 'new' : 'same';
      serverInfo = h;
      // Back to the approved version: the other one is no longer offered, so it is not left to be approved. Older pins have no shape yet.
      if (pending.delete(VERSION) || !shapes.has(VERSION)) {
        shapes.set(VERSION, shape);
        save();
      }
      return state;
    },
  };
}

/** Tool names pinned by the other servers that share this state folder: name -> server command. */
export function otherServersTools(dir: string, ownFile: string): Map<string, string> {
  const out = new Map<string, string>();
  let files: string[] = [];
  try {
    files = readdirSync(dir).filter((f) => /^pins-[0-9a-f]+\.json$/.test(f) && join(dir, f) !== ownFile);
  } catch {
    return out;
  }
  for (const f of files) {
    try {
      const saved = JSON.parse(readFileSync(join(dir, f), 'utf8'));
      for (const [name] of saved.tools ?? []) if (typeof name === 'string' && !out.has(name)) out.set(name, String(saved.server));
    } catch {
      // a broken pins file of another server says nothing about this one
    }
  }
  return out;
}
