// One tool for many jobs: `execute_action {action_name: "delete_file"}`, `manage_event {action: "delete"}`.
// The name of such a tool says nothing about the call, so the job named in its arguments is judged like a tool name.
// Only ever a reason to ask: a harmless job name lifts no other check, since the AI writes it and the server decides what it means.
import { readsByName, ruleFor } from './learn.ts';
import { hardToUndo } from './money.ts';
import { toolPublishes } from './publish.ts';

// Not functionName, apiName or name: those are mostly names of the user's own things.
const JOB = /^(?:action|operation|op|method|command|sub_?command|tool|(?:tool|action|operation|command|method)_?name|(?:action|operation)_?type)$/i;
const INSIDE = /^(?:args|arguments|params|parameters|input)$/i;
const CALLS = /^(?:call|invoke|run|execute)(?:[_-]|[A-Z])/;
/** Tools that only describe a job, unless they have an `action` of their own. */
const DESCRIBES = /^(?:describe|explain|help|schema|get|list|search|find)(?:[_-]|[A-Z])/;
// Whole words where a harmless one holds them: skills_list, swipe, dropdown.
const DELETES = /delete|destroy|truncate|purge|uninstall|terminate|remove(?!_?(?:background|bg))|(?:^|[^a-z])(?:del|drop|kill|wipe|erase|revoke|rm)(?![a-z])/i;
const isObj = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);

function jobs(tool: string, args: unknown, depth = 0): string[] {
  if (typeof args === 'string' && depth && /^\s*[[{]/.test(args)) {
    try {
      args = JSON.parse(args);
    } catch {
      return [];
    }
  }
  if (Array.isArray(args)) return depth < 4 ? args.flatMap((x) => (isObj(x) ? jobs(tool, x, depth + 1) : [])) : [];
  if (!isObj(args)) return [];
  return Object.entries(args).flatMap(([key, value]) => {
    // A value with a space in it is a command line or a sentence, which other checks read.
    if (typeof value === 'string' && (DESCRIBES.test(tool) ? /^action$/i.test(key) : JOB.test(key) || (key === 'name' && CALLS.test(tool)))) return /\s/.test(value.trim()) ? [] : [value.trim().slice(0, 200)];
    return depth < 4 && (Array.isArray(value) || INSIDE.test(key)) ? jobs(tool, value, depth + 1) : [];
  });
}

// A transfer of these is one of money; of a repository, a ticket or a phone call it is not.
const OF_MONEY = /money|fund|pay|bank|wallet|token|crypto|balance|coin/i;

/** What the job named in the arguments does, going by its name. */
export function jobOf(tool: string, args: unknown): { deletes: boolean; sends: boolean; grave: NonNullable<ReturnType<typeof hardToUndo>>[]; publishes: boolean } {
  const names = jobs(tool, args).filter((x) => !readsByName(x) || /and[_-]?(?:delete|remove)/i.test(x)).map((x) => x.replace(/([a-z0-9])([A-Z])/g, '$1_$2'));
  // `manage_payment` told to `create` is create_payment.
  const thing = tool.replace(/^(?:manage|handle|run|execute|call|do)(?:[_-]|(?=[A-Z]))/, '');
  const grave = names.filter((x) => !/^(?:transfer|swap|charge|trade)$/i.test(x) || OF_MONEY.test(tool)).flatMap((x) => hardToUndo(x, args) ?? hardToUndo(`${x}_${thing}`, args) ?? []);
  return { deletes: names.some((x) => DELETES.test(x)), sends: names.some((x) => ruleFor(x).rule.sink), grave, publishes: names.some((x) => [x, `${x}_${thing}`].some((n) => toolPublishes(n, args))) };
}
