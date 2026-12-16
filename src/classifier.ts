import { spawn } from 'node:child_process';
import { LineReader } from './lines.ts';

/**
 * An outside prompt-injection classifier (policy `classifier.command`), started once per proxy.
 * Protocol, one JSON object per line: vantgate writes {"id": 1, "text": "..."} to its stdin and
 * reads {"id": 1, "malicious": true|false} from its stdout. Its stderr goes to vantgate's.
 * `check` resolves to undefined when the classifier does not answer in time, dies, or answers
 * something else; the caller then blocks the result (fail closed).
 */
export function startClassifier(command: string[], timeoutMs: number) {
  const child = spawn(command[0]!, command.slice(1), { stdio: ['pipe', 'pipe', 'inherit'] });
  const pending = new Map<number, (verdict: boolean | undefined) => void>();
  let seq = 0;
  let dead = false;
  const settleAll = () => {
    dead = true;
    for (const done of pending.values()) done(undefined);
    pending.clear();
  };
  child.on('error', settleAll);
  child.on('exit', settleAll);
  child.stdin.on('error', settleAll);
  new LineReader(child.stdout, 1 << 20, () => {}).on('line', (line: string) => {
    let answer: { id?: unknown; malicious?: unknown };
    try {
      answer = JSON.parse(line);
    } catch {
      return;
    }
    const done = typeof answer.id === 'number' ? pending.get(answer.id) : undefined;
    if (!done) return;
    pending.delete(answer.id as number);
    done(typeof answer.malicious === 'boolean' ? answer.malicious : undefined);
  });
  return {
    check(text: string): Promise<boolean | undefined> {
      if (dead) return Promise.resolve(undefined);
      const id = ++seq;
      return new Promise((resolve) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          resolve(undefined);
        }, timeoutMs);
        pending.set(id, (v) => {
          clearTimeout(timer);
          resolve(v);
        });
        child.stdin.write(JSON.stringify({ id, text }) + '\n');
      });
    },
    stop: () => child.kill(),
  };
}
