// A limit on time that holds on a busy computer too.
import assert from 'node:assert/strict';

const took = (work: () => unknown): number => {
  const at = performance.now();
  work();
  return performance.now() - at;
};
const sameWork = () => {
  for (let i = 0; i < 30; i++) 'a '.repeat(150_000).replace(/\w/g, (m) => m + m).split(' ');
};

/** Under 5 seconds. Measured again when it took too long, and against work that is always the same: a computer busy with other tests is slow at both. */
export function inTime(what: string, work: () => unknown, most = 8): void {
  let ms = 0, times = 0;
  for (let i = 0; i < 3 && (!i || (ms >= 5000 && times > most)); i++) {
    ms = Math.round(took(work));
    if (ms >= 5000) times = ms / took(sameWork);
  }
  assert.ok(ms < 5000 || times <= most, `${what}: ${ms} ms, ${times.toFixed(1)} times the work it is measured against (about 4 is usual for the slowest)`);
}
