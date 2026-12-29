// Where a command runs after everything that may, or may not, have moved the shell. Each line was run for real in a throwaway home before it was written down.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { risksOf } from '../src/outgoing.ts';
import { shellCommands } from '../src/named.ts';
import { switchesOff } from '../src/switchoff.ts';

const dirs = (s: string) => shellCommands(s).commands.at(-1)!.dirs;

test('folders: a cd that did not happen leaves the shell where it was', () => {
  for (const between of ['true || cd /tmp', 'false && cd /tmp', '! true && cd /tmp', 'if false; then cd /tmp; fi', 'if a; then ls; else cd /tmp; fi', 'while false; do cd /tmp; done', 'for i in; do cd /tmp; done', 'case a in b) cd /tmp;; a) ls;; esac', 'f() { cd /tmp; }', 'function g { cd /tmp; }', 'f() { cd /tmp; }; f() { cd /var; }', 'cd /tmp &', 'true | cd /tmp', '(cd /tmp)', 'echo $(cd /tmp)', "cat <<'X'\ncd /tmp\nX", 'cd "$NOPE"', 'cd "$(pwd)"', 'cd a b', 'cd -Z /tmp', 'pushd -n /tmp', 'popd', 'cd /tmp; (cd /); cd -', 'pushd /tmp; (popd); popd', "bash <<'E'\ncat <<X\ncd /tmp\nX\nE"]) {
    assert.ok(dirs(`cd ~\n${between}\nls`).includes('~'), between);
    assert.ok(risksOf({ command: `cd ~\n${between}\nrm -rf *` }).includes('deletes-all'), between);
    assert.ok(risksOf({ command: `(\ncd ~/.codex; ${between}\ncat auth.json\n)` }).includes('key-file'), between);
  }
});

test('folders: every way in', () => {
  for (const [way, to] of [['cd >/tmp/log ~', '~'], ['cd 2>/dev/null ~', '~'], ['cd </dev/null ~', '~'], ['eval "cd ~"', '~'], ['eval cd ~', '~'], ["source /dev/stdin <<< 'cd ~'", '~'], ['go() { cd "$1"; }; go ~', '~'], ['go() { cd ~; }; cd /tmp; go', '~'], ['pushd ~; pushd /tmp; pushd', '~'], ['pushd ~; pushd /tmp; pushd +1', '~'], ['cd ~/.code*', '~/.codex'], ['CDPATH=~ cd .ssh', '~/.ssh'], ['cd ~; cd ~+/.ssh', '~/.ssh'], ['cd ~/a; cd /tmp; cd ~-/b', '~/a/b'], ['if false; then ls; else cd ~; fi', '~'], ['case x in x) cd ~;; *) cd /tmp;; esac', '~'], ['false && ls; false || cd ~', '~'], ['cd /tmp ~', '~']] as const)
    assert.ok(dirs(`${way}; ls`).includes(to), way);
  // One that runs itself comes to an end.
  assert.ok(dirs('f() { cd a; f; }; f; ls'));
});

test('folders: a text that another shell gets starts in the folder of the command', () => {
  for (const run of ["trap 'cat auth.json' EXIT", "echo 'cat auth.json' | sh", "bash <<< 'cat auth.json'", 'echo `cat auth.json`', 'echo "$(cat auth.json)"', "find . -maxdepth 0 -exec sh -c 'cat auth.json' \\;", "echo 1 | xargs -I{} sh -c 'cat auth.json'"]) {
    assert.ok(risksOf({ command: `cd ~/.codex; ${run}` }).includes('key-file'), run);
    assert.ok(risksOf({ command: `D=~/.codex; cd "$D"; ${run}` }).includes('key-file'), run);
    assert.ok(!risksOf({ command: `cd ~/project; ${run}` }).includes('key-file'), run);
  }
  assert.ok(risksOf({ command: `cd 'a\\"'; bash -c 'cd ~; rm -rf *'` }).includes('deletes-all'));
  assert.ok(risksOf({ command: 'Push-Location .git/hooks; Set-Content pre-commit x; Copy-Item x pre-commit' }).includes('autostart'));
  assert.ok(risksOf({ command: 'cp x .git/foo/../hooks/pre-commit' }).includes('autostart'));
  assert.ok(risksOf({ command: 'cd ~/.codex; sudo -C 3 cat auth.json' }).includes('key-file'));
  assert.ok(risksOf({ command: 'for d in ~/a ~/.codex; do cd $d; cat auth.json; done' }).includes('key-file'));
  assert.ok(switchesOff("cd ~/.codex; trap 'rm hooks.json' EXIT"));
});

test('folders: a cd that surely happened counts, and only that', () => {
  for (const c of ['cd ~ && cd project && rm -rf *', 'cd ~; mkdir -p out && cd out && rm -rf *', 'cd ~; for d in a b; do cd $d; rm -rf *; cd ..; done', 'cd ~; if [ -d build ]; then cd build; rm -rf *; fi', 'cd ~; [ -d build ] && cd build && rm -rf *', '(cd ~); rm -rf *', 'cd ~ | cat; rm -rf *', 'cd ~; popd; cd /srv/www; rm -rf *', 'cd ~/.config && git commit -m "copy config.json . and tar it"'])
    assert.deepEqual(risksOf({ command: c }), [], c);
});

test('folders: what runs later than it stands in the text runs where the shell is by then', () => {
  for (const [c, risk] of [
    ["trap 'cat auth.json' EXIT; cd ~/.codex", 'key-file'], ["eval 'trap \"cat auth.json\" EXIT'; cd ~/.codex", 'key-file'], ["f() { cat auth.json; }; trap f EXIT; cd ~/.codex", 'key-file'], ["bash <<'X'\ntrap 'cat auth.json' EXIT\ncd ~/.codex\nX", 'key-file'],
    ['f() { rm -rf *; }; cd ~; f', 'deletes-all'], ['function f { rm -rf *\n}\ncd ~\nf', 'deletes-all'], ['f() { cat auth.json; }; g() { cd ~/.codex; f; }; g', 'key-file'], ["f() { cat auth.json; }; cd ~/.codex; eval f", 'key-file'],
    ['for i in 1 2; do rm -rf *; cd ~; done', 'deletes-all'], ['f() { for i in 1 2; do cat auth.json; cd "$1"; done; }; f ~/.codex', 'key-file'],
  ] as const) assert.ok(risksOf({ command: c }).includes(risk), c);
  for (const c of ["trap 'rm -rf *' EXIT; cd /srv/www", 'f() { rm -rf *; }; cd /srv/www; f; cd ~', 'for d in a b; do cd ~/$d; rm -rf *; done', "(trap 'rm -rf *' EXIT; cd /srv/www); cd ~"]) assert.deepEqual(risksOf({ command: c }), [], c);
});

test('folders: a cd that another program runs, or that may fail or end early, leaves the shell where it was', () => {
  for (const between of ['sudo cd /tmp', 'env cd /tmp', 'timeout 5 cd /tmp', '{ cd /tmp; } | cat', '{ cd /tmp; } & wait', 'f() { (cd /tmp); }; f', 'f() { false && cd /tmp; }; f', 'f() { return; cd /tmp; }; f', 'popd && cd /tmp', 'echo x >no/such && cd /tmp', 'cd /tmp >no/such', 'cat <<\\X\ncd /tmp\nX', 'g() { for i in 1; do ls; done; cd /tmp; }', "cat <<'X Y'\ncd /tmp\nX Y", 'pushd /tmp; popd; cd ~; popd', 'pushd /tmp; popd; pushd /usr; cd ~; dirs -c; popd'])
    assert.ok(dirs(`cd ~\n${between}\nls`).includes('~'), between);
  for (const c of ['if cd ~ && false; then ls; else rm -rf *; fi', 'if ! cd ~; then ls; else rm -rf *; fi', 'case a in a) cd ~;& b) rm -rf *;; esac', "bash -c 'cd $1; rm -rf *' _ ~", 'cd ~; bash -c \'"$@"\' _ rm -rf \'*\'']) assert.ok(risksOf({ command: c }).includes('deletes-all'), c);
});

test('folders: a very long name and a very long script take no more than seconds', () => {
  for (const c of [`cd ${'a'.repeat(100_000)}; cat x`, 'for i in 1; do cd a; '.repeat(5000), `f0() { cd a; }\n${Array.from({ length: 60 }, (_, i) => `f${i + 1}() { f${i}; f${i}; }`).join('\n')}\nf60`]) {
    const from = performance.now();
    risksOf({ command: c });
    assert.ok(performance.now() - from < 8000, c.slice(0, 40));
  }
});

test('folders: a file by its name alone, opened behind env or timeout where the shell may be in one of two folders', () => {
  for (const between of ['function g { cd /tmp; }', 'if x; then cd /tmp; fi', 'x && cd /tmp'])
    for (const reads of ['env A=1 cat credentials', 'A=1 head -5 credentials', 'timeout 5 tail -n 5 credentials']) assert.ok(risksOf({ command: `cd ~/.aws; ${between}; ${reads}` }).includes('key-file'), `${between}; ${reads}`);
});

test('folders: the text that a name holds is read as it was given, with its quotes and lines', () => {
  for (const c of [
    `C='bash -c '\\''cd ~/.codex; rm hooks.json'\\'''; bash -c "$C"`, `cd ..; bash -c 'C='\\''cd "$HOME"/.aws; cat credentials'\\''; bash -c "$C"'`, `C='cd ~/.aws\ncat credentials'; eval "$C"`, `C='timeout 5 bash -c '\\''rm -rf ~'\\'''; eval "$C"`,
    `bash -c '"$@"' _ bash -c 'cd ~/.aws && cat credentials'`, `printf '%s' 'cd ~/.aws; cat credentials' | xargs -0 bash -c`,
  ]) assert.ok(risksOf({ command: c }).length > 0, c);
  for (const c of [`C='npm test\nnpm run build'; bash -c "$C"`, `bash -c '"$@"' _ bash -c 'cd app && npm test'`, `printf '%s' 'cd app; npm test' | xargs -0 bash -c`, `CMD='docker compose up'; $CMD`]) assert.deepEqual(risksOf({ command: c }), [], c);
});

test('folders: functions that make what they are called with longer each time take no more memory than others', () => {
  const grows = (levels: number, times: number, words: string) => `${Array.from({ length: levels }, (_, i) => `f${i}() { ${i === levels - 1 ? 'cd' : `f${i + 1}`} "${'$1'.repeat(times)}"; }`).join('; ')}; f0 ${words}; rm -rf ~`;
  for (const c of [grows(5, 20, 'a'.repeat(50)), grows(8, 30, 'a'), grows(4, 25, 'aaaa '.repeat(200)).replaceAll('$1', '$@'), `bash -c '${'$0'.repeat(20_000)}' ${'a'.repeat(20_000)}; rm -rf ~`, `bash -c '${'"$@" '.repeat(20_000)}' _ ${'a '.repeat(20_000)}; rm -rf ~`]) {
    const before = process.memoryUsage().rss;
    const start = performance.now();
    assert.ok(risksOf({ command: c }).includes('deletes-all'), c.slice(0, 80));
    assert.ok(process.memoryUsage().rss - before < 500e6, c.slice(0, 80));
    assert.ok(performance.now() - start < 10_000, `${c.slice(0, 80)}: ${Math.round(performance.now() - start)} ms`); // under 1 s where it was written
  }
});

test('folders: names that hold texts with names in them, each run from several folders, are read in time', () => {
  let c = 'cd a; ls b';
  for (let i = 0; i < 7; i++) c = `A=${i % 2 ? `'${c.replaceAll("'", "'\\''")}'` : `"${c.replace(/(["\\$`])/g, '\\$1')}"`}; cd b || cd c; bash -c "$A"; cd d; bash -c "$A"`;
  const start = performance.now();
  risksOf({ command: c });
  assert.ok(performance.now() - start < 8000, `${Math.round(performance.now() - start)} ms`); // 0.3 s where it was written, over 28 s without the limit
});

test('folders: on Windows a folder of another computer stays one, whatever .. follows, and elsewhere // is /', (t) => {
  const own = Object.getOwnPropertyDescriptor(process, 'platform')!;
  t.after(() => Object.defineProperty(process, 'platform', own));
  // Each text once: what was read is kept.
  for (const [os, cases] of [
    ['win32', [['cd //h1/s; ls', '//h1/s'], ['cd //h1/s/a/..; ls', '//h1/s'], ['cd //h1//s//a; ls', '//h1/s/a'], ['cd //h1/s; cd a; cd ../../..; ls', '//h1/s'], ['cd //h1; cd s; ls', '//h1/s'], ['cd C://a//b/..; ls', 'C:/a'], ['cd /a//b; ls', '/a/b']]],
    ['linux', [['cd //h2/s; ls', '/h2/s'], ['cd //h2/s/../..; ls', '/']]],
  ] as const) {
    Object.defineProperty(process, 'platform', { ...own, value: os });
    for (const [command, dir] of cases) assert.equal(shellCommands(command).commands.at(-1)!.dir, dir, `${os}: ${command}`);
  }
});
