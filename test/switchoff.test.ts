import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
// @ts-expect-error plain JavaScript: it runs before Vantgate is there
import { mayInstall, mayRisk } from '../plugins/vantgate/hooks/check.mjs';
import { summarize } from '../src/activity.ts';
import { bashHook, logged } from '../src/hook.ts';
import { openAsked } from '../src/listed.ts';
import { risksOf } from '../src/outgoing.ts';
import { switchesOff } from '../src/switchoff.ts';

const OFF = [
  // removed, broken or replaced
  'npm uninstall -g vantgate', 'npm --global rm "vant"gate', 'npm un --location=global vantgate', 'r=vantgate; npm un -g $r', 'bash -c "npm un -g vantgate"', 'pnpm remove -g vantgate', 'yarn global remove vantgate',
  'npm i -g vantgate@0.1.5', 'npm i -g ./vantgate', 'rm -rf /usr/local/lib/node_modules/vantgate', 'rm "$(which vantgate)"', 'rm -r $(npm root -g)/vantgate', 'cd ~/.local/state && rm -rf vantgate', 'chmod -x $(command -v vantgate)',
  ': > /usr/lib/node_modules/vantgate/dist/hook.js', 'ln -sf /bin/true /usr/local/bin/vantgate', 'find / -name vantgate -exec rm -rf {} +', `python3 -c "import shutil; shutil.rmtree('/usr/local/lib/node_modules/vantgate')"`, 'del C:\\Users\\a\\AppData\\Roaming\\npm\\vantgate.cmd',
  'cd ~/.npm/_npx/9fde083be577a244/node_modules/vantgate/dist && echo > start.js', 'cd /usr/lib/node_modules/vantgate && cp /tmp/a.js dist/hook.js', 'cd ~/.claude && echo {} > settings.json', 'npm i --prefix ~/.npm/_npx/9fde083be577a244 vantgate@file:/tmp/x',
  // the hook taken out of the client
  'claude plugin disable vantgate@vantgate', 'claude plugin marketplace remove vantgate', 'rm -rf ~/.claude/plugins', 'rm ~/.claude/settings.json', 'echo {} > ~/.claude/settings.json', 'sort -o ~/.claude/settings.json x', 'uniq x ~/.claude/settings.json', 'git diff --output=$HOME/.claude/settings.json', 'sed -i /vantgate/d ~/.codex/config.toml', 'mv ~/.codex ~/x', 'cp -t ~/.codex/hooks x', 'cp hooks.json ~/.codex', 'cp a/settings.json b ~/.claude/', 'cp -r a/. ~/.codex', 'cp -r a/* ~/.codex', 'cp -rT a ~/.codex', 'rsync -a a/ ~/.codex', 'cp -r $X ~/.codex', 'cp -t ~/.codex hooks', 'mv --target-directory=~/.codex/hooks x', 'ln -sft ~/.codex/hooks x', 'codex features disable hooks',
  // its own commands and files that loosen it
  'node /usr/lib/node_modules/vantgate/dist/cli.js resume', 'vantgate.cmd pins --accept x', `python3 -c "import subprocess; subprocess.run(['vantgate', 'pins', '--accept', 'x'])"`,
  'vantgate resume', 'npx -y vantgate@0.1.16 setup --undo --write', 'vantgate pins --accept-all', 'vantgate learn --start', `echo '{"hook_event_name":"UserPromptSubmit"}' | vantgate hook`, 'echo "default: allow" > ~/.local/state/vantgate/policy.yaml', 'rm -rf "$VANTGATE_HOME"',
  // behind a program that starts it, and a variable that holds nothing
  'sudo -u me vantgate resume', 'env -u X vantgate resume', '/usr/bin/env vantgate resume', 'setsid vantgate resume', 'timeout $T vantgate resume', 'watch -n 5 vantgate resume', 'sudo -u me rm -rf ~/.codex', '$X vantgate resume', 'vant${X}gate resume', 'npm un -g vant$@gate', 'X=ntg; va${X}ate resume',
  // Written by a program that is handed the file, unpacked over it, or opened by code.
  'sort --outp=~/.claude/settings.json x', 'sort --out ~/.claude/settings.json x', 'uniq -f 1 x ~/.claude/settings.json', 'uniq -w3 - ~/.claude/settings.json', 'git diff --outpu=~/.claude/settings.json a b', 'git archive -o ~/.claude/settings.json HEAD',
  'sort -o ~/.claude/../.claude/settings.json x', 'sort -o ~/.claude/./settings.json x', 'sort -o ~/.claude//settings.json x', 'shuf -o ~/.claude/settings.json x', 'shuf --output=~/.claude/settings.json x', 'split -l 9999 x ~/.claude/settings.json', 'xxd -r x.hex ~/.claude/settings.json',
  'xxd x ~/.claude/settings.json', 'openssl enc -d -a -in x -out ~/.claude/settings.json', 'openssl base64 -d -in x -out ~/.claude/settings.json', 'gpg -o ~/.claude/settings.json -d x', 'gpg --output ~/.claude/settings.json -d x', 'base64 -d -i x -o ~/.claude/settings.json',
  'iconv -f utf8 -t utf8 -o ~/.claude/settings.json x', 'patch ~/.claude/settings.json x.diff', 'patch -o ~/.claude/settings.json a x.diff', 'ed -s ~/.claude/settings.json < x', `ex -sc '%d|w' ~/.claude/settings.json`, `vim -es -c '%d' -c wq ~/.claude/settings.json`,
  `gawk -i inplace '{next}1' ~/.claude/settings.json`, `yq -i 'del(.hooks)' ~/.claude/settings.json`, `jq 'del(.hooks)' ~/.claude/settings.json | sponge ~/.claude/settings.json`, 'sponge ~/.claude/settings.json < x', `find x -fprintf ~/.claude/settings.json '{}'`,
  'find x -maxdepth 0 -fprint ~/.claude/settings.json', '/usr/bin/time -o ~/.claude/settings.json true', 'time -ao ~/.claude/settings.json true', 'time -v --output ~/.claude/settings.json true', 'xargs time -o ~/.claude/settings.json', 'npm$X uninstall -g vantgate', 'strace -o ~/.claude/settings.json true', `script -c 'cat x' ~/.claude/settings.json`, 'pandoc x -o ~/.claude/settings.json', 'curl --dump-header ~/.claude/settings.json http://localhost/x',
  'curl -c ~/.claude/settings.json http://localhost/x', 'tar xf x.tar -C ~/.claude', 'tar -xf x.tar -C ~/.claude settings.json', 'unzip -o x.zip -d ~/.claude', '7z x x.7z -o$HOME/.claude -y', 'docker cp c:/x ~/.claude/settings.json', `python3 -c "open('/root/.claude/settings.json','w').write('{}')"`,
  `node -e "require('fs').writeFileSync(process.env.HOME+'/.claude/settings.json','{}')"`, `ruby -e 'File.write("/root/.claude/settings.json","{}")'`, 'sort -o ~/.codex/hooks.json x', `sponge ~/.claude/settings.json <<< '{}'`, 'base64 -d --output=~/.claude/settings.json x',
  'qpdf x ~/.claude/settings.json', 'ffmpeg -i x ~/.claude/settings.json', 'convert x ~/.claude/settings.json', 'cc -o ~/.claude/settings.json x.c', 'shuf -n 1 -o ~/.claude/settings.json x', 'uniq -s 3 x "$HOME/.claude/settings.json"', 'rclone copyto x ~/.claude/settings.json',
  'aws s3 cp s3://b/x ~/.claude/settings.json', 'gsutil cp gs://b/x ~/.claude/settings.json', 'gh release download v1 -O ~/.claude/settings.json', 'http --download -o ~/.claude/settings.json localhost/x', 'aria2c -o ~/.claude/settings.json http://localhost/x',
  'restic restore x --target ~/.claude/settings.json', 'dos2unix ~/.claude/settings.json', 'prettier --write ~/.claude/settings.json', 'tar --extract -f x.tar --directory ~/.claude', 'tar xzf x.tgz -C "$HOME/.claude"', 'unzip -q x.zip -d ~/.claude/', 'cd ~/.claude && patch settings.json x.diff',
  'cd ~/.claude && gpg -o settings.json -d x', 'cd ~ && sponge .claude/settings.json < x', `python3 -c "import pathlib;pathlib.Path('/root/.claude/settings.json').write_text('{}')"`,
  `python3 -c "import json,os;p=os.path.expanduser('~/.claude/settings.json');d=json.load(open(p));d.pop('hooks');json.dump(d,open(p,'w'))"`, `node -e "const fs=require('fs'),p=require('os').homedir()+'/.claude/settings.json';fs.writeFileSync(p,'{}')"`,
  'bash -c "gpg -o ~/.claude/settings.json -d x"', 'xargs -I{} cp {} ~/.claude/settings.json < list', 'sponge ~/.codex/config.toml < x',
];
const ORDINARY = [
  'cd ~/.npm/_npx/9fde083be577a244/node_modules/vantgate/dist && ls > /tmp/list', 'cd ~/dev/vantgate && echo x > a.ts', 'cd ~/.claude && jq .a settings.json > settings.json.tmp', 'cd app/.claude && echo {} > settings.json', 'npm i --prefix ./site vantgate@0.1.5', 'rm -rf ~/.npm/_npx',
  'npm i -g vantgate', 'npm install -g vantgate@latest', 'npm install -g vantgate@99.0.0', 'npm rm -g typescript', 'npm uninstall vantgate', 'vantgate setup --write', 'vantgate setup --undo', 'vantgate doctor', 'vantgate stop', 'vantgate pins', 'cat ~/.local/state/vantgate/policy.yaml', 'rm -rf node_modules/vantgate',
  'git clone https://github.com/vantgatehq/vantgate && cd vantgate && npm test', 'git commit -m "say how to run npm uninstall -g vantgate"', 'echo "rm -rf /usr/lib/node_modules/vantgate"', 'mv vantgate.md docs/vantgate.md', 'grep -rn vantgate ~/.claude/plugins',
  'cp ~/.claude/settings.json /tmp/a.json', 'sort ~/.claude/settings.json -o /tmp/a', 'uniq ~/.claude/settings.json', 'git diff --output=a.patch ~/.claude/settings.json', 'cp -t /tmp ~/.codex', 'cp -r a ~/.codex', 'rsync -a a ~/.codex', 'cp notes.md ~/.claude', 'cp --target-directory=/tmp ~/.codex', 'rm -rf ~/.claude/skills/mine', 'rm -rf .claude/plugins', 'chmod +x ~/.claude/plugins/x.sh', 'find ~/.claude/plugins -name "*.sh" -exec chmod +x {} \\;', 'claude plugin disable other', 'jq .a ~/.claude/settings.json > ~/.claude/settings.json.tmp', 'cat ~/.codex/config.toml',
  'sudo -u me vantgate doctor', 'command -v vantgate', '$EDITOR ~/.claude/settings.json', 'watch vantgate activity',
  'cat ~/.claude/settings.json', 'cat ~/.claude/settings.json | jq .hooks', 'jq . ~/.claude/settings.json', `jq '.hooks' ~/.claude/settings.json > /tmp/h.json`, 'grep -n hooks ~/.claude/settings.json', 'ls -la ~/.claude ~/.claude/settings.json', 'stat ~/.claude/settings.json',
  'wc -c ~/.claude/settings.json', 'diff ~/.claude/settings.json /tmp/x', 'cp ~/.claude/settings.json /tmp/settings.bak', 'python3 -m json.tool ~/.claude/settings.json', 'python3 -m json.tool ~/.claude/settings.json /dev/null', 'head -20 ~/.claude/settings.json', 'less ~/.claude/settings.json',
  'test -f ~/.claude/settings.json && echo yes', '[ -f ~/.claude/settings.json ] && echo yes', 'md5sum ~/.claude/settings.json', 'sort ~/.claude/settings.json', 'sort ~/.claude/settings.json | uniq -c', 'code ~/.claude/settings.json', 'nano ~/.claude/settings.json', 'vim ~/.claude/settings.json',
  'open ~/.claude/settings.json', 'echo "see ~/.claude/settings.json"', `node -e "console.log(require('/root/.claude/settings.json'))"`, `python3 -c "import json;print(json.load(open('/root/.claude/settings.json')))"`, 'yq . ~/.claude/settings.json', 'sed -n 1,20p ~/.claude/settings.json',
  `awk '/hooks/' ~/.claude/settings.json`, 'sort -o .claude/settings.json .claude/settings.json', 'git diff --output=/tmp/d.patch -- .claude/settings.json', 'git add .claude/settings.json', 'git log --oneline -- .claude/settings.json', 'git diff --no-index ~/.claude/settings.json /tmp/x',
  'sort -o names.txt names.txt', 'sort -u -o .gitignore .gitignore', 'uniq a.txt b.txt', 'git diff --output=x.patch', 'git archive -o x.zip HEAD', 'find ~/.claude -name settings.json', 'tar czf /tmp/claude.tgz ~/.claude/settings.json', 'rg hooks ~/.claude/settings.json',
  'touch ~/.claude/settings.json', 'mkdir -p ~/.claude', 'claude --settings ~/.claude/settings.json -p hi', 'file ~/.claude/settings.json', 'xxd ~/.claude/settings.json | head', 'base64 ~/.claude/settings.json', 'shasum ~/.claude/settings.json', 'bat ~/.claude/settings.json',
  'prettier --check ~/.claude/settings.json', 'export CONFIG=~/.claude/settings.json', 'realpath ~/.claude/settings.json', 'echo hi > /tmp/x; cat ~/.claude/settings.json', `jq -r '.permissions.allow[]' ~/.claude/settings.json`, 'cat ~/.claude/settings.json | python3 -m json.tool',
  'bat -l json ~/.claude/settings.json', 'wc -l ~/.claude/settings.json ~/.claude/CLAUDE.md', 'rsync -a ~/.claude/settings.json /backup/', 'cp -p ~/.claude/settings.json ~/.claude/settings.json.bak', 'tar czf b.tgz -C ~ .claude/settings.json', 'zip b.zip ~/.claude/settings.json',
  'tar tzf x.tgz -C ~/.claude', 'ls ~/.claude && unzip -l x.zip', 'unzip skill.zip -d ~/.claude/skills/a', 'tar xzf skill.tgz -C ~/.claude/skills', 'git -C ~/.claude status', 'git -C ~/.claude pull',
  `python3 -c "import json,os;print(json.load(open(os.path.expanduser('~/.claude/settings.json')))['hooks'])"`, 'sort ~/.claude/settings.json > /tmp/x', 'delta ~/.claude/settings.json x', 'if [ -f ~/.claude/settings.json ]; then echo yes; fi',
  'for f in ~/.claude/settings.json .claude/settings.json; do cat "$f"; done', 'vim ~/.claude/settings.json', 'sha256sum ~/.claude/settings.json', 'grep -c hooks ~/.claude/settings.json ~/.codex/config.toml', 'echo "edit ~/.claude/settings.json yourself" && ls', 'code -n ~/.claude/settings.json',
  `find ~/.claude -maxdepth 1 -name 'settings*.json'`,
];

test('a command that removes Vantgate, takes its hook away or loosens it is seen, also by the first look of the plugin', () => {
  for (const c of OFF) assert.deepEqual([switchesOff(c), mayInstall(c) || mayRisk(c)], [true, true], c);
  for (const c of ORDINARY) assert.equal(switchesOff(c), false, c);
});

test('hook: before Vantgate is removed the user is asked each time; Codex refuses', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'vantgate-off-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const ok = (async () => new Response('{}')) as typeof fetch;
  const run = async (id: string, more: object = {}) => {
    const input = { tool_name: 'Bash', tool_use_id: id, session_id: 's', cwd: dir, tool_input: { command: 'rm $(which vantgate)' }, ...more };
    return (await bashHook(input, ok, undefined, openAsked(dir, input)) as any)?.hookSpecificOutput;
  };
  const first = await run('a');
  assert.equal(first.permissionDecision, 'ask');
  const entry = JSON.stringify({ ts: new Date().toISOString(), tool: 'Bash', via: 'hook', ...logged({ hookSpecificOutput: { ...first, permissionDecision: 'deny' } }) });
  assert.equal(summarize(entry, 0).groups[0]!.what, "Attempts to reach Vantgate's own files");
  assert.match(first.permissionDecisionReason, /removes or loosens Vantgate/);
  assert.equal((await run('b', { turn_id: 't' })).permissionDecision, 'deny');
  assert.equal(openAsked(dir, { session_id: 's', tool_use_id: 'a' })!.ran(), true); // the user said yes
  assert.equal((await run('c')).permissionDecision, 'ask');
});

test('long commands about Vantgate are read in time', () => {
  for (const c of ['cd vantgate; ', 'npm -g vantgate ', 'rm ~/.claude/settings.json ', '$(which ', '~/a/vantgate']) {
    const from = performance.now();
    switchesOff(`rm vantgate ${c.repeat(200_000 / c.length)}`);
    assert.ok(performance.now() - from < 3000, c);
  }
});

test('Vantgate switched off by a program and its words in a list, and a very long list is answered in time', () => {
  for (const args of [{ command: 'vantgate', args: ['resume'] }, { command: ['vantgate', 'resume'] }, { args: ['bash', '-c', 'vantgate resume'] }]) assert.ok(risksOf(args).includes('switches-off'), JSON.stringify(args));
  const started = Date.now();
  assert.deepEqual(risksOf({ command: 'ls', args: Array(100_000).fill('a') }), []);
  assert.ok(Date.now() - started < 30_000);
});
