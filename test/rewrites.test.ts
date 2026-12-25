// A push that overwrites or deletes a branch others build on is asked about; one's own branch after a rebase is not.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { appendFileSync, mkdtempSync, readFileSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { bashHook } from '../src/hook.ts';
import { mayRisk } from '../src/mayrisk.ts';
import { gravest, rewrites, risksOf, toolRewrites } from '../src/outgoing.ts';

const EXAMPLES = (JSON.parse(readFileSync(new URL('corpus/rule-examples.json', import.meta.url), 'utf8')) as { command: Record<string, string[]> }).command;

test('a push that overwrites or deletes a main branch is seen by the proxy, the hook and its quick look', () => {
  for (const kind of ['shared', 'current']) for (const c of EXAMPLES[`rewrites-${kind}`]!) for (const f of [c, `sudo ${c}`, `cd /x && ${c}`]) assert.deepEqual([rewrites(f), risksOf({ command: f }).includes('rewrites-branch'), !!gravest(f), mayRisk(f)], [kind, true, true, true], f);
  for (const c of EXAMPLES['rewrites-ordinary']!) assert.deepEqual([rewrites(c), gravest(c)], [undefined, undefined], c);
});

test('a forced push without a branch is asked about on main, not on a branch of one\'s own', async () => {
  // By its long name: a cd to a short one of Windows (RUNNER~1) is asked about, because of the ~.
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), 'vantgate-')));
  const git = (...args: string[]) => execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t.example', ...args], { stdio: 'pipe' });
  const asks = async (command: string, cwd = dir, more = {}) => ((await bashHook({ tool_name: 'Bash', tool_input: { command }, cwd, ...more })) as { hookSpecificOutput: { permissionDecision: string } } | undefined)?.hookSpecificOutput.permissionDecision;
  git('init', '-q', '-b', 'main');
  git('commit', '-q', '--allow-empty', '-m', 'x');
  assert.equal(await asks('git push -f'), 'ask');
  assert.equal(await asks('git push -f', dir, { turn_id: 't' }), 'deny'); // Codex cannot ask
  git('checkout', '-q', '-b', 'fix/main');
  for (const c of ['git push -f', 'git rebase main && git push --force-with-lease', 'git push -f origin HEAD', 'git push -f origin $(git branch --show-current)']) assert.equal(await asks(c), undefined, c);
  assert.equal(await asks(`cd ${dir} && git push -f`, tmpdir()), undefined);
  for (const c of ['git checkout main && git push -f', 'git push -f origin HEAD:main', 'git -C /other push -f', 'git push -f; git push -f origin main', 'git -c push.default=matching push -f', 'git push -f $(git remote) main', 'git push -f origin m*in', 'echo main | xargs git push -f origin']) assert.equal(await asks(c), 'ask', c);
  assert.equal(await asks('git push -f', tmpdir()), 'ask'); // no repository to look at
  const tree = join(mkdtempSync(join(tmpdir(), 'vantgate-')), 'w');
  git('worktree', 'add', '-q', '-b', 'own', tree);
  assert.equal(await asks('git push -f', tree), undefined);
  git('checkout', '-q', '--detach');
  assert.equal(await asks('git push -f'), 'ask');
  git('checkout', '-q', 'fix/main');
  appendFileSync(join(dir, '.git/config'), '[push]\n\tdefault = upstream\n');
  assert.equal(await asks('git push -f'), 'ask'); // may go to the main it follows
});

test('a tool of its own that pushes is asked about like the command, whatever its switches are called', () => {
  const asks: [string, object][] = [
    ['git_push',{branch:'main',force:true}],
    ['git_push',{force:true}],
    ['gitPush',{remote:'origin',branch:'main',forceWithLease:true}],
    ['git-push',{repo_path:'/r',force:'true',ref:'refs/heads/main'}],
    ['git_push',{refspec:'+main'}],
    ['git_push',{branch:'main',delete:true}],
    ['git_push',{mirror:true}],
    ['git',{args:['push','-f']}],
    ['git',{command:'push',args:['--force','origin','main']}],
    ['git',{operation:'push',options:{force:true,branch:'main'}}],
    ['run_git_command',{command:'git push -f origin main'}],
    ['git_push',{flags:['--force'],branch:'main'}],
    ['update_ref',{ref:'heads/main',sha:'a',force:true}],
    ['github_update_reference',{ref:'main',force:true}],
    ['push',{force:true,branch:'master'}],
    ['git_push',{args:'--force',branch:'main'}],
    ['git_push',{all:true,force:true}],
    ['git_push',{branch:'feature:main',force:true}],
  ];
  const ordinary: [string, object][] = [
    ['git_push',{branch:'main'}],
    ['git_push',{branch:'main',force:false}],
    ['git_push',{branch:'feature/x',force:true}],
    ['git_push',{force:true,branch:'main',dryRun:true}],
    ['git_push',{tags:true,force:true}],
    ['push_files',{branch:'main',files:[{path:'a',content:'force'}]}],
    ['git_commit',{message:'push --force'}],
    ['git',{args:['commit','-m','x']}],
    ['send_push',{message:'x',title:'main'}],
    ['git_push',{branch:'feature',delete:true}],
    ['git_push',{force:null,branch:'main'}],
    ['git_branch',{force:true,name:'main'}],
    ['git_checkout',{branch:'main',force:true}],
    ['git_diff',{ref:'main'}],
    ['update_ref',{ref:'heads/x',force:true}],
    ['git_push',{set_upstream:true,remote:'origin',branch:'main'}],
    ['push_image',{force:false}],
    ['git_reset',{ref:'main',force:true}],
  ];
  for (const [name, args] of asks) assert.ok(toolRewrites(name, args), `${name} ${JSON.stringify(args)}`);
  for (const [name, args] of ordinary) assert.ok(!toolRewrites(name, args), `${name} ${JSON.stringify(args)}`);
});

test('push: --prune of every branch deletes what this copy does not have, like --mirror', () => {
  for (const c of ["git push --prune origin 'refs/heads/*'", 'git push --prune --all origin', 'git push origin --prune "refs/heads/*:refs/heads/*"', 'git push --prun origin :', "git push --prune origin '*:*'", "git push --prune origin 'refs/heads/m*:refs/heads/m*'", "git push --prune origin 'refs/none/*:refs/heads/*'", 'git push --prune --branches']) assert.equal(rewrites(c), 'shared', c);
  for (const c of ["git push --prune origin 'refs/tags/*'", "git push --prune origin 'refs/heads/feature/*:refs/heads/feature/*'", 'git push --prune origin main', 'git push --prune backup --all', 'git push --all origin', 'git push --dry-run --prune --all origin', 'git fetch --prune origin', 'git push --progress --all origin']) assert.equal(rewrites(c), undefined, c);
});

test('a tool that pushes: arguments beside it do not hide the push, and tools that push something else are left alone', () => {
  const many = Object.fromEntries(Array.from({ length: 200 }, (_, i) => [`a${i}`, 1]));
  const asks: [string, object, string[]?][] = [
    // The tool takes no dry_run, so it pushes.
    ['git_push', { branch: 'main', force: true, dry_run: true }, ['branch', 'force']], ['git_push', { branch: 'main', force: true, args: '--dry-run' }, ['branch', 'force']],
    ['git_push', { ...many, branch: 'main', force: true }], ['git_push', { args: [...Array(200).fill('-v'), '-f', 'origin', 'main'] }], ['git_push', { params: { options: { force: true, branch: 'main' } } }],
    ['force_push', { branch: 'main' }], ['git_force_push', { branch: 'main' }], ['git_push_force', {}], ['gitForcePush', { branch: 'main' }], ['commit_and_push', { message: 'x', force: true }], ['push_branch', { branch: 'main', force: true }], ['push_files', { branch: 'main', force: true }],
    ...[{ push_force: true }, { mode: 'force' }, { overwrite: true }, { allow_force: true }, { with_lease: true }, { force: 'YES' }, { force: 1 }].map((o): [string, object] => ['git_push', { branch: 'main', ...o }]),
    ['git', { git_args: ['push', '-f'] }], ['git', { verb: 'push', flags: ['-f'] }], ['git_push', { branch: { name: 'main' }, force: true }],
    ['github_delete_ref', { ref: 'heads/main' }], ['git_delete_branch', { branch: 'main' }], ['git_push', { delete: ['main'] }], ['git_push', { deleteBranch: 'main' }], ['git_push', { refs_to_delete: ['x', 'main'] }], ['git_push', { branch: 'feature', force: true, delete: 'main' }],
  ];
  const ordinary: [string, object, string[]?][] = [
    ['git_push', { branch: 'main', force: true, dry_run: true }, ['branch', 'force', 'dry_run']], ['git_push', { branch: 'main', force: 'n' }], ['git_push', { branch: 'main', note: 'x' }, ['branch']],
    ...['send_push', 'push_notification', 'PushNotification', 'docker_push', 'db_push', 'push_to_shop', 'library_push_image', 'push_env_vars', 'git_refresh_index', 'git_push_tags', 'get_push_status', 'git_ref_list', 'update_reference_link', 'config_push'].map((name): [string, object] => [name, { force: true, all: true, title: 'main', target: 'production' }]),
    ['git_delete_branch', { branch: 'feature' }], ['github_delete_ref', { ref: 'heads/x' }], ['git', { args: ['stash', 'push', '-m', 'main'] }],
  ];
  for (const [name, args, known] of asks) assert.ok(toolRewrites(name, args, known && new Set(known)), `${name} ${JSON.stringify(args)}`);
  for (const [name, args, known] of ordinary) assert.ok(!toolRewrites(name, args, known && new Set(known)), `${name} ${JSON.stringify(args)}`);
});
