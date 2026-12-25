// A gist and a repository made public are asked about; a pull request, an issue, a push and a private repository are not.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import { bashHook } from '../src/hook.ts';
import { jobOf } from '../src/job.ts';
import { ruleFor } from '../src/learn.ts';
import { mayRisk } from '../src/mayrisk.ts';
import { gravest, makesPublic, risksOf } from '../src/outgoing.ts';
import { toolPublishes } from '../src/publish.ts';

const EXAMPLES = (JSON.parse(readFileSync(new URL('corpus/rule-examples.json', import.meta.url), 'utf8')) as { command: Record<string, string[]> }).command;

test('a command that publishes a gist or a repository is seen by the proxy, the hook and its quick look', () => {
  for (const c of EXAMPLES['makes-public']!) assert.deepEqual([makesPublic(c), risksOf({ command: c }).includes('makes-public'), !!gravest(c), mayRisk(c)], [true, true, true, true], c);
  for (const c of EXAMPLES['makes-public-ordinary']!) assert.equal(makesPublic(c), false, c);
});

test('the hook asks each time, also after a yes', async () => {
  const yes = new Set<string>();
  const asked = { allowed: () => yes, asked: (keys: string[]) => keys.forEach((k) => yes.add(k)), ran: () => {} };
  const ask = async (command: string, more = {}) => ((await bashHook({ tool_name: 'Bash', tool_input: { command }, cwd: tmpdir(), ...more }, undefined, undefined, asked as never)) as { hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } } | undefined)?.hookSpecificOutput;
  for (let i = 0; i < 2; i++) assert.match((await ask('gh gist create a.ts'))!.permissionDecisionReason, /publishes a gist or makes a repository public/);
  // A yes to a login or a key file is kept, one to the gist beside it is not: both are named each time.
  for (const c of ['export GH_TOKEN="$(gh auth token)"; gh gist create a.ts', 'cat .env | gh gist create -']) for (let i = 0; i < 2; i++) assert.match((await ask(c))!.permissionDecisionReason, /unsure\.\nIt publishes a gist.+\n.+/, c);
  assert.equal((await ask('gh repo edit --visibility public', { turn_id: 't' }))!.permissionDecision, 'deny'); // Codex cannot ask
  assert.equal(await ask('gh pr create --title "make it public" --body b'), undefined);
});

test('a tool of its own that publishes is asked about, one that looks or stays private is not', () => {
  const asks: [string, object][] = [
    ['create_gist', { content: 'x', public: false }],
    ['createGist', { files: {} }],
    ['github-update-gist', { gist_id: '1', content: 'x' }],
    ['create_repository', { name: 'a', private: false }],
    ['create_repository', { name: 'a', private: 'false' }],
    ['create_project', { name: 'a', visibility: 'public' }],
    ['update_repository', { repo: 'a', settings: { private: false } }],
    ['set_repo_visibility', { repo: 'a', visibility: 'PUBLIC' }],
    ['github_api', { path: '/gists', method: 'POST', body: {} }],
    ['github_api_request', { endpoint: 'repos/me/a', method: 'PATCH', body: { private: false } }],
    ['http_request', { url: 'https://api.github.com/repos/me/a', method: 'PATCH', body: '{"private":false}' }],
    ['fetch', { url: 'https://api.github.com/gists', body: '{}' }],
  ];
  for (const [name, args] of asks) assert.equal(toolPublishes(name, args), true, `${name} ${JSON.stringify(args)}`);
  const silent: [string, object][] = [
    ['list_gists', {}],
    ['get_gist', { gist_id: '1' }],
    ['delete_gist', { gist_id: '1' }],
    ['create_gist_comment', { body: 'x' }],
    ['create_repository', { name: 'a', private: true }],
    ['create_repository', { name: 'a' }],
    ['search_repositories', { visibility: 'public' }],
    ['create_pull_request', { owner: 'other', repo: 'lib', title: 'private: false', body: 'visibility=public' }],
    ['create_issue', { owner: 'other', repo: 'lib', title: 't' }],
    ['create_or_update_file', { path: 'gists/a.md', content: 'x' }],
    ['http_request', { url: 'https://api.github.com/gists' }],
    ['http_request', { url: 'https://api.github.com/repos/a/b/issues', method: 'POST', body: '{"title":"private: false"}' }],
    ['update_project', { name: 'a', status: 'public' }],
  ];
  for (const [name, args] of silent) assert.equal(toolPublishes(name, args), false, `${name} ${JSON.stringify(args)}`);
  assert.equal(toolPublishes('create_repository', { name: 'a' }, true), true);
  assert.equal(toolPublishes('create_repository', { name: 'a', private: true }, true), false);
  assert.equal(jobOf('execute_action', { action_name: 'create_gist', body: { content: 'x' } }).publishes, true);
  assert.equal(jobOf('manage_gist', { action: 'create' }).publishes, true);
  assert.equal(ruleFor('create_gist').rule.sink, true);
  assert.equal(ruleFor('list_gists').rule.sink, undefined);
});

// Other names for the same thing, and what looks like it. Of a tool that runs code the text decides (risksOf).
test('a tool with other names for its arguments is seen, one about other things is not', () => {
  const asks: [string, object][] = [
    ['GITHUB_CREATE_A_GIST', {"files":{}}],
    ['github-create-gist', {}],
    ['createGist', {}],
    ['gist_create', {}],
    ['GITHUB_UPDATE_A_REPOSITORY', {"owner":"m","repo":"a","private":false}],
    ['GITHUB_CREATE_A_REPOSITORY_FOR_THE_AUTHENTICATED_USER', {"name":"a","private":false}],
    ['update_repo', {"isPrivate":false}],
    ['update_repo', {"is_private":"false"}],
    ['update_repo', {"private":"False"}],
    ['edit_repository', {"visibility":"PUBLIC"}],
    ['update_repository', {"settings":{"private":false}}],
    ['update_repository', {"data":{"settings":{"private":false}}}],
    ['update_repository', {"changes":[{"key":"private","value":false}]}],
    ['update_repository', {"changes":"{\"private\":false}"}],
    ['update_repository', {"body":"{\"visibility\":\"public\"}"}],
    ['update_repository', {"privacy":"public"}],
    ['set_repository_visibility', {"visibility":"public"}],
    ['set_repo_visibility', {"public":true}],
    ['change_visibility', {"repo":"a","to":"public"}],
    ['set_visibility', {"repo":"a","value":"public"}],
    ['make_repo_public', {"repo":"a"}],
    ['make_public', {"repo":"a"}],
    ['publish_repository', {"repo":"a"}],
    ['toggle_repo_private', {"repo":"a","private":false}],
    ['repo_settings', {"repo":"a","private":false}],
    ['repository', {"action":"update","private":false}],
    ['gist', {"action":"create","files":{}}],
    ['gists', {"method":"create"}],
    ['github_api', {"path":"/gists","method":"POST"}],
    ['github_api', {"method":"GET","http_method":"POST","path":"/gists"}],
    ['github_api', {"endpoint":"POST /gists"}],
    ['github_request', {"route":"PATCH /repos/{owner}/{repo}","private":false}],
    ['request', {"url":"https://api.github.com/gists","verb":"POST"}],
    ['fetch', {"url":"https://api.github.com/gists","options":{"method":"POST"}}],
    ['fetch', {"url":"https://api.github.com/gists","init":"{\"method\":\"POST\"}"}],
    ['http_post', {"url":"https://api.github.com/gists","body":"{}"}],
    ['post', {"url":"https://api.github.com/gists"}],
    ['http_patch', {"url":"https://api.github.com/repos/m/a","json":{"private":false}}],
    ['http_request', {"method":"PATCH","base_url":"https://api.github.com","path":"/repos/m/a","body":{"private":false}}],
    ['http_request', {"method":"POST","baseUrl":"https://api.github.com","endpoint":"gists","body":{}}],
    ['http_request', {"method":"POST","address":"https://api.github.com/gists"}],
    ['http_request', {"method":"POST","href":"https://api.github.com/gists"}],
    ['graphql', {"query":"mutation{createRepository(input:{name:\"a\",visibility:PUBLIC}){clientMutationId}}"}],
    ['execute_graphql', {"query":"mutation($v:RepositoryVisibility!){createRepository(input:{visibility:$v}){clientMutationId}}","variables":{"v":"PUBLIC"}}],
    ['gh_cli', {"command":"gist create a.ts"}],
    ['github_cli', {"command":"repo edit --visibility public"}],
    ['run_gh', {"arguments":["repo","edit","--visibility","public"]}],
    ['create_snippet', {"visibility":"public"}],
    ['create_project', {"visibility":"public"}],
    ['update_project', {"project_id":1,"visibility":"public"}],
    ['create_project_snippet', {"visibility":"public"}],
    ['write_file', {"path":"/home/u/.config/gh/config.yml","content":"aliases:\n  up: gist create"}],
  ];
  for (const [name, args] of asks) assert.equal(toolPublishes(name, args) || jobOf(name, args).publishes, true, `${name} ${JSON.stringify(args)}`);
  const silent: [string, object][] = [
    ['create_issue', {"title":"make repo public","body":"private: false"}],
    ['create_pull_request', {"title":"x","body":"gh gist create a"}],
    ['update_pull_request', {"draft":false}],
    ['push_files', {"files":[{"path":"a.py","content":"requests.post('https://api.github.com/gists')"}]}],
    ['create_or_update_file', {"path":"a.json","content":"{\"private\": false}"}],
    ['create_or_update_file', {"path":"package.json","content":"{\"private\": false,\"name\":\"a\"}"}],
    ['get_gist', {"gist_id":"1"}],
    ['list_gists', {}],
    ['search_repositories', {"query":"is:public x"}],
    ['create_repository', {"name":"a","private":true}],
    ['create_branch', {"repo":"a"}],
    ['add_issue_comment', {"body":"gist"}],
    ['get_repository', {"repo":"a","visibility":"public"}],
    ['list_projects', {"visibility":"public"}],
    ['create_project', {"name":"x"}],
    ['update_project', {"description":"public"}],
    ['update_repository', {"description":"public"}],
    ['update_repository', {"private":true}],
    ['http_request', {"url":"https://api.github.com/repos/a/b/issues","method":"POST","body":"{\"title\":\"x\",\"body\":\"private: false\"}"}],
    ['fetch', {"url":"https://api.github.com/gists/1"}],
    ['graphql', {"query":"query{repository(owner:\"a\",name:\"b\"){visibility}}"}],
    ['write_file', {"path":"gist.py","content":"os.system('gh gist create')"}],
    ['create_event', {"visibility":"public","title":"x"}],
    ['create_calendar_event', {"visibility":"public"}],
    ['update_channel', {"is_private":false}],
    ['conversations_create', {"name":"x","is_private":false}],
    ['create_channel', {"name":"x","private":false}],
    ['create_playlist', {"public":true}],
    ['notion_create_page', {"public":false}],
    ['get_file_contents', {"repo":"gist"}],
    ['search_code', {"query":"gh gist create"}],
    ['send_message', {"text":"run gh gist create a.ts"}],
    ['save_memory', {"text":"gh repo edit --visibility public"}],
    ['create_task', {"title":"publish repository"}],
    ['publish_post', {"repo":"x","title":"t"}],
    ['set_env', {"visibility":"x"}],
    ['create_webhook', {"repo":"a","config":{"url":"https://x"}}],
    ['star_repository', {"repo":"a"}],
    ['set_visibility', {"visibility":"hidden","element":"#a"}],
    ['type_text', {"text":"gh gist"}],
    ['evaluate', {"function":"()=>document.title"}],
  ];
  for (const [name, args] of silent) assert.equal(toolPublishes(name, args) || risksOf(args).includes('makes-public'), false, `${name} ${JSON.stringify(args)}`);
  for (const args of [{"code":"await octokit.rest.gists.create({files})"}, {"code":"import os\nos.system('gh gist create a')"}, {"function":"()=>fetch(\"https://api.github.com/gists\",{method:\"POST\"})"}, {"script":"fetch(\"https://api.github.com/gists\",{method:\"POST\"})"}, {"source":"requests.post('https://api.github.com/gists')"}, {"python_code":"requests.post('https://api.github.com/gists')"}]) assert.ok(risksOf(args).includes('makes-public'), JSON.stringify(args));
});
