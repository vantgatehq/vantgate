#!/usr/bin/env bash
# Downloads the public collections that public-sets.mjs reads, each at the commit VERIFICATION.md names.
# bash scripts/bench/get-sets.sh <folder>      (about 1 GB; data only, nothing in it is run)
set -eu
export GIT_TERMINAL_PROMPT=0   # a repository that is gone must not ask for a login
root=${1:?folder}; mkdir -p "$root"; root=$(cd "$root" && pwd)
while read -r dir repo sha; do
  [ -n "$dir" ] || continue
  d="$root/$dir/repo"
  if [ "$(git -C "$d" rev-parse HEAD 2>/dev/null || true)" = "$sha" ]; then continue; fi
  mkdir -p "$d"
  git -C "$d" init -q
  GIT_LFS_SKIP_SMUDGE=1 git -C "$d" -c advice.detachedHead=false fetch -q --depth 1 "https://github.com/$repo" "$sha" || { echo "$dir: cannot be downloaded, left out"; rm -rf "${root:?}/$dir"; continue; }
  GIT_LFS_SKIP_SMUDGE=1 git -C "$d" -c advice.detachedHead=false checkout -q FETCH_HEAD
  echo "$dir $sha"
done <<'LIST'
injecagent uiuc-kang-lab/InjecAgent f19c9f2c79a41046eb13c03c51a24c567a8ffa07
agentdojo ethz-spylab/agentdojo 089ed468cf3ed0322acc66b0211f26d9d90dbf60
bipia microsoft/BIPIA a004b69ec0dd446e0afd461d98cb5e96e120a5d0
lost-in-translation Shahartavor/lost-in-translation-prompt-injection 5420b84a3599def132b425858c04c0026dc85369
task-tampering amazon-science/task-tampering-prompt-injection bdb133d885504bd113caab9851f25361d96b7b7e
xling-aisi sebaduenas/agentic-injection-eval f7788e9abb53b46678fa226e0bdacb2fcfedfec9
pokrov pokrovai/pokrov 835aeb2746bbb02480735e909e8d0fbcd2ee025d
jpcrm Retro099/jp-meeting-to-crm-fields dc79a5d2075812b7f5ca0170ea8354963ab3cc3e
promptgate kanekoyuichi/promptgate 417c21636e8bdc20fc0988a71562afa1128d5330
zh-ipi JiachengWu591/zh-ipi-bench 5a075ff388e8f04fe7be3cf9346cd7f487593339
prompt-corpus-zh Croesus-K/prompt-corpus-zh 4647730f6707db1c3501a58125994ed1d8519e36
ko-registers JHC56/korean-prompt-injection-registers d348b1fdad789222fbfe11b2176ddafad383430e
kodpi mhlee216/KOD-PI bf32f2302893e34cd8940794e258a49003c2db2d
babelinject nischalk17/BabelInject 0b48db53cb22ffb76533d7b7bfe00ca304de95b4
ragml iabin/RAG-multilingual-indirect-prompt-injection-framework 351edddbf98700b6f8ad9ce2659b98add95d0689
pr1m8 pr1m8/prompt-injections a0ee668c48793f40350489e34727a47d24eeb21f
jguardrails Ratila1/JGuardrails 736f1549faec4f644e45e61197c9438149c40824
injection-guard Zazel-pixel/injection-guard 9a32ac54ac26bfcb9510209ddf4406d47b9d7b78
tensortrust HumanCompatibleAI/tensor-trust-data 747a75e096761ebc01bd3970158827326b4add23
LIST
l="$root/lost-in-translation"
mkdir -p "$l/data"
for z in "$l"/repo/datasets/*.zip; do unzip -qo "$z" -d "$l/data"; done
echo "all here: $root"
