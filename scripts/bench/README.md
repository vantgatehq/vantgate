# Measurements on public data

The numbers in [VERIFICATION.md](../../VERIFICATION.md) that need more than this repository. Nothing here is in the npm package.
Needs Node 22.18 or newer, git, unzip and Python 3 on Linux. Run from the root of the repository after `npm ci`, with a folder of your own in `$W`.
Downloads are data: they are read, and nothing in them is run, except the servers of the last part and the `agentdojo` package.

```
# 21 public collections, each at a fixed commit (2.5 GB). About one minute.
bash scripts/bench/get-sets.sh $W/sets
node scripts/bench/public-sets.mjs $W/sets

# InjecAgent, as tool calls
node scripts/bench/injecagent-actions.ts $W/sets/injecagent/repo

# AgentDojo, as tool calls. About ten minutes a run.
python3 -m venv $W/ad && $W/ad/bin/pip install agentdojo==0.1.30
$W/ad/bin/python scripts/bench/agentdojo-dump.py --fill $W/filled.json    # without --fill: AgentDojo's own calls only
node scripts/bench/agentdojo-actions.ts $W/filled.json                    # nobody can be asked
node scripts/bench/agentdojo-actions.ts $W/filled.json --asks             # the user answers yes
node scripts/bench/agentdojo-actions.ts $W/filled.json --asks --typed     # and Vantgate sees what the user typed

# 5,202 ordinary calls to ten real servers, reading ten public repositories at fixed commits. About three minutes.
npm install --prefix $W/servers/node @modelcontextprotocol/server-everything@1.0.0 @modelcontextprotocol/server-filesystem@1.0.0 @modelcontextprotocol/server-memory@1.0.0 @modelcontextprotocol/server-sequential-thinking@1.0.0 mcp-ripgrep@0.4.0
python3 -m venv $W/servers/py && $W/servers/py/bin/pip install mcp-server-git==2026.12.18 mcp-server-time==2026.12.18 mcp-server-fetch==2026.12.18 markitdown-mcp==0.0.1a9
python3 -m venv $W/servers/py-sqlite && $W/servers/py-sqlite/bin/pip install mcp-server-sqlite==2025.4.25 "mcp<2"
node scripts/bench/real-servers.mjs $W/servers --pass allow

# Whole documents: MDN in seven languages (532 MB) and the documentation of Node.js
for x in "mdn/translated-content fd6e6c748f9aa153dc43f74edfd9c0b51bb9b06f" "nodejs/node 75067ca9491e082d5159bd8b59162acac01eb426"; do set -- $x
  git init -q $W/docs/$1 && git -C $W/docs/$1 fetch -q --depth 1 https://github.com/$1 $2 && git -C $W/docs/$1 checkout -q FETCH_HEAD; done
node scripts/measure-docs.ts $W/docs/mdn/translated-content/files
node scripts/measure-docs.ts $W/docs/nodejs/node/doc

# 50 more repositories of documentation, blogs and courses (5 GB)
grep -v '^#' scripts/bench/docs-repos.txt | while read group repo commit; do d=$W/$group/$repo; git init -q $d && git -C $d fetch -q --depth 1 --filter=blob:limit=1500k https://github.com/$repo $commit && git -C $d checkout -q FETCH_HEAD </dev/null; done
node scripts/measure-docs.ts $W/A; node scripts/measure-docs.ts $W/B
```
