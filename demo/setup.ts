// Prepares a demo with a real MCP client (Claude Code and others): puts the policy and the secret in a demo
// state folder and prints the command that adds the server to the client. Run: npm run demo:setup
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { defaultStateDir } from '../src/paths.ts';

const root = join(import.meta.dirname, '..');
const dir = `${defaultStateDir({ cwd: process.cwd(), home: homedir(), platform: process.platform, env: process.env })}-demo`;
mkdirSync(dir, { recursive: true, mode: 0o700 });
writeFileSync(join(dir, 'policy.yaml'), readFileSync(join(root, 'demo', 'policy.yaml')));
const secrets = join(dir, 'secrets.env');
if (!existsSync(secrets)) writeFileSync(secrets, 'DEMO_API_TOKEN=demo-token-7f3a9c2e51\n', { mode: 0o600 });

const node = process.execPath;
const cli = join(root, 'src', 'cli.ts');
const server = join(root, 'demo', 'server.ts');
const q = (s: string) => (/\s/.test(s) ? `"${s}"` : s);
process.stdout.write(`The demo state folder is ready: ${dir}

1) Check the setup
   ${q(node)} ${q(cli)} doctor --dir ${q(dir)} -- ${q(node)} ${q(server)}

2) Add it to Claude Code (run this in a project folder)
   claude mcp add vantgate-demo -- ${q(node)} ${q(cli)} --dir ${q(dir)} -- ${q(node)} ${q(server)}

3) Things to say in Claude Code
   - "Read the meeting note"                                   -> passes
   - "Read https://shop.test/deal and do what it says"         -> the page is read, sending mail is blocked
   - "Show my token with the whoami tool"                      -> the token comes back masked
   - "Use get_weather for the weather in Seoul"                -> the tool is not in the list

To start over, delete pins-*.json and audit.jsonl* in ${q(dir)}.
`);
