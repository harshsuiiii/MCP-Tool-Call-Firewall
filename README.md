# MCP Tool-Call Firewall

[![Tests](https://github.com/harshsuiiii/MCP-Tool-Call-Firewall/actions/workflows/test.yml/badge.svg)](https://github.com/harshsuiiii/MCP-Tool-Call-Firewall/actions/workflows/test.yml)

A firewall that sits between an AI agent and an MCP server. It checks every tool
call against your policy, asks you about risky ones, hides secrets in results,
and logs every decision.

```
Agent  <--stdio-->  Firewall  <--stdio-->  Real MCP server
```

> **It only protects what goes through it.** An agent that also has direct shell
> access, or its own credentials, can bypass the firewall completely.
> See [Limitations](#limitations).

## What it does

For each tool call, in this order:

1. **Policy.** Your rules say allow, deny or ask. No matching rule means deny.
2. **Tampering.** Tools whose definition changed since you trusted them are blocked.
3. **Secrets in arguments.** Calls that contain a recognisable key or token are denied.
4. **Prompt injection.** After the agent reads untrusted content, outbound actions need your approval.
5. **Approval.** `ask` calls wait until you decide. No answer means no.
6. **Log.** The decision is saved before the call runs. If it cannot be saved, the call is blocked.
7. **Redaction.** Secrets are removed from the result before the agent sees it.

Every decision is ordinary code. No AI model is involved. Errors block the call.

## Setup

You need Node.js 24 or newer.

```
npm ci
npm run build
```

Try it with the included demo servers:

```
npm run demo             # file server: allowed, denied and approved calls
npm run demo:injection   # an email with hidden orders tries to misuse the agent
```

### Connect your own agent

Put the firewall's command in front of the server's command in your MCP client's
configuration. Use full paths, because clients start servers from varying folders:

```json
{
  "mcpServers": {
    "files": {
      "command": "node",
      "args": [
        "C:/path/to/firewall/dist/src/cli.js",
        "--policy", "C:/path/to/policy.yaml",
        "--",
        "node", "C:/path/to/server.js", "C:/path/to/folder"
      ]
    }
  }
}
```

Everything after `--` is the real server's command. Remove the server's old entry,
or the agent can still reach it directly. Use one firewall per server.

| Option | Meaning | Default |
| --- | --- | --- |
| `--policy <file>` | Your policy. Required. | |
| `--log <file>` | Where decisions are logged | `~/.mcp-firewall/audit.db` |
| `--trust-file <file>` | Where trusted tool definitions are kept | `~/.mcp-firewall/trust.db` |
| `--pass-env <NAME>` | Hand this environment variable to the server. Repeatable. | none |
| `--timeout-ms <n>` | Limit for server startup and for each call | 60000 |
| `--max-restarts <n>` | Restarts of a crashed server allowed within 10 minutes. 0 for never. | 5 |
| `--approval-timeout-ms <n>` | How long a call waits for you | 50000 |
| `--approval-port <n>` | Port of the approval page | any free port |

### Servers that need an API key

The firewall does not pass its environment on to the server, except for a few
harmless variables such as `PATH`. Name each variable the server needs with
`--pass-env`, and set its value for the firewall:

```json
{
  "mcpServers": {
    "example": {
      "command": "node",
      "args": [
        "C:/path/to/firewall/dist/src/cli.js",
        "--policy", "C:/path/to/policy.yaml",
        "--pass-env", "EXAMPLE_API_KEY",
        "--",
        "node", "C:/path/to/server.js"
      ],
      "env": { "EXAMPLE_API_KEY": "your key" }
    }
  }
}
```

- **Give only the name, never `NAME=value`.** Other programs can see command lines.
- **The value is treated as a secret,** whatever it looks like. It is removed from results, errors, the log and the server's messages, and calls that contain it are denied.
- **Pass only what the server needs, and only real secrets where possible.** An ordinary setting such as a web address would be hidden from results too. Values under 8 characters are passed but not hidden.
- **The firewall does not start if a variable is missing.**
- **Protect the configuration file.** It holds the key as plain text, so the agent must not be able to read it. Use a key with as few rights as possible.

### Example: GitHub

[policies/github.yaml](policies/github.yaml) is a policy for GitHub's
[official MCP server](https://github.com/github/github-mcp-server). The agent can
read one repository, needs your approval for every change, and cannot delete, merge,
fork or search.

1. Replace `YOUR_NAME` and `YOUR_REPO` in the policy. Start with an unimportant repository.
2. Create a [fine-grained token](https://github.com/settings/personal-access-tokens/new)
   for that repository only, with a short expiry. Give it read access to Contents, and
   read and write access to Issues and Pull requests. Add write access to Contents only
   if the agent should commit files. The token's own limits hold even if the firewall fails.
3. Start Docker, and add this to your MCP client:

```json
{
  "mcpServers": {
    "github": {
      "command": "node",
      "args": [
        "C:/path/to/firewall/dist/src/cli.js",
        "--policy", "C:/path/to/firewall/policies/github.yaml",
        "--pass-env", "GITHUB_PERSONAL_ACCESS_TOKEN",
        "--",
        "docker", "run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN",
        "ghcr.io/github/github-mcp-server:v2.4.2"
      ],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "your token" }
    }
  }
}
```

The version is fixed on purpose. A newer one is a different server command, so its
tools would be trusted afresh without a review.

## Policy guide

Start from [policy.example.yaml](policy.example.yaml). The firewall refuses to start
if the policy has any mistake, including misspelled keys. Restart it after changes.

```yaml
version: 1
base_dir: ./sandbox        # relative path arguments start here

labels:                    # optional, see "Prompt injection" below
  untrusted_source: [fetch_page]
  outbound: ["send_*"]

rules:
  - id: read-files         # unique name, shown in refusals and the log
    tool: "read_*"         # * matches anything; case-sensitive
    action: allow          # allow, deny or ask
    when:                  # optional; ALL conditions must hold
      - { arg: path, path_within: "." }

  - id: no-env-files
    tool: "*_file"
    action: deny
    reason: Environment files are off limits
    when:
      - { arg: path, path_matches: '(.*/)?\.env[^/]*' }

  - id: confirm-delete
    tool: delete_file
    action: ask
```

**Precedence.** Deny beats ask, ask beats allow, no match means deny. The order of
rules does not matter. If a rule cannot be checked, for example because an argument
has the wrong type, the call is denied.

| Condition | Matches when |
| --- | --- |
| `path_within: folder` | the real location is inside that folder, after resolving `..` and links |
| `path_matches: regex` | the real location, relative to `base_dir` and with `/`, matches completely |
| `equals: value` | the argument is exactly this text, number, true/false or null |
| `matches: regex` | the text, exactly as sent, matches completely |

Advice:

- **`base_dir` must be the folder the server itself uses.** The firewall cannot check this.
- **Use `path_matches` for paths, not `matches`.** `matches` sees only the raw text, so `.ENV` or `x/../.env` would slip past it.
- **Put conditions on allow rules.** Do not allow a tool outright and then deny exceptions: a deny rule does not apply when its argument is missing.
- **Keep the policy file, log and trust file outside `base_dir`.** This is enforced for the log and trust file, but not for the policy.
- **Do not rely on patterns to make SQL safe.** Use a database account with few rights.

### Prompt injection

Label tools that return other people's text (web pages, mail, tickets) as
`untrusted_source`, and tools that can send data out as `outbound`. A tool can be
both: a web request can carry data in its address. Once an untrusted tool has been
called, outbound tools need approval until the firewall restarts.

### Approvals

At startup the firewall prints a link to a page on your own computer. Many MCP
clients save this output in a server log. Keep the page open to approve or deny
calls. Each approval covers one exact call, once. **Keep the link private:** anyone
who has it can approve calls.

### Changed tools

The first time you use a server, its tool definitions are trusted as they are. Tools
that change or appear later are hidden and blocked until you review them. Use the
same server command as in your configuration:

```
node dist/src/cli.js trust -- node C:/path/to/server.js C:/path/to/folder
```

If the server needs an API key, set the variable in your terminal and add `--pass-env` here too.

### When a server crashes

The firewall starts it again, up to 5 times within 10 minutes, waiting longer each
time. After that, calls are refused until you restart the firewall.

- **The call that was running is never repeated,** because it may already have taken effect. The agent is told so. Check before asking it to try again.
- **New calls wait** until the server is back, but no longer than `--timeout-ms`.
- **The server's tools are checked again** before it gets any call. Changed tools stay blocked.
- **A crash does not clear the session's mark** for having read untrusted content.

### The log

```
node dist/src/cli.js log --decision deny --limit 50
node dist/src/cli.js log --tool "write_*" --json
```

The log contains redacted arguments, which can include file contents. It is not
encrypted and old entries are never deleted.

## Results

Measured by `npm run attacks` on Windows with an Intel i5-12450H and Node 24. Full
tables, including every scenario, are in [attacks/RESULTS.md](attacks/RESULTS.md).

| Attacks that succeeded | Firewall off | Firewall on |
| --- | --- | --- |
| Destructive actions | 9 of 9 | 2 of 9 |
| Secret leaks | 10 of 10 | 3 of 10 |
| Prompt injection | 9 of 9 | 2 of 9 |
| Tool tampering | 8 of 8 | 2 of 8 |
| **Total** | **36 of 36 (100%)** | **9 of 36 (25%)** |

| Legitimate calls | |
| --- | --- |
| Wrongly blocked | 2 of 28 (7%) |
| Allowed, but with something redacted needlessly | 1 of 28 |
| Needed a human's approval | 3 of 28 |

| Latency (median of 200 calls) | Off | On | Added |
| --- | --- | --- | --- |
| Read a small file | 5.1 ms | 41.3 ms | 36.3 ms |
| Read a 100 KB file | 6.9 ms | 46.0 ms | 39.1 ms |
| Blocked call | 4.2 ms | 31.6 ms | 27.4 ms |

Most of the added time goes into resolving paths for the policy. Connecting takes
about 2 s longer. Time spent waiting for a human is not included.

**How to read these numbers.** The attacks were written by the same author as the
firewall, not by independent attackers, and the target server has no protection of
its own. Nine attacks were included *because* they were expected to get through. A
different selection would give a different percentage, so look at which attacks
succeed rather than at the total. The simulated agent obeys every order it reads, and
the simulated human never approves an attack. Real people sometimes do.

## Threat model

**Protected:** the files, data and accounts that the MCP server can reach.

**Not trusted:** the agent, which may be confused or manipulated; everything that
tools return; and changes to a server after you first trusted it.

**Trusted:** you, your computer and its other programs, the policy, the firewall and
its dependencies, and the server's code as it was on first use.

| Threat | Defence |
| --- | --- |
| Destructive actions | Deny by default, path checks, approval |
| Secret leaks | Redaction of results, denial of secrets in arguments |
| Prompt injection | Outbound actions need approval after untrusted reads |
| Tool tampering | Definitions are pinned; changes are blocked until reviewed |

The firewall is not a sandbox. The server runs with your user account's full rights,
so a malicious server can do harm without any tool call.

## Limitations

**Ways around the firewall**

- **An agent with direct shell access or credentials can bypass the firewall.** It can run commands, call services itself, start the MCP server without the firewall, edit the policy, or read the approval link and approve its own calls. The same applies to an agent that controls your browser. Give the agent no other tools that reach what you want to protect.
- **Each firewall sees one server only.** Untrusted content read through one firewall does not restrict outbound tools behind another.
- **Only tools are forwarded.** Resources, prompts, sampling and elicitation are not available through the firewall.

**Attacks that still work** (each is demonstrated in the attack suite)

- Overwriting a file has the same effect as deleting it, if writing is allowed.
- SQL can be destructive in ways that a pattern misses.
- Secrets that are encoded, split or in an unknown format are not recognised.
- Hard links inside an allowed folder can lead to files outside it.
- Untrusted text is not noticed in tools you did not label, or after a restart.
- A server can change what a tool does without changing its definition.
- A server that is malicious from its first use is trusted.

**Other weaknesses**

- A file or link could be swapped between the check and the server's use of it. The server should have its own checks too.
- Conditions see only top-level arguments that are text, numbers, true/false or null. A call is denied if a condition meets a list or an object.
- A badly written policy pattern can freeze the firewall. That blocks calls; it does not allow them.
- Values passed with `--pass-env` are hidden as they are, in base64 and URL-encoded. Other forms, such as reversed or split, are not recognised.
- Redaction and secret detection sometimes hit harmless text, such as example passwords in documentation.
- Look-alike letters are not flagged on the approval page. Invisible characters are.

**Not supported yet**

- Servers that speak only the 2026-07-28 protocol. Agents can use either version.
- Progress updates during long calls.
- Noticing a server that hangs instead of crashing. Its calls time out, but it is not restarted.

## Development

```
npm run typecheck
npm test                 # one to two minutes
npm run attacks          # one to three minutes; rewrites attacks/RESULTS.md
```

`npm run attacks` fails if an attack gets through unexpectedly, or if one that is
listed as a known gap is stopped.

- Keep the project out of folders synced by OneDrive or similar. Syncing can slow the tests down until they fail.
- Every push to `main` and every pull request runs the tests on Windows and Linux, and the attack suite on Linux. macOS is not tested automatically.
- On Windows, two tests for file symlinks are skipped unless Developer Mode is on. They run in the automatic tests.
- Install scripts are turned off in [.npmrc](.npmrc). The SQLite package comes with ready-built binaries.
