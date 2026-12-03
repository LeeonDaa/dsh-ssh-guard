# SSH Guard

> A leash for your agent's SSH access.
>
> Configure a remote host, user, workspace, container and rules from a composer button. Every remote operation is checked before it reaches SSH, and the agent's attempts to step around the guard with a local `ssh` command are blocked.

[中文](README.md) · [Rule syntax](docs/RULES.md) · [Security model](SECURITY.md) · [Plugin details](docs/DETAIL.md)

---

## Different from a transparent remote workspace

The community already has transparent remote-workspace plugins such as [dsh-remote](https://github.com/ZeaoZhang/dsh-remote), [dsh-remote-ssh](https://github.com/ZhangFengshun/dsh-remote-ssh), and [`dsh-permission-remote`](https://www.npmjs.com/package/dsh-permission-remote). They run the standard `bash` / `read` / `write` / `edit` tools on an SSH host and optimize for "it feels local".

SSH Guard optimizes for the opposite: **remote development should be grantable, explainable and refusable.**

Its four layers of behavior constraint:

1. **Narrow capabilities** — not an arbitrary remote shell, but five meaningful tools: `ssh_exec`, `ssh_read_file`, `ssh_write_file`, `ssh_list_dir`, `ssh_status`.
2. **Policy engine** — built-in denials → per-session deny/ask/allow rules → read-only/strict modes → workspace path jail.
3. **Bypass tripwire** — while protection is on, local `ssh`, `scp`, `sftp`, `rsync` and direct container access through shell tools are denied by a tool guard, forcing the guarded path.
4. **Accountability** — every guarded operation enters a session audit ring; the policy vault is HMAC-authenticated and fails closed on tampering.

## Features

- **Per-session composer button** in `conversation.input.left`; each session keeps its own policy.
- **Protection switch** — turn the guard on or off for the session. Off disables policy checks but keeps the tools and audit visible.
- **Target fields** — host/IP, port, user, remote workspace, container runtime (docker/podman), container name, optional private-key path.
- **Modes** — read-only; strict allow-list; balanced (built-in denials + user rules + workspace jail).
- **User rules** — `deny` / `ask` / `allow` × `exec` / `read` / `write` / `any`, matched as JavaScript regular expressions.
- **Built-in rules** — privilege escalation, root/home deletion, disk formatting, power changes, fork bombs, container escapes, second SSH hops, pipe-to-shell, private-key reads, and more.
- **Container confinement** — commands and file operations run through `docker exec -i <container> sh -lc …` or the podman equivalent, with the configured workspace as cwd.
- **Path jail** — reads and writes are normalized, then resolved remotely with `realpath -m` to catch symlink escapes. System and credential directories stay denied.
- **Bypass guard** — direct SSH-like commands through local shell tools are refused while protection is on. The agent has no tool that can edit or relax the policy.
- **Inheritance** — subagent and fork sessions inherit the parent policy, so delegation does not bypass the rules.
- **Audit** — the dialog shows the 30 most recent guarded actions; tool results also remain in the session log.

## Install

Requires DeepSeek Harness `0.2.3-alpha.2` or later, below `0.3.0`, and Node.js 20+. Linux remotes are recommended; macOS works when `sh`, `realpath` and the chosen container CLI are available.

```bash
git clone https://github.com/LeeonDaa/dsh-ssh-guard.git
```

In the DSH Web UI, use **Plugins → Add plugin** and select the local directory; or let an agent run `plugin_manager` `install_bundle` against that directory. After installation, open a conversation and look for the shield button at the left of the composer toolbar.

> Key/SSH-agent authentication only. The plugin never stores a password and has no interactive password prompt; that would create a second copy of the credential in browser and session data.

### Quick start

1. Click the **SSH** button beside the composer.
2. Fill in host, user and remote workspace; add a container name and runtime when needed.
3. Choose a mode and add rules as needed; use **Test connection** before saving.
4. Keep protection on and click **Save policy**.
5. Ask the agent to use `ssh_status`, `ssh_read_file`, `ssh_exec`, etc. Direct `bash ssh …` calls are denied.

## Tools

| Tool | Purpose |
|---|---|
| `ssh_status` | Probe the SSH target: user, host, workspace, kernel and container |
| `ssh_read_file` | Read a line range from a text file under the workspace |
| `ssh_write_file` | Write/overwrite a file under the workspace, optionally creating parents |
| `ssh_list_dir` | List a directory under the workspace |
| `ssh_exec` | Run one command in the workspace or container and return exit code, stdout and stderr |

The tools are visible to the model only when the current session (or an inherited parent) has a policy. Read-only sessions hide `ssh_exec` and `ssh_write_file`.

## Rules

One rule per line:

```text
# kind action pattern
deny  any   (^|/)secret\.env$
allow exec  ^(pnpm|npm) (test|build|lint)$
ask   exec  ^git push\b
allow write ^src/
```

- `kind`: `deny`, `ask`, or `allow`. An allow rule can override a built-in confirmation rule, never a built-in denial.
- `action`: `exec`, `read`, `write`, or `any`.
- `pattern`: a JavaScript regular expression matched against the command text or path; patterns may contain spaces.
- Precedence: built-in denial > user deny > user ask > user allow > built-in ask > mode default.
- The path jail is independent: an out-of-workspace write is denied even if an `ask` rule also matches. `allow write` / `allow read` can grant paths outside the workspace, but writes under `/etc`, `/proc`, `/sys`, `/dev`, `/boot` and `/root` remain built-in denials, and credential directories remain denied for both reads and writes.

### `ask` and approval policy

An `ask` rule calls DSH's `ctx.approval`. If the session permission preset is "danger full access / never ask", the approval service rejects (fail closed); use an explicit `allow` rule or switch that session to the `ask` approval policy.

## Security model

- **A guardrail, not a sandbox**: remote processes still run as your SSH user. The real isolation boundary is the container, the remote account, and network policy.
- **Command write detection is heuristic**: redirections, common mutating commands, `sh -c` and `eval` are scanned; writes inside `python -c`, `node -e`, heredocs and similar interpreters are not visible. Use a container and a restricted account when you need a hard boundary.
- **Path jail**: file tools resolve symlinks remotely with `realpath -m`; `ssh_exec` write paths are scanned lexically, so symlink escapes inside arbitrary commands rely on the container/account boundary.
- **Bypass guard is tool-level**: it blocks the agent's `bash` / `terminal_send` calls into SSH clients, not other plugins, existing OS sessions, or manual user actions.
- **The vault is tamper-evident, not tamper-proof**: `sessions.json` is HMAC-authenticated with `vault.key`; a modified file fails closed. The same OS account can still delete it, after which the policy is empty and the tools are unavailable.
- **The audit ring is in memory**: the dialog's recent items reset on restart; model-visible tool results remain in the session log.
- **No passwords**: SSH agent or key files only.

## Development

No runtime dependencies. Both halves are plain ESM JavaScript.

```bash
npm run check   # syntax check
npm test        # node --test, 57+ unit/integration cases
```

Tests use a fake `ssh` executable, so no real SSH server is needed. They cover policy decisions, path jail, HMAC storage, HTTP routes, tool execution, bypass guard and client registration.

## Layout

```text
index.js            Host plugin entry
client.js           Composer button and policy dialog
lib/config.js       Configuration validation
lib/policy.js       Policy engine and write-path scanner
lib/ssh.js          OpenSSH transport, command assembly, path resolution
lib/store.js        HMAC policy vault and audit ring
lib/tools.js        Five agent tools
lib/routes.js       /ssh-guard HTTP routes
lib/bypass.js       Bypass tripwire
lib/prompt.js       Model-visible policy summary
locale/             Plugin-manager title and description
docs/               Details and rule reference
test/               node:test suites
```

## License

MIT © 2026 LeeonDaa
