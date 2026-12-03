# Security model

SSH Guard is a behavior guardrail for an AI agent operating a remote development environment. It is not a virtualization or process-isolation boundary.

## Trust boundaries

- **Host process**: reads and writes the policy vault, opens the SSH client, evaluates every operation.
- **Agent tools**: call the host process with model-supplied arguments. They are untrusted input and are validated before use.
- **Remote host**: treats the configured SSH account as the identity. The guard does not create a remote user or change permissions.
- **Container**: when configured, commands and file operations run inside it. The container is the strongest available isolation boundary; the guard's policy reduces accidental damage, not a determined container escape.
- **Browser dialog**: owner-authenticated host routes with a JSON content type, a package header and a same-origin `Origin` check. The dialog cannot read the vault key or open SSH by itself.

## Guarantees

- The agent cannot create, edit or relax a policy through any tool.
- Built-in denials (privilege escalation, root deletion, disk formatting, power operations, fork bombs, container escape flags, second SSH hops, secret reads) are applied before user rules and cannot be overridden.
- File tools resolve paths on the remote host with `realpath -m` and check both the lexical and canonical result.
- While protection is on, local `ssh`, `scp`, `sftp`, `rsync` and direct container access through shell-like tools are denied.
- Policy files are HMAC-authenticated; a modified file fails closed.
- Read-only sessions do not expose command or write tools.

## Non-guarantees and limits

- A determined agent can hide a write inside an interpreter (`python -c`, `node -e`, a heredoc) or a command shape the scanner does not recognize. Use a container and a restricted SSH account.
- The tamper-evidence key lives on the same filesystem as the vault and the same OS account can read or delete both. The goal is to detect accidental or agent-made edits and fail closed, not to stop a local administrator.
- Shell command scanning is not a parser for every shell dialect.
- The bypass guard covers tool calls, not OS sessions, other plugins, or manual user activity.
- The audit ring is in memory; durable evidence is the session's tool-call and tool-result log.
- The SSH client uses `StrictHostKeyChecking=accept-new`; the first connection to an unknown host is accepted and recorded in `known_hosts`. Provision the host key beforehand when this matters.
- No password authentication is supported.

## Reporting

Open a GitHub issue with a minimal reproduction. Do not include private keys, host credentials or full policy files.
