# SSH Guard

SSH Guard gives an agent a guarded SSH capability instead of a transparent remote shell. A shield button in the composer configures one session's target and policy. The agent receives five tools (`ssh_exec`, `ssh_read_file`, `ssh_write_file`, `ssh_list_dir`, `ssh_status`); every operation is checked before an SSH process is spawned.

## What it does

- Stores host, port, user, remote workspace, container runtime, container name, optional key path, mode and rules per session.
- Applies built-in denials, per-session deny/ask/allow rules, read-only or strict modes, and a workspace path jail.
- Runs commands and file operations on the host or through `docker exec` / `podman exec`.
- Blocks direct SSH-like commands through local shell tools while protection is on.
- Shows recent guarded actions in the dialog and adds a policy summary to the model prompt.
- Inherits the parent policy for subagent and fork sessions.

## What it is not

- Not a sandbox. Remote processes run as your SSH user; the container and account permissions are the real isolation boundary.
- Not a password manager. SSH agent or key files only.
- Not a guarantee that every hidden write is detected. Shell command scanning is heuristic; interpreter-level writes are outside its view.
- Not a replacement for DSH approval settings. `ask` rules fail closed when the session approval policy is `never`.

## Usage

1. Install the bundle and open a conversation.
2. Click the shield button in the composer tool row.
3. Fill in the target and workspace, choose a mode, add rules.
4. Test the connection, then save.
5. Ask the agent to use the guarded tools. Direct `bash ssh …` calls are refused.
