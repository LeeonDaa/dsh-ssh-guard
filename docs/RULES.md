# Rule reference

SSH Guard evaluates one of three operations for every remote action:

| Operation | Target text | Used by |
|---|---|---|
| `exec` | the command string | `ssh_exec` |
| `read` | the resolved path | `ssh_read_file`, `ssh_list_dir` |
| `write` | the resolved path | `ssh_write_file`, and write targets extracted from `ssh_exec` |

Rules live in the session dialog, one per line:

```text
kind action pattern
```

- `kind`: `deny`, `ask`, `allow`
- `action`: `exec`, `read`, `write`, `any`
- `pattern`: JavaScript regular expression; the rest of the line is the pattern, so spaces are allowed
- A line whose first non-space character is `#` is a comment.

## Precedence

1. Built-in denials (never overridable)
2. Read-only mode
3. User `deny`
4. User `ask`
5. User `allow`
6. Built-in confirmations (`ask`), unless a user `allow` matched
7. Mode default (`balanced` allows; `strict` denies)

The path jail runs before a built-in confirmation. A command that matches an `ask` rule but writes outside the workspace is denied without asking.

## Examples

```text
# Block a file by name anywhere.
deny any (^|/)secret\.env$

# Allow the project's own test/build commands in strict mode.
allow exec ^(pnpm|npm|yarn) (test|build|lint|typecheck)$

# Ask before pushing, but let a dedicated release job through.
ask exec ^git push\b
allow exec ^git push origin release$

# Permit a build output directory outside the workspace.
allow write ^/tmp/build/

# Read a system file for diagnostics.
allow read ^/etc/os-release$
```

## Built-in rules

The built-in set is listed in the dialog and returned by the state route. It includes:

- privilege escalation (`sudo`, `doas`, `su`)
- root/home deletion, disk formatting, raw device writes
- shutdown/reboot/poweroff
- fork bombs
- container escape flags (`--privileged`, host PID, `SYS_ADMIN`, host mounts, Docker socket)
- a second `ssh` / `scp` / `sftp` / `rsync` hop inside the remote command
- piping content into a shell
- private keys, cloud credentials and `/etc/shadow`
- kernel memory interfaces

Built-in confirmations include recursive deletion, package installation, network downloads, Git pushes and destructive Git operations, container mutations, process signals, service control, `find -delete`, and crontab edits.

## Path jail

- Relative paths are resolved against the remote workspace.
- `..` is normalized lexically first; a path that escapes the workspace is denied.
- File tools then call `realpath -m` on the remote host and check the result again, catching symlinks that point outside.
- `~`, `$HOME`, `${HOME}`, backticks and `$(…)` in an extracted write path are treated as unknowable and denied unless a path allow rule matches.
- Safe streams (`/dev/null`, `/dev/stdout`, `/dev/stderr`, `/dev/stdin`, `/dev/zero`, `/dev/urandom`, `/dev/random`, `/dev/full`) are allowed as write targets.
- System roots `/etc`, `/proc`, `/sys`, `/dev`, `/boot`, `/root` are not writable; the workspace itself cannot be configured under them.
- Credential directories (`.ssh`, `.aws`, `.config/gcloud`, `.docker/config.json`, `.kube/config`) and authentication databases are not readable or writable.

## Limits

`ssh_exec` write detection understands redirections, `tee`, `rm`, `mv`, `cp`, `install`, `ln`, `touch`, `mkdir`, `truncate`, `chmod`, `chown`, `sed -i`, `perl -i`, `dd of=…`, and one level of `sh -c` / `eval` nesting. A command that writes through an interpreter (`python -c`, `node -e`, a heredoc) is not visible to the scanner. Use the container and remote account as the enforcing boundary for those cases.
