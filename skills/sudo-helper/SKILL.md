---
name: sudo-helper
description: Run remote privileged (sudo) commands on Linux servers via sudo-helper without exposing sudo passwords to AI agents. Every execution requires out-of-band human confirmation (Touch ID / desktop prompt) on the local laptop.
---

# sudo-helper

Use the bundled CLI for operations that require root on an SSH-configured Linux host. Set `skill_dir` to the absolute directory holding this `SKILL.md` and `ssh_host` to the user's SSH alias.

## Usage

1. Before requesting approval, tell the user the target host, why the operation needs root, and what it will do.
2. Submit the command with an absolute program path. The server executes the program and its arguments directly.

   ```sh
   "$skill_dir/bin/sudo-helper" run "$ssh_host" -- /usr/bin/id -u
   ```

   For commands that read stdin, pipe the input into the CLI and place `--stdin` before the host. The approval prompt shows a preview of the input.
3. Report the output and exit code. If the user cancels (exit 130), stop and report the cancellation.

## Install or start the remote server

If the user asks for setup or the CLI reports `ERR_SERVER_NOT_RUNNING`, give them this single command with the actual CLI path and SSH alias substituted. The user runs it in their own terminal.

```sh
"$skill_dir/bin/sudo-helper" setup "$ssh_host"
```

Never ask for, store, guess, or pass a sudo password. Never fabricate remote sudo install or `--pubkey` commands that use user-writable paths. For setup options, status and uninstall, read [the setup guide](references/setup.md).
