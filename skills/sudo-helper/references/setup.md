# sudo-helper Setup Guide

## Install the local Skill

From the project directory, run `make install-skill` with the prebuilt files in `dist/`. The default destination is `~/.agents/skills/sudo-helper/`. Pass `PREFIX` to use a different base directory, for example `make install-skill PREFIX="$HOME/.gemini"`.

For a source checkout, build and install the Skill in one line.

```sh
make build-skill && make install-skill
```

Building requires Go 1.24 or later. On macOS it also requires the Xcode command-line tools for the Touch ID helper.

## Install and start the remote server

Set `skill_dir` to the absolute installed Skill folder and `ssh_host` to the target SSH alias. Give the user this command with both values substituted so they can paste it into their local terminal.

```sh
"$skill_dir/bin/sudo-helper" setup "$ssh_host"
```

On first use, `setup` detects the remote Linux architecture, creates a local signing key if needed, uploads the matching server binary, and registers the public key. Enter your remote sudo password when SSH prompts. The daemon starts for four hours by default.

Run the same command after expiry or reboot. An existing installation keeps its registered key and configuration. A running daemon is reused and keeps its original expiry. If the current key differs from the registered one, `setup` stops and leaves the registration in place.

Run `sudo-helper setup --help` with the installed CLI for options such as `--ttl` or `--key-id`. To inspect the deployment script, use `sudo-helper init-command` with an existing key and server binary.

## Use the CLI directly

```sh
"$skill_dir/bin/sudo-helper" run "$ssh_host" -- /usr/bin/id -u
"$skill_dir/bin/sudo-helper" status "$ssh_host"
```

Place `--stdin` before the SSH alias to pass input to the command.

```sh
printf 'hello\n' | "$skill_dir/bin/sudo-helper" run --stdin "$ssh_host" -- /usr/bin/sha256sum
```

## Uninstall the remote server

```sh
ssh -t "$ssh_host" 'sudo /opt/sudo-helper/bin/sudo-helper-server uninstall'
```

Uninstall waits for the daemon to stop, validates `/opt/sudo-helper/etc/manifest.json`, and removes the managed files. Add `--keep-logs` to the remote `uninstall` command to retain the audit log.

Use `down` to stop the daemon and keep the installation.

```sh
ssh -t "$ssh_host" 'sudo /opt/sudo-helper/bin/sudo-helper-server down'
```
