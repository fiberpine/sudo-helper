# sudo-helper

**Approve remote `sudo` commands from your laptop — zero password exposure, zero permanent `sudoers` edits.**

[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white)](go.mod)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-stdlib%20only-2EA44F?style=flat-square)](go.mod)
[![Client Platforms](https://img.shields.io/badge/Client-macOS%20%7C%20Linux%20%7C%20Windows-555555?style=flat-square)](#how-security-guarantees-work)
[![Server Platform](https://img.shields.io/badge/Server-Linux%20x86__64%20%7C%20arm64-FCC624?style=flat-square&logo=linux&logoColor=black)](#quick-start)
[![Out-of-Band Auth](https://img.shields.io/badge/Auth-Touch%20ID%20%7C%20OS%20Dialog-6E56CF?style=flat-square)](#protocol--execution-sequence)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

`sudo-helper` lets AI coding agents (Claude Code, Codex, Antigravity, etc.) request privileged commands on remote Linux servers over SSH. Every execution requires out-of-band human review and cryptographic approval on your own device before the remote server runs anything.

[Architecture](#architecture) · [Quick Start](#quick-start) · [Protocol](#protocol--execution-sequence) · [Security](#how-security-guarantees-work) · [Setup Guide](skills/sudo-helper/references/setup.md)

---

## Architecture

![sudo-helper Architecture](docs/architecture.svg)

---

## Why `sudo-helper`?

| Approach | Password never leaves Mac/PC | No `sudoers` / PAM edits | No permanent daemon | Per-command approval (WYSIWYS) | Cross-platform |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Pass password / `askpass` over SSH | ❌ | ✅ | ✅ | ⚠️ Wrapper only | ⚠️ |
| `NOPASSWD` in `/etc/sudoers` | ✅ | ❌ | ✅ | ❌ | ✅ |
| `Secretive` + `pam-ssh-agent` | ✅ | ❌ (PAM `.so`) | ✅ | ❌ (generic SSH auth) | ❌ (macOS only) |
| **`sudo-helper`** | ✅ | ✅ | ✅ (`--ttl`) | ✅ | ✅ (macOS / Linux / Win) |

---

## Quick Start

Use an SSH alias for a Linux host where you have sudo access.

1. **Install the Agent Skill locally.** Run this from the project directory:

   ```sh
   make install-skill
   ```

   This installs the Skill and its CLI to `~/.agents/skills/sudo-helper/` using the prebuilt files in `dist/`. If building from source, run `make build-skill` first. See [build and installation details](skills/sudo-helper/references/setup.md#install-the-local-skill).

2. **Set up the remote host.** Substitute your SSH alias and run this in your own local terminal:

   ```sh
   "$HOME/.agents/skills/sudo-helper/bin/sudo-helper" setup my-server
   ```

   One command installs and starts a missing server, starts a stopped server, or reports that it is already running. Enter the remote sudo password when SSH prompts. Run the same command after a reboot or when the session expires.

## Usage

Ask your coding agent to run a privileged command on the SSH host—for example:

> “Use `sudo-helper` on `my-server` to run `/usr/bin/id -u`.”

Inspect the exact command, host, working directory, and optional `stdin` preview in your local approval prompt, then approve with Touch ID on macOS (or your OS passphrase prompt). The agent receives only the command output and exit code. See [CLI examples and uninstall](skills/sudo-helper/references/setup.md) for more options.

---

## Protocol & Execution Sequence

Every remote execution goes through a **Challenge-Response** handshake bound to the exact command vector (`program`, `args`, `cwd`, `stdin_sha256`), target `server_id`, and a 32-byte single-use `nonce`:

```mermaid
sequenceDiagram
    autonumber
    actor Human
    participant Agent
    participant CLI as sudo-helper
    participant Prompt as Auth Prompt
    participant Bridge as connect Process
    participant Server as server daemon

    Note over Human,Server: Phase 0 — Human activates temporary session (types sudo once)
    Human->>CLI: sudo-helper setup host
    CLI->>Server: Install if missing and ensure the daemon is running
    Server-->>Human: Listening on /run/sudo-helper/server.sock

    Note over Agent,Server: Phase 1 — Request & single-use challenge
    Agent->>CLI: sudo-helper run host -- /usr/bin/systemctl restart nginx
    CLI->>Bridge: ssh -T host ".../sudo-helper-server connect"
    CLI->>Server: hello { key_id, program, args, cwd, stdin_sha256 }
    Server->>Server: Validate key_id & policy
    Server-->>CLI: challenge { server_id, nonce, expires_at }

    Note over CLI,Prompt: Phase 2 — Out-of-band approval (WYSIWYS)
    CLI->>Prompt: Canonical SignPayload
    Prompt->>Human: Show host, cwd, command & stdin preview
    Human->>Prompt: Touch ID / Passphrase
    Prompt-->>CLI: ECDSA P-256 signature

    Note over CLI,Server: Phase 3 — Verify & execute
    CLI->>Server: exec { signature, stdin_b64 }
    Server->>Server: Verify stdin_sha256, consume nonce, verify ECDSA
    Server->>Server: execve(program, argv) + log to audit.log
    Server-->>CLI: stdout / stderr chunks + exit code
    CLI-->>Agent: Output & exit code
```

---

## How Security Guarantees Work

1. **Zero Password Exposure**: The agent and local client never ask for, store, or transmit your server `sudo` password. When setup needs to install or start the daemon, enter the remote sudo password in your own interactive terminal.
2. **No Permanent Privilege Persistence**: Does not edit `/etc/sudoers`, `/etc/pam.d/sudo`, or install a `systemd` service. When `--ttl` (default `4h`) or `--idle` (default `1h`) expires—or when you run `down`—the daemon exits and removes its Unix socket.
3. **Anti-TOCTOU Root Installation**: On first setup, the installer copies the upload into a root-owned staging directory, verifies its SHA-256 checksum, then installs and starts the server. Normal SSH users and remote agents cannot replace or modify `/opt/sudo-helper/bin/sudo-helper-server` or `/opt/sudo-helper/etc/config.json`.
4. **Out-of-Band Human Approval**: Approvals never read from `stdin`, preventing an agent from piping `yes` or a passphrase into the CLI.
   - **macOS**: Uses `sudo-helper-touchid` (`CommandReviewPanel` `NSPanel` + `NSGridView` inspecting host, working directory, command, and `stdin` preview, followed by `LAContext` Touch ID & Login Keychain unlock—ad-hoc signed with Hardened Runtime, no `.app` bundle or Apple Developer certificate required).
   - **Linux**: Uses `pinentry`, `zenity`, `kdialog`, or direct `/dev/tty` fallback.
   - **Windows**: Uses a top-most Windows Forms modal dialog (`System.Windows.Forms`).
5. **What You See Is What You Sign (WYSIWYS)**: The signature covers `{ v, server_id, key_id, nonce, expires_at, program, args, cwd, stdin_sha256 }`. Changing a single argument, forwarding a signature to a different server, or replaying a captured message fails verification.
6. **No Shell Injection**: Remote execution calls `execve` directly with `program` + `argv[]` and a sanitized `PATH`—never `/bin/sh -c`.

---

## Repository Layout

```text
sudo-helper/
├── Makefile                        # Cross-compilation & native helper build
├── go.mod                          # Zero external dependencies (Go stdlib only)
├── pkg/
│   ├── protocol/                   # NDJSON messages & canonical signing payload
│   └── crypto/                     # ECDSA P-256 sign/verify & PBKDF2+AES-GCM keystore
├── cmd/
│   ├── sudo-helper-server/         # Linux server CLI (install/up/connect/status/down/uninstall)
│   └── sudo-helper/                # Cross-platform client CLI (setup/init-command/run/status)
├── internal/
│   ├── server/                     # Config, manifest, daemon, nonce pool, policy, execve, audit
│   └── client/                     # SSH bridge, bootstrap generator, OS out-of-band signers
├── native/darwin-touchid/          # Minimal Objective-C Touch ID + CommandReviewPanel helper
├── skills/sudo-helper/             # Agent Skill & setup reference
└── scripts/                        # Skill installer & local smoke test scripts
```

## License

[MIT](LICENSE)
