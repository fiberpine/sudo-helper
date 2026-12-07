package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// InitCommandOptions configures generation of the tamper-resistant remote deploy+up command.
type InitCommandOptions struct {
	Host          string
	ServerBinPath string
	ServerID      string
	KeyID         string
	PublicKeyB64  string
	TTL           string
	firstInstall  bool
}

type initDeployment struct {
	binary      string
	destination string
	command     string
}

// FileSHA256 computes lowercase hex SHA-256 of a local file.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// BuildInitCommands produces the scp + atomic root-verified install --up commands.
func BuildInitCommands(opts InitCommandOptions) (string, string, error) {
	deploy, err := prepareInitDeployment(opts)
	if err != nil {
		return "", "", err
	}
	scpCmd := fmt.Sprintf("scp -- %s %s", shellSingleQuote(deploy.binary), shellSingleQuote(deploy.destination))
	sshCmd := fmt.Sprintf("ssh -t -- %s %s", shellSingleQuote(opts.Host), shellSingleQuote(deploy.command))
	return scpCmd, sshCmd, nil
}

func checkSetupHost(host string) error {
	if host == "" || strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t\r\n/\\") {
		return fmt.Errorf("invalid SSH destination %q", host)
	}
	return nil
}

func prepareInitDeployment(opts InitCommandOptions) (initDeployment, error) {
	if err := checkSetupHost(opts.Host); err != nil {
		return initDeployment{}, err
	}
	if opts.ServerBinPath == "" || opts.PublicKeyB64 == "" {
		return initDeployment{}, fmt.Errorf("server binary and client public key are required")
	}
	if opts.ServerID == "" {
		opts.ServerID = opts.Host
	}
	if opts.KeyID == "" {
		opts.KeyID = "default"
	}
	if opts.TTL == "" {
		opts.TTL = "4h"
	}
	binary, err := filepath.Abs(opts.ServerBinPath)
	if err != nil {
		return initDeployment{}, err
	}
	sum, err := FileSHA256(binary)
	if err != nil {
		return initDeployment{}, fmt.Errorf("hash %s: %w", binary, err)
	}

	staging := "/tmp/sudo-helper-server-" + rand.Text() + ".staging"

	// Serialize publication and configuration updates under the root-owned install directory.
	// The uploaded file is copied into that directory before checking the expected digest.
	firstInstallGuard := ""
	if opts.firstInstall {
		firstInstallGuard = `if [ -e /opt/sudo-helper/etc/config.json ] || [ -e /opt/sudo-helper/etc/manifest.json ]; then
    printf '%s\n' 'Server appeared during setup. Rerun setup to use the existing installation.' >&2
    exit 1
fi`
	}
	inner := fmt.Sprintf(`set -eu
install -d -o root -g root -m 0755 /opt/sudo-helper/bin
lock=/opt/sudo-helper/.deploy-lock
mkdir -m 0700 "$lock"
trap 'rm -f "$lock/server"; rmdir "$lock"' EXIT
trap 'exit 1' HUP INT TERM
%s
install -o root -g root -m 0755 %s "$lock/server"
printf '%%s  %%s\n' %s "$lock/server" | sha256sum -c -
mv -f "$lock/server" /opt/sudo-helper/bin/sudo-helper-server
/opt/sudo-helper/bin/sudo-helper-server install --user "${SUDO_USER:-}" --server-id %s --key-id %s --pubkey %s --up --ttl %s`,
		firstInstallGuard,
		shellSingleQuote(staging),
		shellSingleQuote(sum),
		shellSingleQuote(opts.ServerID),
		shellSingleQuote(opts.KeyID),
		shellSingleQuote(opts.PublicKeyB64),
		shellSingleQuote(opts.TTL),
	)

	remote := "trap " + shellSingleQuote("rm -f "+shellSingleQuote(staging)) + " EXIT\n" +
		"trap 'exit 1' HUP INT TERM\n" +
		"sudo /bin/sh -c " + shellSingleQuote(inner)
	return initDeployment{
		binary:      binary,
		destination: opts.Host + ":" + staging,
		command:     "/bin/sh -c " + shellSingleQuote(remote),
	}, nil
}

// Deploy uploads the selected server and hands the sudo prompt directly to the operator's terminal.
func Deploy(ctx context.Context, opts InitCommandOptions) error {
	opts.firstInstall = true
	deploy, err := prepareInitDeployment(opts)
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Uploading the server binary to %s…\n", opts.Host)
	upload := exec.CommandContext(ctx, "scp", "--", deploy.binary, deploy.destination)
	upload.Stdin, upload.Stdout, upload.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := upload.Run(); err != nil {
		return fmt.Errorf("upload server binary: %w", err)
	}

	fmt.Fprintln(os.Stderr, "Enter the remote sudo password in this terminal when prompted.")
	install := exec.CommandContext(ctx, "ssh", "-t", "--", opts.Host, deploy.command)
	install.Stdin, install.Stdout, install.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := install.Run(); err != nil {
		return fmt.Errorf("install and start server: %w", err)
	}
	return nil
}

// Installation describes the remote server without making privileged changes.
type Installation struct {
	Platform  string
	Installed bool
	Running   bool
	Clients   map[string]installedClient
}

type installedClient struct {
	PublicKeyB64 string `json:"public_key_b64"`
}

// ProbeInstallation distinguishes an uninstalled server from a stopped or running one.
func ProbeInstallation(ctx context.Context, host string) (Installation, error) {
	var state Installation
	if err := checkSetupHost(host); err != nil {
		return state, err
	}
	probe := exec.CommandContext(ctx, "ssh", "-T", "--", host,
		`printf 'sudo-helper-platform %s %s\n' "$(uname -s)" "$(uname -m)"
bin=/opt/sudo-helper/bin/sudo-helper-server
config=/opt/sudo-helper/etc/config.json
manifest=/opt/sudo-helper/etc/manifest.json
if [ -x "$bin" ] && [ -r "$config" ] && [ -r "$manifest" ]; then
	if "$bin" status >/dev/null 2>&1; then
		printf 'sudo-helper-state running\n'
	else
		printf 'sudo-helper-state stopped\n'
	fi
	printf 'sudo-helper-config\n'
	cat "$config"
elif [ -e "$config" ] || [ -e "$manifest" ]; then
	printf 'sudo-helper-state incomplete\n'
else
	printf 'sudo-helper-state missing\n'
fi`)
	probe.Stderr = os.Stderr
	out, err := probe.Output()
	if err != nil {
		return state, fmt.Errorf("query remote installation: %w", err)
	}

	return parseProbeOutput(out)
}

func parseProbeOutput(out []byte) (Installation, error) {
	var state Installation
	report, config, _ := strings.Cut(string(out), "\nsudo-helper-config\n")
	var status string
	for _, line := range strings.Split(report, "\n") {
		if value, ok := strings.CutPrefix(line, "sudo-helper-platform "); ok {
			state.Platform = strings.TrimSpace(value)
		}
		if value, ok := strings.CutPrefix(line, "sudo-helper-state "); ok {
			status = strings.TrimSpace(value)
		}
	}
	switch status {
	case "missing":
		return state, nil
	case "running", "stopped":
		var registration struct {
			Clients map[string]installedClient `json:"clients"`
		}
		if err := json.Unmarshal([]byte(config), &registration); err != nil {
			return state, fmt.Errorf("read remote client registration: %w", err)
		}
		state.Installed = true
		state.Running = status == "running"
		state.Clients = registration.Clients
		return state, nil
	case "incomplete":
		return state, fmt.Errorf("remote installation is incomplete; review the existing files under /opt/sudo-helper before repairing it")
	default:
		return state, fmt.Errorf("remote did not return an installation status")
	}
}

// BundledServerBinary selects the packaged binary for a detected Linux platform.
func BundledServerBinary(platform string) (string, error) {
	var filename string
	switch platform {
	case "Linux x86_64", "Linux amd64":
		filename = "sudo-helper-server-linux-amd64"
	case "Linux aarch64", "Linux arm64":
		filename = "sudo-helper-server-linux-arm64"
	default:
		return "", fmt.Errorf("unsupported remote platform %q (need Linux amd64 or arm64)", platform)
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate bundled binaries: %w", err)
	}
	binary := filepath.Join(filepath.Dir(exe), filename)
	info, err := os.Stat(binary)
	if err != nil {
		return "", fmt.Errorf("locate bundled server binary: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("bundled server binary is not a regular file: %s", binary)
	}
	return binary, nil
}

// StartInstalled starts an existing installation through the user's SSH terminal.
func StartInstalled(ctx context.Context, host string, ttl time.Duration) error {
	if err := checkSetupHost(host); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "ssh", "-t", "--", host,
		"sudo "+DefaultRemoteServerBin+" up --ttl "+shellSingleQuote(ttl.String()))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("start installed server: %w", err)
	}
	return nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
