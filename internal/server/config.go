package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

const (
	DefaultInstallRoot = "/opt/sudo-helper"
	DefaultBinPath     = "/opt/sudo-helper/bin/sudo-helper-server"
	DefaultConfigPath  = "/opt/sudo-helper/etc/config.json"
	DefaultManifest    = "/opt/sudo-helper/etc/manifest.json"
	DefaultAuditLog    = "/opt/sudo-helper/log/audit.log"

	PolicyModeAllowSigned = "allow_signed"
	PolicyModeAllowlist   = "allowlist"
)

// ClientKey defines an authorized client public key.
type ClientKey struct {
	PublicKeyB64 string `json:"public_key_b64"`
}

// PolicyConfig governs server-side command authorization.
type PolicyConfig struct {
	Mode          string   `json:"mode"`
	AllowPrograms []string `json:"allow_programs,omitempty"`
	DenyPrograms  []string `json:"deny_programs,omitempty"`
}

// Config is stored at /opt/sudo-helper/etc/config.json (owned by root).
type Config struct {
	Version     int                  `json:"version"`
	ServerID    string               `json:"server_id"`
	AllowedUser string               `json:"allowed_user"`
	Clients     map[string]ClientKey `json:"clients"`
	Policy      PolicyConfig         `json:"policy"`
}

// LoadConfig reads and validates Config from path.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.ServerID == "" {
		return nil, errors.New("config missing server_id")
	}
	if cfg.AllowedUser == "" {
		return nil, errors.New("config missing allowed_user")
	}
	if cfg.Policy.Mode == "" {
		cfg.Policy.Mode = PolicyModeAllowSigned
	}
	return &cfg, nil
}

// SaveConfig writes Config atomically with mode 0644.
func SaveConfig(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// VerifyRootOwned ensures path is not a symlink, is owned by uid 0, and is not group/world writable.
func VerifyRootOwned(path string, expectDir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symlink", path)
	}
	if expectDir && !info.IsDir() {
		return fmt.Errorf("%s must be a directory", path)
	}
	if !expectDir && !info.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular file", path)
	}
	if info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("%s has unsafe permissions %o (writable by group/other)", path, info.Mode().Perm())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("unable to inspect ownership of %s", path)
	}
	if st.Uid != 0 {
		return fmt.Errorf("%s must be owned by root (uid 0), got uid %d", path, st.Uid)
	}
	return nil
}

// RuntimeDirCandidates returns ordered runtime socket directories for cross-distro compatibility.
func RuntimeDirCandidates(installRoot string) []string {
	return []string{
		"/run/sudo-helper",
		"/var/run/sudo-helper",
		filepath.Join(installRoot, "run"),
	}
}

// ResolveRuntimeDir picks the best runtime directory. When creating is true (running as root),
// it chooses the first candidate whose parent exists; when false (connect), it prefers an existing socket.
func ResolveRuntimeDir(installRoot string, creating bool) string {
	candidates := RuntimeDirCandidates(installRoot)
	if !creating {
		for _, dir := range candidates {
			sock := filepath.Join(dir, "server.sock")
			if _, err := os.Stat(sock); err == nil {
				return dir
			}
		}
		for _, dir := range candidates {
			if info, err := os.Stat(dir); err == nil && info.IsDir() {
				return dir
			}
		}
		return candidates[0]
	}

	for _, dir := range candidates {
		parent := filepath.Dir(dir)
		if info, err := os.Stat(parent); err == nil && info.IsDir() {
			return dir
		}
	}
	return candidates[len(candidates)-1]
}

// LookupUserIDs resolves uid and primary gid for username.
func LookupUserIDs(username string) (int, int, error) {
	u, err := user.Lookup(username)
	if err != nil {
		return 0, 0, fmt.Errorf("lookup user %q: %w", username, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, err
	}
	return uid, gid, nil
}
