package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/yuxiandu/sudo-helper/pkg/crypto"
)

// InstallOptions configures installation into /opt/sudo-helper/.
type InstallOptions struct {
	InstallRoot  string
	User         string
	ServerID     string
	KeyID        string
	PublicKeyB64 string
	PolicyMode   string
}

// Manifest tracks every file and directory created by install for clean uninstallation.
type Manifest struct {
	Version     int      `json:"version"`
	InstallRoot string   `json:"install_root"`
	RuntimeDir  string   `json:"runtime_dir"`
	InstalledAt string   `json:"installed_at"`
	Files       []string `json:"files"`
	Dirs        []string `json:"dirs"`
}

// Install installs the server binary, config, and manifest into root-owned directories.
func Install(opts InstallOptions) (*Config, *Manifest, error) {
	if os.Geteuid() != 0 {
		return nil, nil, errors.New("install must run as root (use sudo)")
	}
	if opts.InstallRoot == "" {
		opts.InstallRoot = DefaultInstallRoot
	}
	if opts.User == "" {
		return nil, nil, errors.New("missing --user (SSH username allowed to connect)")
	}
	if _, _, err := LookupUserIDs(opts.User); err != nil {
		return nil, nil, err
	}
	if opts.ServerID == "" {
		host, err := os.Hostname()
		if err != nil || host == "" {
			return nil, nil, errors.New("missing --server-id and failed to read hostname")
		}
		opts.ServerID = host
	}
	if opts.KeyID == "" {
		opts.KeyID = "default"
	}
	if _, err := crypto.ParsePublicKeyB64(opts.PublicKeyB64); err != nil {
		return nil, nil, fmt.Errorf("invalid --pubkey: %w", err)
	}
	if opts.PolicyMode == "" {
		opts.PolicyMode = PolicyModeAllowSigned
	}

	binDir := filepath.Join(opts.InstallRoot, "bin")
	etcDir := filepath.Join(opts.InstallRoot, "etc")
	logDir := filepath.Join(opts.InstallRoot, "log")
	for _, d := range []string{opts.InstallRoot, binDir, etcDir, logDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			return nil, nil, err
		}
		info, err := os.Lstat(d)
		if err != nil {
			return nil, nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, nil, fmt.Errorf("%s must be a real directory (not a symlink)", d)
		}
		if err := os.Chown(d, 0, 0); err != nil {
			return nil, nil, err
		}
		if err := os.Chmod(d, 0755); err != nil {
			return nil, nil, err
		}
	}

	binPath := filepath.Join(binDir, "sudo-helper-server")
	exePath, err := os.Executable()
	if err != nil {
		return nil, nil, fmt.Errorf("locate current executable: %w", err)
	}
	if realExe, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = realExe
	}
	if filepath.Clean(exePath) != filepath.Clean(binPath) {
		if err := copyFileAtomic(exePath, binPath, 0755); err != nil {
			return nil, nil, fmt.Errorf("install binary: %w", err)
		}
	} else {
		_ = os.Chown(binPath, 0, 0)
		_ = os.Chmod(binPath, 0755)
	}

	cfgPath := filepath.Join(etcDir, "config.json")
	cfg := &Config{
		Version:     1,
		ServerID:    opts.ServerID,
		AllowedUser: opts.User,
		Clients: map[string]ClientKey{
			opts.KeyID: {PublicKeyB64: opts.PublicKeyB64},
		},
		Policy: PolicyConfig{
			Mode: opts.PolicyMode,
		},
	}
	if existing, err := LoadConfig(cfgPath); err == nil {
		if existing.Clients != nil {
			for k, v := range existing.Clients {
				if _, exists := cfg.Clients[k]; !exists {
					cfg.Clients[k] = v
				}
			}
		}
		if len(existing.Policy.AllowPrograms) > 0 || len(existing.Policy.DenyPrograms) > 0 {
			cfg.Policy = existing.Policy
		}
	}
	if err := SaveConfig(cfgPath, cfg); err != nil {
		return nil, nil, fmt.Errorf("write config: %w", err)
	}
	_ = os.Chown(cfgPath, 0, 0)
	_ = os.Chmod(cfgPath, 0644)

	auditPath := filepath.Join(logDir, "audit.log")
	if info, err := os.Lstat(auditPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("%s must be a regular file (not a symlink)", auditPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("check audit log: %w", err)
	}
	f, err := os.OpenFile(auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		return nil, nil, fmt.Errorf("init audit log: %w", err)
	}
	_ = f.Close()
	_ = os.Chown(auditPath, 0, 0)
	_ = os.Chmod(auditPath, 0640)

	manifestPath := filepath.Join(etcDir, "manifest.json")
	runtimeDir := ResolveRuntimeDir(opts.InstallRoot, true)
	manifest := &Manifest{
		Version:     1,
		InstallRoot: opts.InstallRoot,
		RuntimeDir:  runtimeDir,
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
		Files: []string{
			binPath,
			cfgPath,
			manifestPath,
			auditPath,
		},
		Dirs: []string{
			binDir,
			etcDir,
			logDir,
			opts.InstallRoot,
		},
	}
	mBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(manifestPath+".tmp", mBytes, 0644); err != nil {
		return nil, nil, err
	}
	if err := os.Rename(manifestPath+".tmp", manifestPath); err != nil {
		return nil, nil, err
	}
	_ = os.Chown(manifestPath, 0, 0)
	_ = os.Chmod(manifestPath, 0644)

	return cfg, manifest, nil
}

// Uninstall stops any running daemon and deletes all files/dirs listed in manifest.json.
func Uninstall(installRoot string, keepLogs bool) error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall must run as root (use sudo)")
	}
	if installRoot == "" {
		installRoot = DefaultInstallRoot
	}
	manifestPath := filepath.Join(installRoot, "etc", "manifest.json")
	for _, dir := range []string{installRoot, filepath.Dir(manifestPath)} {
		if err := VerifyRootOwned(dir, true); err != nil {
			return err
		}
	}
	if err := VerifyRootOwned(manifestPath, false); err != nil {
		return err
	}
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read manifest %s: %w", manifestPath, err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("parse manifest: %w", err)
	}
	if err := validateManifest(installRoot, &m); err != nil {
		return err
	}
	if err := StopDaemon(installRoot); err != nil {
		return fmt.Errorf("stop daemon before uninstall: %w", err)
	}
	lock, err := lockInstallation(installRoot)
	if err != nil {
		return fmt.Errorf("lock installation for uninstall: %w", err)
	}
	defer lock.Close()

	for _, dir := range RuntimeDirCandidates(installRoot) {
		if err := removeRuntimeFiles(dir); err != nil {
			return err
		}
	}

	auditLog := filepath.Join(installRoot, "log", "audit.log")
	binPath := filepath.Join(installRoot, "bin", "sudo-helper-server")
	for _, f := range m.Files {
		if f == manifestPath || f == binPath || (keepLogs && f == auditLog) {
			continue
		}
		if err := VerifyRootOwned(filepath.Dir(f), true); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove file %s: %w", f, err)
		}
	}
	if slices.Contains(m.Files, binPath) {
		if err := VerifyRootOwned(filepath.Dir(binPath), true); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Remove(binPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove server binary: %w", err)
		}
	}
	if err := os.Remove(manifestPath); err != nil {
		return fmt.Errorf("remove manifest: %w", err)
	}

	for _, d := range m.Dirs {
		if err := removeEmptyDir(d); err != nil {
			return fmt.Errorf("remove dir %s: %w", d, err)
		}
	}
	return nil
}

func validateManifest(installRoot string, m *Manifest) error {
	if m.Version != 1 || m.InstallRoot != installRoot {
		return errors.New("manifest version or install root does not match this installation")
	}
	if m.RuntimeDir != "" && !slices.Contains(RuntimeDirCandidates(installRoot), m.RuntimeDir) {
		return fmt.Errorf("unexpected runtime path in manifest: %s", m.RuntimeDir)
	}
	files := []string{
		filepath.Join(installRoot, "bin", "sudo-helper-server"),
		filepath.Join(installRoot, "etc", "config.json"),
		filepath.Join(installRoot, "etc", "manifest.json"),
		filepath.Join(installRoot, "log", "audit.log"),
	}
	dirs := []string{installRoot, filepath.Join(installRoot, "bin"), filepath.Join(installRoot, "etc"), filepath.Join(installRoot, "log")}
	for _, f := range m.Files {
		if !slices.Contains(files, f) {
			return fmt.Errorf("unexpected file in manifest: %s", f)
		}
	}
	for _, d := range m.Dirs {
		if !slices.Contains(dirs, d) {
			return fmt.Errorf("unexpected directory in manifest: %s", d)
		}
	}
	return nil
}

func removeRuntimeFiles(dir string) error {
	if err := VerifyRootOwned(dir, true); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	lock, err := lockInstallation(dir)
	if err != nil {
		return fmt.Errorf("lock runtime directory for cleanup: %w", err)
	}
	defer lock.Close()
	for _, name := range []string{"server.sock", "server.pid"} {
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if (name == "server.sock" && info.Mode()&os.ModeSocket == 0) ||
			(name == "server.pid" && !info.Mode().IsRegular()) {
			return fmt.Errorf("unexpected runtime file type: %s", path)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return removeEmptyDir(dir)
}

func removeEmptyDir(dir string) error {
	err := os.Remove(dir)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) {
		return nil
	}
	return err
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chown(tmp, 0, 0); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
