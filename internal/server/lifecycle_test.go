package server

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestStartupLockIsHeldByChildAfterHandoff(t *testing.T) {
	dir := t.TempDir()
	lock, err := lockInstallation(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()

	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	child := exec.Command("/bin/sh", "-c", "read done || true")
	child.ExtraFiles = []*os.File{lock}
	child.Stdin = r
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer child.Process.Kill()
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}

	duplicate, err := lockInstallation(dir)
	if duplicate != nil {
		duplicate.Close()
	}
	if !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("another startup should be locked out, got %v", err)
	}
	w.Close()
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
	next, err := lockInstallation(dir)
	if err != nil {
		t.Fatalf("the lock did not release after the daemon exited: %v", err)
	}
	next.Close()
}

func TestManifestLimitsUninstallToManagedPaths(t *testing.T) {
	root := t.TempDir()
	m := Manifest{
		Version:     1,
		InstallRoot: root,
		RuntimeDir:  filepath.Join(root, "run"),
		Files:       []string{filepath.Join(root, "etc", "config.json")},
		Dirs:        []string{filepath.Join(root, "etc"), root},
	}
	if err := validateManifest(root, &m); err != nil {
		t.Fatalf("valid version 1 manifest: %v", err)
	}
	m.Files = append(m.Files, filepath.Join(root, "local-notes.txt"))
	if err := validateManifest(root, &m); err == nil {
		t.Fatal("accepted a file the installer does not own")
	}
}

func TestIdleTrackerDoesNotExpireDuringActiveExec(t *testing.T) {
	start := time.Unix(1000, 0)
	tracker := newIdleTracker(10*time.Second, start)

	if tracker.expired(start.Add(9 * time.Second)) {
		t.Fatal("idle tracker should not expire before deadline")
	}
	tracker.beginExec()
	if tracker.expired(start.Add(30 * time.Second)) {
		t.Fatal("idle tracker must not expire while an execution is active")
	}
	end := start.Add(30 * time.Second)
	tracker.endExecAt(end)
	if tracker.expired(end.Add(5 * time.Second)) {
		t.Fatal("idle tracker should refresh deadline when execution finishes")
	}
	if !tracker.expired(end.Add(11 * time.Second)) {
		t.Fatal("idle tracker should expire after idle duration once execution ends")
	}
}

func TestRepairPreservesExistingRegistrationAndPolicy(t *testing.T) {
	existing := &Config{
		ServerID:    "registered-server",
		AllowedUser: "operator",
		Clients:     map[string]ClientKey{"default": {PublicKeyB64: "registered-key"}},
		Policy:      PolicyConfig{Mode: PolicyModeAllowlist},
	}
	options := InstallOptions{
		Ensure:       true,
		User:         "operator",
		KeyID:        "default",
		PublicKeyB64: "registered-key",
		PolicyMode:   PolicyModeAllowSigned,
	}
	configuration, err := installConfiguration(options, existing)
	if err != nil {
		t.Fatal(err)
	}
	if configuration != existing {
		t.Fatal("repair replaced the existing configuration")
	}

	options.PublicKeyB64 = "unregistered-key"
	if _, err := installConfiguration(options, existing); err == nil {
		t.Fatal("repair accepted a different registration")
	}
	options.Ensure = false
	configuration, err = installConfiguration(options, existing)
	if err != nil {
		t.Fatal(err)
	}
	if configuration.Policy.Mode != PolicyModeAllowlist {
		t.Fatal("explicit reinstall lost the existing policy")
	}
}
