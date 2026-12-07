package client

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepareInitDeploymentKeepsUploadsSeparate(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "server")
	if err := os.WriteFile(binary, []byte("test server"), 0600); err != nil {
		t.Fatal(err)
	}
	opts := InitCommandOptions{Host: "test-host", ServerBinPath: binary, PublicKeyB64: "test-public-key"}
	first, err := prepareInitDeployment(opts)
	if err != nil {
		t.Fatal(err)
	}
	second, err := prepareInitDeployment(opts)
	if err != nil {
		t.Fatal(err)
	}
	if first.destination == second.destination {
		t.Fatal("two deployments share an upload destination")
	}
	_, staging, ok := strings.Cut(first.destination, ":")
	if !ok || !strings.Contains(first.command, staging) {
		t.Fatal("installer does not use its own upload destination")
	}
	sum, err := FileSHA256(binary)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(first.command, sum) {
		t.Fatal("installer does not check the expected local digest")
	}
	check := strings.Index(first.command, "sha256sum -c")
	publish := strings.Index(first.command, "mv -f")
	if check < 0 || publish <= check {
		t.Fatal("installer must verify the protected copy before publishing it")
	}
	if !strings.Contains(first.command, "${SUDO_USER:-}") {
		t.Fatal("installer should guard SUDO_USER with :- under set -eu")
	}
}

func TestParseProbeOutputStates(t *testing.T) {
	missingOut := []byte("sudo-helper-platform Linux x86_64\nsudo-helper-state missing\n")
	st, err := parseProbeOutput(missingOut)
	if err != nil {
		t.Fatalf("missing probe failed: %v", err)
	}
	if st.Installed || st.Running || st.Platform != "Linux x86_64" {
		t.Fatalf("unexpected missing state: %+v", st)
	}

	runningOut := []byte("sudo-helper-platform Linux aarch64\nsudo-helper-state running\nsudo-helper-config\n{\"clients\":{\"default\":{\"public_key_b64\":\"abc\"}}}\n")
	st, err = parseProbeOutput(runningOut)
	if err != nil {
		t.Fatalf("running probe failed: %v", err)
	}
	if !st.Installed || !st.Running || st.Clients["default"].PublicKeyB64 != "abc" {
		t.Fatalf("unexpected running state: %+v", st)
	}

	incompleteOut := []byte("sudo-helper-platform Linux x86_64\nsudo-helper-state incomplete\n")
	if _, err := parseProbeOutput(incompleteOut); err == nil {
		t.Fatal("expected error for incomplete installation")
	}
}

func TestBundledServerBinaryRejectsUnsupportedPlatform(t *testing.T) {
	if _, err := BundledServerBinary("Darwin arm64"); err == nil {
		t.Fatal("expected error for unsupported non-Linux platform")
	}
}
