package client

import (
	"bytes"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yxd0379/sudo-helper/internal/client/signer"
	"github.com/yxd0379/sudo-helper/internal/server"
	"github.com/yxd0379/sudo-helper/pkg/crypto"
)

func TestRunOverStreamsEndToEnd(t *testing.T) {
	priv, err := crypto.GenerateP256Key()
	if err != nil {
		t.Fatalf("GenerateP256Key: %v", err)
	}
	pubB64, err := crypto.EncodePublicKeyB64(&priv.PublicKey)
	if err != nil {
		t.Fatalf("EncodePublicKeyB64: %v", err)
	}

	// Use temp dir for keystore by pointing HOME/XDG_CONFIG_HOME to TempDir
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("XDG_CONFIG_HOME", tmpHome)
	t.Setenv("APPDATA", tmpHome)

	keyPath, err := signer.KeyPath("test-key")
	if err != nil {
		t.Fatalf("KeyPath in temp: %v", err)
	}
	ek, err := crypto.EncryptPrivateKey("test-key", priv, "pass123")
	if err != nil {
		t.Fatalf("EncryptPrivateKey: %v", err)
	}
	if err := crypto.SaveEncryptedKey(keyPath, ek); err != nil {
		t.Fatalf("SaveEncryptedKey: %v", err)
	}

	cfg := &server.Config{
		Version:     1,
		ServerID:    "mock-node",
		AllowedUser: "tester",
		Clients: map[string]server.ClientKey{
			"test-key": {PublicKeyB64: pubB64},
		},
		Policy: server.PolicyConfig{Mode: server.PolicyModeAllowSigned},
	}
	audit := server.NewAuditLogger(filepath.Join(t.TempDir(), "audit.log"))
	h, err := server.NewHandler(cfg, audit)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	cases := []struct {
		name       string
		program    string
		args       []string
		directory  string
		wantCwd    string
		wantOutput string
	}{
		{
			name:       "explicit directory",
			program:    "/bin/echo",
			args:       []string{"hello", "sudo-helper"},
			directory:  "/tmp",
			wantCwd:    "/tmp",
			wantOutput: "hello sudo-helper",
		},
		{
			name:       "default directory",
			program:    "/bin/pwd",
			wantCwd:    "/",
			wantOutput: "/",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			go h.ServeConn(context.Background(), serverConn)

			var stdout, stderr bytes.Buffer
			mockSigner := &signer.KeystoreSigner{
				PromptFunc: func(request signer.ApprovalRequest) (string, error) {
					if request.ServerID != "mock-node" {
						t.Fatalf("unexpected server_id %q", request.ServerID)
					}
					if request.Cwd != testCase.wantCwd {
						t.Fatalf("approval directory = %q, want %q", request.Cwd, testCase.wantCwd)
					}
					return "pass123", nil
				},
			}

			exitCode, err := RunOverStreams(clientConn, clientConn, RunOptions{
				Host:    "mock-host",
				KeyID:   "test-key",
				Program: testCase.program,
				Args:    testCase.args,
				Cwd:     testCase.directory,
				Stdout:  &stdout,
				Stderr:  &stderr,
				Signer:  mockSigner,
			})
			if err != nil {
				t.Fatalf("RunOverStreams failed: %v", err)
			}
			if exitCode != 0 {
				t.Fatalf("expected exit 0, got %d (stderr: %s)", exitCode, stderr.String())
			}
			if output := strings.TrimSpace(stdout.String()); output != testCase.wantOutput {
				t.Fatalf("command output = %q, want %q", output, testCase.wantOutput)
			}
		})
	}
}
