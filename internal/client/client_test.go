package client

import (
	"bytes"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yuxiandu/sudo-helper/internal/client/signer"
	"github.com/yuxiandu/sudo-helper/internal/server"
	"github.com/yuxiandu/sudo-helper/pkg/crypto"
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

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	go h.ServeConn(context.Background(), sConn)

	var outBuf, errBuf bytes.Buffer
	mockSigner := &signer.KeystoreSigner{
		PromptFunc: func(req signer.ApprovalRequest) (string, error) {
			if req.ServerID != "mock-node" {
				t.Fatalf("unexpected server_id %q", req.ServerID)
			}
			return "pass123", nil
		},
	}

	code, err := RunOverStreams(cConn, cConn, RunOptions{
		Host:    "mock-host",
		KeyID:   "test-key",
		Program: "/bin/echo",
		Args:    []string{"hello", "sudo-helper"},
		Cwd:     "/tmp",
		Stdout:  &outBuf,
		Stderr:  &errBuf,
		Signer:  mockSigner,
	})
	if err != nil {
		t.Fatalf("RunOverStreams failed: %v", err)
	}
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr: %s)", code, errBuf.String())
	}
	if strings.TrimSpace(outBuf.String()) != "hello sudo-helper" {
		t.Fatalf("unexpected stdout %q", outBuf.String())
	}
}
