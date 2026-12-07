package signer

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/yxd0379/sudo-helper/pkg/crypto"
	"github.com/yxd0379/sudo-helper/pkg/protocol"
)

// ErrCancelled indicates the user cancelled out-of-band approval.
var ErrCancelled = errors.New("approval cancelled by user")

// ApprovalRequest holds the exact human-readable context for out-of-band approval.
type ApprovalRequest struct {
	Host        string
	ServerID    string
	KeyID       string
	Program     string
	Args        []string
	Cwd         string
	StdinBytes  []byte
	StdinSHA256 string
}

// Signer gates signature creation behind out-of-band human confirmation.
type Signer interface {
	ApproveAndSign(req ApprovalRequest, signBytes []byte) (string, error)
	PublicKeyB64(keyID string) (string, error)
}

// DefaultKeyDir returns the cross-platform user directory for sudo-helper keys.
func DefaultKeyDir() (string, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return "", err
		}
		cfgDir = filepath.Join(home, ".config")
	}
	return filepath.Join(cfgDir, "sudo-helper", "keys"), nil
}

// KeyPath returns the encrypted keystore file path for keyID.
func KeyPath(keyID string) (string, error) {
	dir, err := DefaultKeyDir()
	if err != nil {
		return "", err
	}
	if keyID == "" {
		keyID = "default"
	}
	return filepath.Join(dir, keyID+".enc"), nil
}

// FormatSummary renders a deterministic, human-readable description of the operation.
func FormatSummary(req ApprovalRequest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Host:    %s (server_id: %s)\n", req.Host, req.ServerID)
	fmt.Fprintf(&b, "Key ID:  %s\n", req.KeyID)
	fmt.Fprintf(&b, "Cwd:     %s\n", protocol.EffectiveWorkingDirectory(req.Cwd))
	fmt.Fprintf(&b, "Command: %s\n", protocol.FormatCommand(req.Program, req.Args))
	if len(req.StdinBytes) > 0 {
		fmt.Fprintf(&b, "Stdin:   %d bytes (sha256: %s)\n", len(req.StdinBytes), req.StdinSHA256[:16]+"...")
		if utf8.Valid(req.StdinBytes) {
			preview := string(req.StdinBytes)
			if len(preview) > 400 {
				preview = preview[:400] + "\n... (truncated)"
			}
			fmt.Fprintf(&b, "--- stdin preview ---\n%s\n", strings.TrimRight(preview, "\n"))
		}
	}
	return b.String()
}

// KeystoreSigner decrypts a local ECDSA P-256 key after out-of-band human approval.
type KeystoreSigner struct {
	PromptFunc func(req ApprovalRequest) (passphrase string, err error)
}

// PublicKeyB64 reads the public key from keyID's encrypted keystore without needing passphrase.
func (s *KeystoreSigner) PublicKeyB64(keyID string) (string, error) {
	p, err := KeyPath(keyID)
	if err != nil {
		return "", err
	}
	ek, err := crypto.LoadEncryptedKey(p)
	if err != nil {
		return "", fmt.Errorf("load key %q from %s: %w (run 'sudo-helper keygen' first)", keyID, p, err)
	}
	return ek.PublicKeyB64, nil
}

// ApproveAndSign prompts the user out-of-band, decrypts the private key, signs signBytes, and wipes key material.
func (s *KeystoreSigner) ApproveAndSign(req ApprovalRequest, signBytes []byte) (string, error) {
	p, err := KeyPath(req.KeyID)
	if err != nil {
		return "", err
	}
	ek, err := crypto.LoadEncryptedKey(p)
	if err != nil {
		return "", fmt.Errorf("load key %q: %w", req.KeyID, err)
	}

	pass, err := s.PromptFunc(req)
	if err != nil {
		return "", err
	}
	defer func() {
		pass = ""
	}()

	priv, err := crypto.DecryptPrivateKey(ek, pass)
	if err != nil {
		return "", err
	}
	defer wipePrivateKey(priv)

	return crypto.SignPayload(priv, signBytes)
}

func wipePrivateKey(priv *ecdsa.PrivateKey) {
	if priv != nil && priv.D != nil {
		priv.D.SetInt64(0)
	}
}
