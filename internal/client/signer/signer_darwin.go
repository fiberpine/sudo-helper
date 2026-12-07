//go:build darwin

package signer

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/yuxiandu/sudo-helper/pkg/protocol"
)

// NewPlatformSigner returns the macOS Touch ID gated signer.
func NewPlatformSigner() Signer {
	return &KeystoreSigner{
		PromptFunc: promptDarwinTouchID,
	}
}

// SetupPlatformKeySecret stores a random wrapping secret in macOS Login Keychain
// so Touch ID alone can unlock the keystore on future signing requests.
func SetupPlatformKeySecret(keyID string) (string, error) {
	helper, err := findTouchIDHelper()
	if err != nil {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	secret := hex.EncodeToString(raw)

	cmd := exec.Command(helper, "--store-secret", "--account", keyID)
	cmd.Stdin = strings.NewReader(secret + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("store keychain secret via %s: %w (%s)", helper, err, strings.TrimSpace(string(out)))
	}
	return secret, nil
}

func promptDarwinTouchID(req ApprovalRequest) (string, error) {
	helper, err := findTouchIDHelper()
	if err != nil {
		return "", err
	}
	review := newDarwinReview(req)
	shortReason := fmt.Sprintf("approve sudo on %s: %s", review.Host, review.Command)
	if len(shortReason) > 180 {
		shortReason = shortReason[:177]
		for !utf8.ValidString(shortReason) {
			shortReason = shortReason[:len(shortReason)-1]
		}
		shortReason += "..."
	}

	args := []string{
		"--approve",
		"--account", req.KeyID,
		"--reason", shortReason,
	}
	detail, err := json.Marshal(review)
	if err != nil {
		return "", fmt.Errorf("encode approval details: %w", err)
	}
	args = append(args, "--detail-b64", base64.StdEncoding.EncodeToString(detail))

	cmd := exec.Command(helper, args...)
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if exitErr.ExitCode() == 130 {
				return "", ErrCancelled
			}
			return "", fmt.Errorf("touchid helper failed (exit %d): %s", exitErr.ExitCode(), strings.TrimSpace(string(exitErr.Stderr)))
		}
		return "", fmt.Errorf("run touchid helper: %w", err)
	}
	secret := strings.TrimSpace(string(out))
	if secret == "" {
		return "", errors.New("touchid helper returned empty secret")
	}
	return secret, nil
}

type darwinReview struct {
	Command      string   `json:"command"`
	Host         string   `json:"host"`
	ServerID     string   `json:"server_id"`
	KeyID        string   `json:"key_id"`
	Cwd          string   `json:"cwd"`
	Program      string   `json:"program"`
	Args         []string `json:"args"`
	StdinBytes   int      `json:"stdin_bytes"`
	StdinPreview string   `json:"stdin_preview,omitempty"`
	StdinNote    string   `json:"stdin_note,omitempty"`
	StdinSHA256  string   `json:"stdin_sha256,omitempty"`
}

func newDarwinReview(req ApprovalRequest) darwinReview {
	review := darwinReview{
		Host:       reviewValue(req.Host),
		ServerID:   reviewValue(req.ServerID),
		KeyID:      reviewValue(req.KeyID),
		Program:    reviewCommandWord(req.Program),
		Args:       make([]string, 0, len(req.Args)),
		StdinBytes: len(req.StdinBytes),
	}
	if req.Cwd != "" {
		review.Cwd = reviewValue(req.Cwd)
	}
	for _, arg := range req.Args {
		review.Args = append(review.Args, reviewCommandWord(arg))
	}
	review.Command = strings.Join(append([]string{review.Program}, review.Args...), " ")
	if review.StdinBytes == 0 {
		return review
	}
	review.StdinSHA256 = req.StdinSHA256
	if !utf8.Valid(req.StdinBytes) {
		review.StdinNote = "Non-UTF-8 input"
		return review
	}

	const maxPreviewBytes = 400
	preview := req.StdinBytes
	if len(preview) > maxPreviewBytes {
		preview = preview[:maxPreviewBytes]
		for !utf8.Valid(preview) {
			preview = preview[:len(preview)-1]
		}
		review.StdinNote = fmt.Sprintf("Showing the first %d bytes", len(preview))
	}
	review.StdinPreview = string(preview)
	return review
}

// reviewCommandWord preserves token boundaries while keeping control and direction characters visible.
func reviewCommandWord(value string) string {
	if utf8.ValidString(value) && strings.IndexFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }) < 0 {
		return protocol.FormatCommand(value, nil)
	}

	const hexDigits = "0123456789abcdef"
	var word strings.Builder
	word.WriteString("$'")
	for i := 0; i < len(value); i++ {
		b := value[i]
		switch {
		case b == '\\' || b == '\'':
			word.WriteByte('\\')
			word.WriteByte(b)
		case b >= ' ' && b <= '~':
			word.WriteByte(b)
		default:
			word.WriteString("\\x")
			word.WriteByte(hexDigits[b>>4])
			word.WriteByte(hexDigits[b&15])
		}
	}
	word.WriteByte('\'')
	return word.String()
}

func reviewValue(value string) string {
	if value == "" || strings.ContainsAny(value, "\"'\\") || strings.ContainsFunc(value, func(r rune) bool {
		return !unicode.IsPrint(r) || unicode.IsSpace(r)
	}) {
		return strconv.Quote(value)
	}
	return value
}

func findTouchIDHelper() (string, error) {
	if exe, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(exe), "sudo-helper-touchid")
		if info, serr := os.Stat(sibling); serr == nil && !info.IsDir() {
			return sibling, nil
		}
	}
	if p, err := exec.LookPath("sudo-helper-touchid"); err == nil {
		return p, nil
	}
	return "", errors.New("sudo-helper-touchid binary not found alongside sudo-helper or in PATH (run 'make build-darwin-touchid')")
}
