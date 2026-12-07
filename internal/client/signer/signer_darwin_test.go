//go:build darwin

package signer

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/yuxiandu/sudo-helper/pkg/crypto"
	"github.com/yuxiandu/sudo-helper/pkg/protocol"
)

func TestNewDarwinReviewFieldsAndUTF8Truncation(t *testing.T) {
	// 140 * 3 = 420 bytes of multi-byte UTF-8 ("中") forces truncation cleanly at a rune boundary.
	longUTF8 := []byte(strings.Repeat("中", 140))
	review := newDarwinReview(ApprovalRequest{
		Host:        "prod host",
		ServerID:    "srv-1",
		KeyID:       "default",
		Program:     "/usr/bin/tee",
		Args:        []string{"/etc/test\nfile", "plain"},
		Cwd:         "",
		StdinBytes:  longUTF8,
		StdinSHA256: "abcdef0123456789",
	})

	if review.Host != `"prod host"` {
		t.Fatalf("expected quoted host, got %q", review.Host)
	}
	if !strings.Contains(review.Args[0], `\x0a`) {
		t.Fatalf("expected escaped newline in arg, got %q", review.Args[0])
	}
	if !utf8.ValidString(review.StdinPreview) {
		t.Fatal("StdinPreview must remain valid UTF-8 after truncation")
	}
	if len(review.StdinPreview) > 400 || len(review.StdinPreview) == 0 {
		t.Fatalf("unexpected StdinPreview byte length %d", len(review.StdinPreview))
	}
	if review.StdinNote == "" {
		t.Fatal("expected StdinNote on truncated stdin")
	}

	raw, err := json.Marshal(review)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if _, ok := decoded["cwd"].(string); !ok {
		t.Fatalf("expected non-omitempty string cwd field in JSON, got %#v", decoded["cwd"])
	}
}

func TestNewDarwinReviewNonUTF8Stdin(t *testing.T) {
	review := newDarwinReview(ApprovalRequest{
		Host:        "host1",
		ServerID:    "srv-1",
		KeyID:       "k1",
		Program:     "/bin/cat",
		StdinBytes:  []byte{0xff, 0xfe, 0x00},
		StdinSHA256: "deadbeef",
	})
	if review.StdinPreview != "" {
		t.Fatalf("expected empty preview for binary stdin, got %q", review.StdinPreview)
	}
	if review.StdinNote != "Non-UTF-8 input" {
		t.Fatalf("unexpected StdinNote %q", review.StdinNote)
	}
}

func TestDarwinApprovalBindsReviewToCanonicalPayload(t *testing.T) {
	standardInput := []byte("reviewed input\n")
	payload := protocol.SignPayload{
		V:           protocol.ProtocolVersion,
		ServerID:    "registered-server",
		KeyID:       "default",
		Nonce:       base64.StdEncoding.EncodeToString(make([]byte, 32)),
		ExpiresAt:   1700000000,
		Program:     "/usr/bin/sha256sum",
		Args:        []string{"--tag"},
		Cwd:         "/srv/app",
		StdinSHA256: crypto.SHA256Hex(standardInput),
	}
	canonicalPayload, err := protocol.CanonicalSignBytes(payload)
	if err != nil {
		t.Fatal(err)
	}
	input := darwinSigningInput{
		Host:          "example-host",
		Payload:       canonicalPayload,
		StandardInput: standardInput,
	}
	encodedInput, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}

	displayJSON, err := DarwinApprovalDisplay(encodedInput)
	if err != nil {
		t.Fatal(err)
	}
	var display darwinApprovalDisplay
	if err := json.Unmarshal(displayJSON, &display); err != nil {
		t.Fatal(err)
	}
	if display.Account != payload.KeyID || display.Review.Command != "/usr/bin/sha256sum --tag" ||
		display.Review.Cwd != payload.Cwd || display.Review.StdinPreview != string(standardInput) {
		t.Fatalf("review does not match signed request: %+v", display.Review)
	}

	key, err := crypto.GenerateP256Key()
	if err != nil {
		t.Fatal(err)
	}
	const wrappingSecret = "test wrapping secret"
	encryptedKey, err := crypto.EncryptPrivateKey(payload.KeyID, key, wrappingSecret)
	if err != nil {
		t.Fatal(err)
	}
	request, err := parseDarwinSigningRequest(encodedInput)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := request.sign(encryptedKey, []byte(wrappingSecret))
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.VerifyPayload(&key.PublicKey, canonicalPayload, signature); err != nil {
		t.Fatalf("signature differs from server payload: %v", err)
	}

	input.StandardInput = []byte("unreviewed input")
	mismatchedInput, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DarwinApprovalDisplay(mismatchedInput); err == nil {
		t.Fatal("review accepted standard input with a different digest")
	}

	input.StandardInput = standardInput
	input.Payload = append(append([]byte(nil), canonicalPayload...), ' ')
	noncanonicalInput, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DarwinApprovalDisplay(noncanonicalInput); err == nil {
		t.Fatal("review accepted noncanonical signing bytes")
	}
}
