//go:build darwin

package signer

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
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
