package protocol

import (
	"strings"
	"testing"
)

func TestValidateHello(t *testing.T) {
	validSHA := strings.Repeat("a", 64)
	req := &HelloReq{
		Type:        TypeHello,
		Protocol:    ProtocolVersion,
		KeyID:       "yuxd-laptop",
		Program:     "/usr/bin/id",
		Args:        nil,
		Cwd:         "/root",
		StdinSHA256: strings.ToUpper(validSHA),
	}
	if err := ValidateHello(req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if req.Args == nil {
		t.Fatal("expected Args normalized to non-nil slice")
	}
	if req.StdinSHA256 != validSHA {
		t.Fatalf("expected lowercase sha256, got %s", req.StdinSHA256)
	}

	bad := *req
	bad.Program = "id"
	if err := ValidateHello(&bad); err == nil {
		t.Fatal("expected relative program to fail")
	}

	bad = *req
	bad.Args = []string{"ok", "bad\x00arg"}
	if err := ValidateHello(&bad); err == nil {
		t.Fatal("expected NUL arg to fail")
	}
}

func TestCanonicalSignBytesDeterministic(t *testing.T) {
	p := SignPayload{
		V:           1,
		ServerID:    "ascend-v4",
		KeyID:       "yuxd-laptop",
		Nonce:       "abc=",
		ExpiresAt:   1796638000,
		Program:     "/bin/echo",
		Args:        []string{"a>b&c"},
		Cwd:         "/tmp",
		StdinSHA256: strings.Repeat("0", 64),
	}
	b, err := CanonicalSignBytes(p)
	if err != nil {
		t.Fatalf("CanonicalSignBytes failed: %v", err)
	}
	s := string(b)
	if !strings.Contains(s, `"a>b&c"`) {
		t.Fatalf("expected unescaped HTML characters, got %s", s)
	}
	if strings.HasSuffix(s, "\n") {
		t.Fatalf("expected no trailing newline, got %q", s)
	}
}
