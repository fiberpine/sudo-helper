package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/yuxiandu/sudo-helper/pkg/crypto"
	"github.com/yuxiandu/sudo-helper/pkg/protocol"
)

func TestNoncePoolSingleUseAndExpiry(t *testing.T) {
	pool := NewNoncePool()
	now := time.Now().Unix()

	n1, err := pool.Issue(now + 60)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if err := pool.Consume(n1, now); err != nil {
		t.Fatalf("first Consume expected pass: %v", err)
	}
	if err := pool.Consume(n1, now); err == nil {
		t.Fatal("expected replay Consume to fail")
	}

	n2, err := pool.Issue(now - 1)
	if err != nil {
		t.Fatalf("Issue expired: %v", err)
	}
	if err := pool.Consume(n2, now); err == nil {
		t.Fatal("expected expired nonce to fail")
	}
}

func TestPolicyCheck(t *testing.T) {
	p := PolicyConfig{
		Mode:          PolicyModeAllowlist,
		AllowPrograms: []string{"/usr/bin/systemctl", "/usr/local/bin/*"},
		DenyPrograms:  []string{"/usr/local/bin/bad"},
	}
	if err := CheckPolicy(p, "/usr/bin/systemctl"); err != nil {
		t.Fatalf("expected allowed: %v", err)
	}
	if err := CheckPolicy(p, "/usr/local/bin/tool"); err != nil {
		t.Fatalf("expected glob allowed: %v", err)
	}
	if err := CheckPolicy(p, "/usr/local/bin/bad"); err == nil {
		t.Fatal("expected deny rule to override allowlist")
	}
	if err := CheckPolicy(p, "/bin/rm"); err == nil {
		t.Fatal("expected unlisted program to be denied")
	}
}

func TestEndToEndHandlerVerifyAndExec(t *testing.T) {
	priv, err := crypto.GenerateP256Key()
	if err != nil {
		t.Fatalf("GenerateP256Key: %v", err)
	}
	pubB64, err := crypto.EncodePublicKeyB64(&priv.PublicKey)
	if err != nil {
		t.Fatalf("EncodePublicKeyB64: %v", err)
	}

	cfg := &Config{
		Version:     1,
		ServerID:    "test-node",
		AllowedUser: "tester",
		Clients: map[string]ClientKey{
			"k1": {PublicKeyB64: pubB64},
		},
		Policy: PolicyConfig{Mode: PolicyModeAllowSigned},
	}
	audit := NewAuditLogger(filepath.Join(t.TempDir(), "audit.log"))
	h, err := NewHandler(cfg, audit)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	go h.ServeConn(context.Background(), sConn)

	cw := protocol.NewNDJSONWriter(cConn)
	cr := protocol.NewNDJSONReader(cConn)

	stdinBytes := []byte("hello stdin\n")
	hello := protocol.HelloReq{
		Type:        protocol.TypeHello,
		Protocol:    protocol.ProtocolVersion,
		KeyID:       "k1",
		Program:     "/bin/cat",
		Args:        []string{},
		Cwd:         "/tmp",
		StdinSHA256: crypto.SHA256Hex(stdinBytes),
	}
	if err := cw.Write(hello); err != nil {
		t.Fatalf("write hello: %v", err)
	}

	line, err := cr.NextLine()
	if err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	var ch protocol.ChallengeResp
	if err := json.Unmarshal(line, &ch); err != nil {
		t.Fatalf("unmarshal challenge: %v", err)
	}

	signBytes, err := protocol.CanonicalSignBytes(protocol.SignPayload{
		V:           protocol.ProtocolVersion,
		ServerID:    ch.ServerID,
		KeyID:       hello.KeyID,
		Nonce:       ch.Nonce,
		ExpiresAt:   ch.ExpiresAt,
		Program:     hello.Program,
		Args:        hello.Args,
		Cwd:         hello.Cwd,
		StdinSHA256: hello.StdinSHA256,
	})
	if err != nil {
		t.Fatalf("CanonicalSignBytes: %v", err)
	}
	sig, err := crypto.SignPayload(priv, signBytes)
	if err != nil {
		t.Fatalf("SignPayload: %v", err)
	}

	if err := cw.Write(protocol.ExecReq{
		Type:      protocol.TypeExec,
		Signature: sig,
		StdinB64:  base64.StdEncoding.EncodeToString(stdinBytes),
	}); err != nil {
		t.Fatalf("write exec: %v", err)
	}

	var gotOut string
	var exitCode = -1
	for {
		line, err := cr.NextLine()
		if err != nil {
			break
		}
		var env protocol.Envelope
		_ = json.Unmarshal(line, &env)
		switch env.Type {
		case protocol.TypeStdout:
			var sm protocol.StreamMsg
			_ = json.Unmarshal(line, &sm)
			raw, _ := base64.StdEncoding.DecodeString(sm.DataB64)
			gotOut += string(raw)
		case protocol.TypeExit:
			var em protocol.ExitMsg
			_ = json.Unmarshal(line, &em)
			exitCode = em.Code
		case protocol.TypeError:
			t.Fatalf("unexpected error: %s", string(line))
		}
	}
	if exitCode != 0 {
		t.Fatalf("expected exit 0, got %d", exitCode)
	}
	if gotOut != string(stdinBytes) {
		t.Fatalf("expected stdout %q, got %q", string(stdinBytes), gotOut)
	}
}
