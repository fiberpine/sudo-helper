package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// SignPayload is the canonical structure hashed and signed by the client
// and verified by the server. Every critical execution parameter is bound.
type SignPayload struct {
	V           int      `json:"v"`
	ServerID    string   `json:"server_id"`
	KeyID       string   `json:"key_id"`
	Nonce       string   `json:"nonce"`
	ExpiresAt   int64    `json:"expires_at"`
	Program     string   `json:"program"`
	Args        []string `json:"args"`
	Cwd         string   `json:"cwd"`
	StdinSHA256 string   `json:"stdin_sha256"`
}

// CanonicalSignBytes serializes SignPayload into deterministic compact JSON
// without HTML escaping so client and server sign identical bytes.
func CanonicalSignBytes(p SignPayload) ([]byte, error) {
	if p.Args == nil {
		p.Args = []string{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		return nil, fmt.Errorf("marshal canonical sign payload: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// FormatCommand renders program and args into a readable shell-escaped preview string.
func FormatCommand(program string, args []string) string {
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, shellQuote(program))
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	var b bytes.Buffer
	for i, p := range parts {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(p)
	}
	return b.String()
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '/' || c == '.' || c == '_' || c == '-' || c == ':' || c == '=' || c == ',') {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	var b bytes.Buffer
	b.WriteByte('\'')
	for i := 0; i < len(s); i++ {
		if s[i] == '\'' {
			b.WriteString(`'\''`)
		} else {
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('\'')
	return b.String()
}
