package signer

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/yxd0379/sudo-helper/pkg/crypto"
	"github.com/yxd0379/sudo-helper/pkg/protocol"
)

// The request carries raw input and the exact canonical bytes accepted by the server.
type darwinSigningInput struct {
	Host          string `json:"host"`
	Payload       []byte `json:"payload"`
	StandardInput []byte `json:"standard_input"`
}

type darwinSigningRequest struct {
	host             string
	payload          protocol.SignPayload
	canonicalPayload []byte
	standardInput    []byte
}

func parseDarwinSigningRequest(input []byte) (*darwinSigningRequest, error) {
	var signingInput darwinSigningInput
	if err := json.Unmarshal(input, &signingInput); err != nil {
		return nil, fmt.Errorf("decode signing request: %w", err)
	}
	if strings.TrimSpace(signingInput.Host) == "" {
		return nil, errors.New("missing SSH host")
	}

	var payload protocol.SignPayload
	if err := json.Unmarshal(signingInput.Payload, &payload); err != nil {
		return nil, fmt.Errorf("decode approval payload: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(payload.Nonce)
	if err != nil || len(nonce) != 32 || payload.ExpiresAt <= 0 || strings.TrimSpace(payload.ServerID) == "" {
		return nil, errors.New("invalid approval challenge")
	}
	if !filepath.IsLocal(payload.KeyID) || strings.ContainsAny(payload.KeyID, "/\\") {
		return nil, errors.New("invalid key identifier")
	}
	hello := protocol.HelloReq{
		Type:        protocol.TypeHello,
		Protocol:    payload.V,
		KeyID:       payload.KeyID,
		Program:     payload.Program,
		Args:        payload.Args,
		Cwd:         payload.Cwd,
		StdinSHA256: payload.StdinSHA256,
	}
	if err := protocol.ValidateHello(&hello); err != nil {
		return nil, err
	}
	if len(signingInput.StandardInput) > protocol.MaxStdinBytes ||
		crypto.SHA256Hex(signingInput.StandardInput) != payload.StdinSHA256 {
		return nil, errors.New("standard input does not match the approval payload")
	}

	canonicalPayload, err := protocol.CanonicalSignBytes(payload)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonicalPayload, signingInput.Payload) {
		return nil, errors.New("approval payload is not canonical")
	}

	return &darwinSigningRequest{
		host:             signingInput.Host,
		payload:          payload,
		canonicalPayload: canonicalPayload,
		standardInput:    signingInput.StandardInput,
	}, nil
}

type darwinApprovalDisplay struct {
	Account string       `json:"account"`
	Reason  string       `json:"reason"`
	Review  darwinReview `json:"review"`
}

// DarwinApprovalDisplay derives all review text from the payload the native helper signs.
func DarwinApprovalDisplay(input []byte) ([]byte, error) {
	request, err := parseDarwinSigningRequest(input)
	if err != nil {
		return nil, err
	}

	review := newDarwinReview(ApprovalRequest{
		Host:        request.host,
		ServerID:    request.payload.ServerID,
		KeyID:       request.payload.KeyID,
		Program:     request.payload.Program,
		Args:        request.payload.Args,
		Cwd:         request.payload.Cwd,
		StdinBytes:  request.standardInput,
		StdinSHA256: request.payload.StdinSHA256,
	})
	reason := fmt.Sprintf("approve sudo on %s: %s", review.Host, review.Command)
	const maxReasonBytes = 180
	if len(reason) > maxReasonBytes {
		reason = reason[:maxReasonBytes-3]
		for !utf8.ValidString(reason) {
			reason = reason[:len(reason)-1]
		}
		reason += "..."
	}
	return json.Marshal(darwinApprovalDisplay{
		Account: request.payload.KeyID,
		Reason:  reason,
		Review:  review,
	})
}

// SignDarwinApproval is used inside the native helper after local authentication.
func SignDarwinApproval(input []byte, wrappingSecret []byte) (string, error) {
	request, err := parseDarwinSigningRequest(input)
	if err != nil {
		return "", err
	}
	keyPath, err := KeyPath(request.payload.KeyID)
	if err != nil {
		return "", err
	}
	encryptedKey, err := crypto.LoadEncryptedKey(keyPath)
	if err != nil {
		return "", fmt.Errorf("load signing key %q: %w", request.payload.KeyID, err)
	}
	if encryptedKey.KeyID != request.payload.KeyID {
		return "", errors.New("keystore key ID does not match the approval")
	}
	return request.sign(encryptedKey, wrappingSecret)
}

func (request *darwinSigningRequest) sign(encryptedKey *crypto.EncryptedKey, wrappingSecret []byte) (string, error) {
	privateKey, err := crypto.DecryptPrivateKey(encryptedKey, string(wrappingSecret))
	if err != nil {
		return "", err
	}
	defer wipePrivateKey(privateKey)

	return crypto.SignPayload(privateKey, request.canonicalPayload)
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
		Cwd:        reviewValue(protocol.EffectiveWorkingDirectory(req.Cwd)),
		Program:    reviewCommandWord(req.Program),
		Args:       make([]string, 0, len(req.Args)),
		StdinBytes: len(req.StdinBytes),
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
