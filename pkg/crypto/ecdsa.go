package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

// GenerateP256Key generates a fresh ECDSA P-256 key pair.
func GenerateP256Key() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// EncodePublicKeyB64 marshals an ECDSA public key to base64-encoded PKIX DER.
func EncodePublicKeyB64(pub *ecdsa.PublicKey) (string, error) {
	if pub == nil {
		return "", errors.New("nil public key")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("marshal public key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// ParsePublicKeyB64 decodes a base64 PKIX DER ECDSA P-256 public key.
func ParsePublicKeyB64(b64 string) (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode base64 public key: %w", err)
	}
	anyKey, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse PKIX public key: %w", err)
	}
	pub, ok := anyKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("public key is not ECDSA")
	}
	if pub.Curve != elliptic.P256() {
		return nil, errors.New("ECDSA key must use P-256 curve")
	}
	return pub, nil
}

// KeyFingerprint returns a short SHA-256 fingerprint for display.
func KeyFingerprint(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:8]), nil
}

// SignPayload signs payload using SHA-256 + ECDSA ASN.1 DER and returns base64.
func SignPayload(priv *ecdsa.PrivateKey, payload []byte) (string, error) {
	if priv == nil {
		return "", errors.New("nil private key")
	}
	digest := sha256.Sum256(payload)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		return "", fmt.Errorf("ecdsa sign: %w", err)
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyPayload verifies a base64 ASN.1 DER ECDSA P-256 signature over payload.
func VerifyPayload(pub *ecdsa.PublicKey, payload []byte, sigB64 string) error {
	if pub == nil {
		return errors.New("nil public key")
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("decode signature base64: %w", err)
	}
	digest := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return errors.New("invalid signature")
	}
	return nil
}

// SHA256Hex returns lowercase hex SHA-256 of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
