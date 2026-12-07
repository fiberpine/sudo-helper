package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	keystoreVersion    = 1
	pbkdf2Iterations   = 600000
	aes256KeyBytes     = 32
	saltBytes          = 16
	gcmStandardNonceSz = 12
)

// EncryptedKey stores a cross-platform encrypted ECDSA P-256 private key.
type EncryptedKey struct {
	Version       int    `json:"version"`
	KeyID         string `json:"key_id"`
	Algorithm     string `json:"algorithm"`
	KDF           string `json:"kdf"`
	Iterations    int    `json:"iterations"`
	SaltB64       string `json:"salt_b64"`
	NonceB64      string `json:"nonce_b64"`
	CiphertextB64 string `json:"ciphertext_b64"`
	PublicKeyB64  string `json:"public_key_b64"`
}

// EncryptPrivateKey encrypts an ECDSA private key using PBKDF2-HMAC-SHA256 + AES-256-GCM.
func EncryptPrivateKey(keyID string, priv *ecdsa.PrivateKey, passphrase string) (*EncryptedKey, error) {
	if priv == nil {
		return nil, errors.New("nil private key")
	}
	if passphrase == "" {
		return nil, errors.New("passphrase must not be empty")
	}
	pubB64, err := EncodePublicKeyB64(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal PKCS8 private key: %w", err)
	}
	defer ZeroBytes(der)

	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	dk, err := pbkdf2.Key(sha256.New, passphrase, salt, pbkdf2Iterations, aes256KeyBytes)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	defer ZeroBytes(dk)

	block, err := aes.NewCipher(dk)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, der, []byte(keyID))

	return &EncryptedKey{
		Version:       keystoreVersion,
		KeyID:         keyID,
		Algorithm:     "ecdsa-p256",
		KDF:           "pbkdf2-sha256",
		Iterations:    pbkdf2Iterations,
		SaltB64:       base64.StdEncoding.EncodeToString(salt),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ct),
		PublicKeyB64:  pubB64,
	}, nil
}

// DecryptPrivateKey decrypts an EncryptedKey with passphrase.
func DecryptPrivateKey(ek *EncryptedKey, passphrase string) (*ecdsa.PrivateKey, error) {
	if ek == nil {
		return nil, errors.New("nil encrypted key")
	}
	if ek.Version != keystoreVersion || ek.Algorithm != "ecdsa-p256" || ek.KDF != "pbkdf2-sha256" {
		return nil, errors.New("unsupported keystore format")
	}
	if ek.Iterations < 100000 {
		return nil, errors.New("kdf iteration count too low")
	}
	salt, err := base64.StdEncoding.DecodeString(ek.SaltB64)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(ek.NonceB64)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(ek.CiphertextB64)
	if err != nil {
		return nil, err
	}
	dk, err := pbkdf2.Key(sha256.New, passphrase, salt, ek.Iterations, aes256KeyBytes)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	defer ZeroBytes(dk)

	block, err := aes.NewCipher(dk)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid nonce length %d", len(nonce))
	}
	der, err := gcm.Open(nil, nonce, ct, []byte(ek.KeyID))
	if err != nil {
		return nil, errors.New("decryption failed (wrong passphrase or corrupted key)")
	}
	defer ZeroBytes(der)

	anyKey, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS8 private key: %w", err)
	}
	priv, ok := anyKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("decrypted key is not ECDSA")
	}
	return priv, nil
}

// SaveEncryptedKey writes the encrypted keystore file atomically with 0600 permissions.
func SaveEncryptedKey(path string, ek *EncryptedKey) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(ek, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadEncryptedKey reads an EncryptedKey from disk.
func LoadEncryptedKey(path string) (*EncryptedKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var ek EncryptedKey
	if err := json.Unmarshal(data, &ek); err != nil {
		return nil, err
	}
	return &ek, nil
}

// ZeroBytes overwrites b with zeros.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
