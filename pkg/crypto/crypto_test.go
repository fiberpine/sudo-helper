package crypto

import (
	"path/filepath"
	"testing"
)

func TestECDSASignAndVerify(t *testing.T) {
	priv, err := GenerateP256Key()
	if err != nil {
		t.Fatalf("GenerateP256Key: %v", err)
	}
	pubB64, err := EncodePublicKeyB64(&priv.PublicKey)
	if err != nil {
		t.Fatalf("EncodePublicKeyB64: %v", err)
	}
	pub, err := ParsePublicKeyB64(pubB64)
	if err != nil {
		t.Fatalf("ParsePublicKeyB64: %v", err)
	}

	msg := []byte(`{"v":1,"program":"/usr/bin/id"}`)
	sig, err := SignPayload(priv, msg)
	if err != nil {
		t.Fatalf("SignPayload: %v", err)
	}
	if err := VerifyPayload(pub, msg, sig); err != nil {
		t.Fatalf("VerifyPayload expected pass: %v", err)
	}
	if err := VerifyPayload(pub, []byte(`{"v":1,"program":"/bin/sh"}`), sig); err == nil {
		t.Fatal("expected tampered payload verification to fail")
	}
}

func TestKeystoreRoundTrip(t *testing.T) {
	priv, err := GenerateP256Key()
	if err != nil {
		t.Fatalf("GenerateP256Key: %v", err)
	}
	ek, err := EncryptPrivateKey("laptop-1", priv, "correct-horse-battery")
	if err != nil {
		t.Fatalf("EncryptPrivateKey: %v", err)
	}

	p := filepath.Join(t.TempDir(), "key.enc")
	if err := SaveEncryptedKey(p, ek); err != nil {
		t.Fatalf("SaveEncryptedKey: %v", err)
	}
	loaded, err := LoadEncryptedKey(p)
	if err != nil {
		t.Fatalf("LoadEncryptedKey: %v", err)
	}

	if _, err := DecryptPrivateKey(loaded, "wrong-pass"); err == nil {
		t.Fatal("expected wrong passphrase to fail")
	}
	dec, err := DecryptPrivateKey(loaded, "correct-horse-battery")
	if err != nil {
		t.Fatalf("DecryptPrivateKey: %v", err)
	}
	if !dec.Equal(priv) {
		t.Fatal("decrypted key does not match original")
	}
}
