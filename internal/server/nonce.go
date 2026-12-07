package server

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

type nonceEntry struct {
	expiresAt int64
}

// NoncePool tracks single-use, short-lived challenges in memory.
type NoncePool struct {
	mu      sync.Mutex
	entries map[string]nonceEntry
}

// NewNoncePool initializes an empty NoncePool.
func NewNoncePool() *NoncePool {
	return &NoncePool{
		entries: make(map[string]nonceEntry),
	}
}

// Issue creates a 32-byte random nonce valid until expiresAt (unix seconds).
func (p *NoncePool) Issue(expiresAt int64) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	nonce := base64.StdEncoding.EncodeToString(raw)

	now := time.Now().Unix()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweepLocked(now)
	p.entries[nonce] = nonceEntry{expiresAt: expiresAt}
	return nonce, nil
}

// Consume atomically validates and deletes a nonce. Returns error if missing or expired.
func (p *NoncePool) Consume(nonce string, now int64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	entry, ok := p.entries[nonce]
	if !ok {
		return errors.New("nonce not found or already used")
	}
	delete(p.entries, nonce)
	if now > entry.expiresAt {
		return errors.New("nonce expired")
	}
	return nil
}

func (p *NoncePool) sweepLocked(now int64) {
	for k, v := range p.entries {
		if now > v.expiresAt {
			delete(p.entries, k)
		}
	}
}
