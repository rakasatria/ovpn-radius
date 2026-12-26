package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	log "github.com/sirupsen/logrus"
)

const encPrefix = "enc:v1:"

// Box performs authenticated AES-256-GCM encryption at rest using independent subkeys derived from MASTER_KEY.
// Supports context-bound AAD ("table:column") to prevent cross-field ciphertext substitution oracles.
type Box struct {
	aead       cipher.AEAD
	sessionKey []byte
	csrfKey    []byte
}

// New creates a Box from MASTER_KEY. Rejects empty or dangerously weak/placeholder keys.
func New(masterKey string) (*Box, error) {
	trimmed := strings.TrimSpace(masterKey)
	if len(trimmed) < 16 {
		return nil, errors.New("MASTER_KEY must be at least 16 characters (recommended: openssl rand -hex 32)")
	}
	// RFC 5869 HKDF-Extract + HKDF-Expand (SHA-256) with distinct domain separation labels.
	prk := hkdfExtract([]byte("ovpn-radius-hkdf-salt-v1"), []byte(trimmed))
	encKey := hkdfExpand(prk, []byte("ovpn-radius:aes-256-gcm:v1"), 32)
	sessKey := hkdfExpand(prk, []byte("ovpn-radius:portal-session:v1"), 32)
	csrfKey := hkdfExpand(prk, []byte("ovpn-radius:portal-csrf:v1"), 32)

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead, sessionKey: sessKey, csrfKey: csrfKey}, nil
}

func hkdfExtract(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpand(prk, info []byte, length int) []byte {
	var out []byte
	var prev []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

// SessionSigningKey returns a 32-byte key derived from MASTER_KEY for signing portal session cookies.
func (b *Box) SessionSigningKey() []byte {
	out := make([]byte, len(b.sessionKey))
	copy(out, b.sessionKey)
	return out
}

// CSRFKey returns a 32-byte key derived from MASTER_KEY for per-session CSRF token derivation.
func (b *Box) CSRFKey() []byte {
	out := make([]byte, len(b.csrfKey))
	copy(out, b.csrfKey)
	return out
}

// Encrypt encrypts plaintext using AES-256-GCM with empty AAD (convenience wrapper).
func (b *Box) Encrypt(plaintext string) (string, error) {
	return b.EncryptWithAAD(plaintext, "")
}

// Decrypt decrypts ciphertext using AES-256-GCM with empty AAD (convenience wrapper).
func (b *Box) Decrypt(stored string) (string, error) {
	return b.DecryptWithAAD(stored, "")
}

// EncryptWithAAD always encrypts plaintext (never short-circuiting on user-supplied "enc:v1:" prefixes!)
// and binds context-specific Associated Data (e.g., "pki_ca:key_pem") to prevent cross-field oracle attacks.
func (b *Box) EncryptWithAAD(plaintext, aad string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	var aadBytes []byte
	if aad != "" {
		aadBytes = []byte(aad)
	}
	sealed := b.aead.Seal(nonce, nonce, []byte(plaintext), aadBytes)
	return encPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptWithAAD decrypts a value encrypted with EncryptWithAAD using the same context AAD.
func (b *Box) DecryptWithAAD(stored, aad string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if !strings.HasPrefix(stored, encPrefix) {
		log.Warnf("secretbox: encountered unencrypted legacy value for context %q", aad)
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, encPrefix))
	if err != nil {
		return "", fmt.Errorf("decode encrypted secret: %w", err)
	}
	nonceSize := b.aead.NonceSize()
	if len(raw) < nonceSize {
		return "", errors.New("encrypted secret too short")
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	var aadBytes []byte
	if aad != "" {
		aadBytes = []byte(aad)
	}
	plain, err := b.aead.Open(nil, nonce, ciphertext, aadBytes)
	if err != nil {
		return "", fmt.Errorf("decrypt secret for %q (check MASTER_KEY): %w", aad, err)
	}
	return string(plain), nil
}
