// Package secretbox seals small secrets (database passwords on their way to a node,
// later OAuth refresh tokens) with envelope encryption, as ADR-002 describes:
//
//   - a random 256-bit data key (DEK) per secret encrypts the plaintext (AES-256-GCM)
//   - the key-encryption key (KEK) wraps the DEK (AES-256-GCM)
//   - the KEK is a 0600 file on the master (/etc/ultrapanel/kek), never stored in the database
//
// Both layers authenticate the caller's associated data (AAD), so a sealed value only
// opens in the context it was sealed for (e.g. "outbox:database_user:<id>:<generation>").
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	version = 1
	keyLen  = 32
)

var ErrOpen = errors.New("secretbox: cannot open (wrong key, wrong context or tampered)")

type Box struct {
	kek cipher.AEAD
}

// New builds a Box from a 32-byte KEK.
func New(kek []byte) (*Box, error) {
	if len(kek) != keyLen {
		return nil, fmt.Errorf("secretbox: key must be %d bytes, got %d", keyLen, len(kek))
	}
	a, err := gcm(kek)
	if err != nil {
		return nil, err
	}
	return &Box{kek: a}, nil
}

// LoadOrCreateKEK reads the KEK file, creating it (0600, exclusive) on first use.
func LoadOrCreateKEK(path string) (*Box, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		key := make([]byte, keyLen)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(key); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
		b = key
	} else if err != nil {
		return nil, err
	}
	return New(b)
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts plaintext for the given context.
// Layout: version(1) | wrapNonce(12) | wrappedDEK(32+16) | nonce(12) | ciphertext+tag.
func (b *Box) Seal(plaintext, aad []byte) ([]byte, error) {
	dek := make([]byte, keyLen)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, err
	}
	data, err := gcm(dek)
	if err != nil {
		return nil, err
	}
	wrapNonce := make([]byte, b.kek.NonceSize())
	nonce := make([]byte, data.NonceSize())
	if _, err := io.ReadFull(rand.Reader, wrapNonce); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	out := []byte{version}
	out = append(out, wrapNonce...)
	out = b.kek.Seal(out, wrapNonce, dek, aad)
	out = append(out, nonce...)
	out = data.Seal(out, nonce, plaintext, aad)
	clear(dek)
	return out, nil
}

// Open decrypts a value sealed for the same context.
func (b *Box) Open(sealed, aad []byte) ([]byte, error) {
	ns := b.kek.NonceSize()
	wrapped := keyLen + b.kek.Overhead()
	if len(sealed) < 1+ns+wrapped+ns+16 || sealed[0] != version {
		return nil, ErrOpen
	}
	p := sealed[1:]
	dek, err := b.kek.Open(nil, p[:ns], p[ns:ns+wrapped], aad)
	if err != nil {
		return nil, ErrOpen
	}
	defer clear(dek)
	p = p[ns+wrapped:]
	data, err := gcm(dek)
	if err != nil {
		return nil, err
	}
	pt, err := data.Open(nil, p[:ns], p[ns:], aad)
	if err != nil {
		return nil, ErrOpen
	}
	return pt, nil
}
