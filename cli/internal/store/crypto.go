package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

const (
	saltLen  = 16
	nonceLen = 12
	keyLen   = 32

	// Argon2id parameters
	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MB
	argonThreads = 4
)

var (
	ErrInvalidCiphertext = errors.New("ciphertext is too short")
	ErrWrongPassword     = errors.New("wrong primary password or corrupted data")
	// ErrSaltMismatch: the data was encrypted with another salt than the
	// key's (re-salted by a password change or an older client).
	ErrSaltMismatch = errors.New("vault was re-encrypted with a different salt")
)

// Key is an Argon2id-derived AES-256 key and the salt it was derived from.
// Encrypting with EncryptWithKey reuses the salt (with a fresh nonce), so a
// command that loaded the vault can save it without a second derivation.
// The output is the usual wire format, readable by Decrypt and by every
// client. A password change must call DeriveKey(newPassword, nil), which
// picks a new salt.
type Key struct {
	key  []byte
	Salt []byte
}

// DeriveKey runs Argon2id over the password and salt. A nil salt picks a
// fresh random one (new vault or password change).
func DeriveKey(primaryPassword string, salt []byte) (*Key, error) {
	if salt == nil {
		salt = make([]byte, saltLen)
		if _, err := io.ReadFull(rand.Reader, salt); err != nil {
			return nil, fmt.Errorf("failed to generate salt: %w", err)
		}
	} else {
		if len(salt) != saltLen {
			return nil, fmt.Errorf("salt must be %d bytes", saltLen)
		}
		salt = append([]byte(nil), salt...)
	}
	return &Key{
		key:  argon2.IDKey([]byte(primaryPassword), salt, argonTime, argonMemory, argonThreads, keyLen),
		Salt: salt,
	}, nil
}

// SaltOf returns the salt the data was encrypted with.
func SaltOf(data []byte) ([]byte, error) {
	if len(data) < saltLen+nonceLen {
		return nil, ErrInvalidCiphertext
	}
	return append([]byte(nil), data[:saltLen]...), nil
}

func (k *Key) gcm() (cipher.AEAD, error) {
	block, err := aes.NewCipher(k.key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}
	return gcm, nil
}

// EncryptWithKey encrypts under an already-derived key: salt || fresh nonce
// || ciphertext || auth_tag. No key derivation.
func EncryptWithKey(plaintext []byte, k *Key) ([]byte, error) {
	gcm, err := k.gcm()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)
	out := make([]byte, 0, saltLen+nonceLen+len(ciphertext))
	out = append(out, k.Salt...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out, nil
}

// DecryptWithKey decrypts with an already-derived key. It returns
// ErrSaltMismatch when the data has another salt.
func DecryptWithKey(data []byte, k *Key) ([]byte, error) {
	if len(data) < saltLen+nonceLen {
		return nil, ErrInvalidCiphertext
	}
	if !bytes.Equal(data[:saltLen], k.Salt) {
		return nil, ErrSaltMismatch
	}
	gcm, err := k.gcm()
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, data[saltLen:saltLen+nonceLen], data[saltLen+nonceLen:], nil)
	if err != nil {
		return nil, ErrWrongPassword
	}
	return plaintext, nil
}

// Encrypt encrypts plaintext using AES-256-GCM with a key derived from the
// primary password via Argon2id. Output format: salt (16) || nonce (12) || ciphertext || auth_tag.
func Encrypt(plaintext []byte, primaryPassword string) ([]byte, error) {
	// Generate random salt
	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("failed to generate salt: %w", err)
	}

	// Derive key using Argon2id
	key := argon2.IDKey([]byte(primaryPassword), salt, argonTime, argonMemory, argonThreads, keyLen)

	// Create AES-GCM cipher
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	// Generate random nonce
	nonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	// Encrypt and seal: nonce || ciphertext || auth_tag
	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	// Final output: salt || nonce || ciphertext
	out := make([]byte, 0, saltLen+nonceLen+len(ciphertext))
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)

	return out, nil
}

// Decrypt decrypts data produced by Encrypt.
// Input format: salt (16) || nonce (12) || ciphertext || auth_tag.
func Decrypt(data []byte, primaryPassword string) ([]byte, error) {
	if len(data) < saltLen+nonceLen {
		return nil, ErrInvalidCiphertext
	}

	salt := data[:saltLen]
	nonce := data[saltLen : saltLen+nonceLen]
	ciphertext := data[saltLen+nonceLen:]

	// Derive key using Argon2id
	key := argon2.IDKey([]byte(primaryPassword), salt, argonTime, argonMemory, argonThreads, keyLen)

	// Create AES-GCM cipher
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	// Decrypt and authenticate
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrWrongPassword
	}

	return plaintext, nil
}
