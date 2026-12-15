package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// LoadStore loads and decrypts a vault from the given file path.
// If the file does not exist, it returns an empty Vault (no error).
func LoadStore(path string, primaryPassword string) (*Vault, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return NewVault(), nil
		}
		return nil, fmt.Errorf("failed to read store file: %w", err)
	}

	plaintext, err := Decrypt(data, primaryPassword)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt store: %w", err)
	}

	var vault Vault
	if err := json.Unmarshal(plaintext, &vault); err != nil {
		return nil, fmt.Errorf("failed to unmarshal vault: %w", err)
	}

	if vault.Entries == nil {
		vault.Entries = make(map[string]Entry)
	}

	return &vault, nil
}

// SaveStore serializes, encrypts, and atomically writes the vault to the given file path.
// It refuses (with *VersionError) a vault newer than SupportedVersion, and
// gives entries without an ID one (in place, see EnsureIDs).
func SaveStore(path string, vault *Vault, primaryPassword string) error {
	if vault.Version > SupportedVersion {
		return &VersionError{Version: vault.Version}
	}
	vault.EnsureIDs()

	// Marshal to JSON
	data, err := json.Marshal(vault)
	if err != nil {
		return fmt.Errorf("failed to marshal vault: %w", err)
	}

	// Encrypt
	ciphertext, err := Encrypt(data, primaryPassword)
	if err != nil {
		return fmt.Errorf("failed to encrypt vault: %w", err)
	}

	return writeAtomic(path, ciphertext)
}

// LoadStoreWithKey is LoadStore that also returns the derived key, so the
// caller can save with SaveStoreWithKey without deriving again. The key keeps
// the file's salt; for a missing file it gets a fresh salt.
func LoadStoreWithKey(path string, primaryPassword string) (*Vault, *Key, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			key, err := DeriveKey(primaryPassword, nil)
			if err != nil {
				return nil, nil, err
			}
			return NewVault(), key, nil
		}
		return nil, nil, fmt.Errorf("failed to read store file: %w", err)
	}

	salt, err := SaltOf(data)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decrypt store: %w", err)
	}
	key, err := DeriveKey(primaryPassword, salt)
	if err != nil {
		return nil, nil, err
	}
	plaintext, err := DecryptWithKey(data, key)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decrypt store: %w", err)
	}

	var vault Vault
	if err := json.Unmarshal(plaintext, &vault); err != nil {
		return nil, nil, fmt.Errorf("failed to unmarshal vault: %w", err)
	}
	if vault.Entries == nil {
		vault.Entries = make(map[string]Entry)
	}
	return &vault, key, nil
}

// SaveStoreWithKey is SaveStore under an already-derived key: it keeps the
// key's salt (fresh nonce) and runs no key derivation. The file stays
// readable by Decrypt / LoadStore with the password, and by older clients.
func SaveStoreWithKey(path string, vault *Vault, key *Key) error {
	if vault.Version > SupportedVersion {
		return &VersionError{Version: vault.Version}
	}
	vault.EnsureIDs()

	data, err := json.Marshal(vault)
	if err != nil {
		return fmt.Errorf("failed to marshal vault: %w", err)
	}
	ciphertext, err := EncryptWithKey(data, key)
	if err != nil {
		return fmt.Errorf("failed to encrypt vault: %w", err)
	}
	return writeAtomic(path, ciphertext)
}

// writeAtomic writes ciphertext to path via a temp file and a rename.
func writeAtomic(path string, ciphertext []byte) error {
	// Ensure parent directory exists
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("failed to create directory %s: %w", dir, err)
	}

	// Atomic write: write to temp file first, then rename
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, ciphertext, 0600); err != nil {
		return fmt.Errorf("failed to write temp file: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		// Clean up temp file on error
		os.Remove(tmpPath)
		return fmt.Errorf("failed to rename temp file: %w", err)
	}

	return nil
}
