package main

import (
	"bytes"
	"os"
	"testing"

	"github.com/nawarian/localpass/cli/internal/store"
)

func saltOfFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	salt, err := store.SaltOf(data)
	if err != nil {
		t.Fatal(err)
	}
	return salt
}

func withStdin(t *testing.T, input string) {
	t.Helper()
	stdin := os.Stdin
	r, w, _ := os.Pipe()
	w.WriteString(input)
	w.Close()
	os.Stdin = r
	resetStdinReader()
	t.Cleanup(func() { os.Stdin = stdin; resetStdinReader() })
}

// set and rm keep the vault's salt (one key derivation per command, readable
// by every client); only init, which starts a new vault, picks a new one.
func TestSetAndRmKeepTheSalt(t *testing.T) {
	path := writeRawVault(t, `{"version": 1, "entries": {}}`)
	readPassword = func(fd int) ([]byte, error) { return []byte("pass"), nil }
	salt := saltOfFile(t, path)

	runSet([]string{"github", "--store-path", path, "--password", "p1", "--url", "", "--username", "", "--notes", ""})
	if !bytes.Equal(saltOfFile(t, path), salt) {
		t.Fatal("set changed the salt")
	}

	withStdin(t, "y\n")
	runRm([]string{"github", "--store-path", path})
	if !bytes.Equal(saltOfFile(t, path), salt) {
		t.Fatal("rm changed the salt")
	}

	data, _ := os.ReadFile(path)
	if _, err := store.Decrypt(data, "pass"); err != nil {
		t.Fatalf("vault must still open with the password: %v", err)
	}
}

func TestInitOverwritePicksNewSalt(t *testing.T) {
	path := writeRawVault(t, `{"version": 1, "entries": {}}`)
	salt := saltOfFile(t, path)
	readPassword = func(fd int) ([]byte, error) { return []byte("other"), nil }
	withStdin(t, "y\n")
	runInit([]string{"--store-path", path})
	if bytes.Equal(saltOfFile(t, path), salt) {
		t.Fatal("a new vault (new password) must get a new salt")
	}
}
