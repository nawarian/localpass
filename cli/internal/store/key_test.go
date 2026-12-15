package store

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func saveFresh(t *testing.T, password string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store.json")
	v := NewVault()
	v.AddEntry("github", Entry{Metadata: map[string]string{"password": "s3cret"}})
	if err := SaveStore(path, v, password); err != nil {
		t.Fatal(err)
	}
	return path
}

func fileSalt(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	salt, err := SaltOf(data)
	if err != nil {
		t.Fatal(err)
	}
	return salt
}

func TestSaveStoreWithKeyKeepsSalt(t *testing.T) {
	path := saveFresh(t, "pass")
	before, _ := os.ReadFile(path)

	v, key, err := LoadStoreWithKey(path, "pass")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key.Salt, before[:saltLen]) {
		t.Fatal("key must carry the file's salt")
	}
	v.AddEntry("gitlab", Entry{Metadata: map[string]string{"password": "x"}})
	if err := SaveStoreWithKey(path, v, key); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(after[:saltLen], before[:saltLen]) {
		t.Fatal("salt changed on a plain save")
	}
	if bytes.Equal(after[saltLen:saltLen+nonceLen], before[saltLen:saltLen+nonceLen]) {
		t.Fatal("nonce must be fresh on every save")
	}

	// Still opens with the password from scratch.
	reloaded, err := LoadStore(path, "pass")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reloaded.GetEntry("gitlab"); !ok {
		t.Fatal("saved entry missing")
	}
	if e, _ := reloaded.GetEntry("gitlab"); e.ID == "" {
		t.Fatal("SaveStoreWithKey must assign IDs")
	}
}

func TestLoadStoreWithKeyMissingFileGetsFreshSalt(t *testing.T) {
	dir := t.TempDir()
	_, a, err := LoadStoreWithKey(filepath.Join(dir, "a.json"), "pass")
	if err != nil {
		t.Fatal(err)
	}
	_, b, _ := LoadStoreWithKey(filepath.Join(dir, "b.json"), "pass")
	if len(a.Salt) != saltLen || bytes.Equal(a.Salt, b.Salt) {
		t.Fatal("a new vault needs a fresh random salt")
	}
}

func TestLoadStoreWithKeyWrongPassword(t *testing.T) {
	path := saveFresh(t, "pass")
	if _, _, err := LoadStoreWithKey(path, "nope"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("expected ErrWrongPassword, got %v", err)
	}
}

func TestSaveStoreWithKeyRefusesNewerVault(t *testing.T) {
	path := saveFresh(t, "pass")
	v, key, _ := LoadStoreWithKey(path, "pass")
	v.Version = SupportedVersion + 1
	var verr *VersionError
	if err := SaveStoreWithKey(path, v, key); !errors.As(err, &verr) {
		t.Fatalf("expected VersionError, got %v", err)
	}
}

func TestPasswordChangeGetsNewSalt(t *testing.T) {
	path := saveFresh(t, "old")
	v, oldKey, _ := LoadStoreWithKey(path, "old")

	newKey, err := DeriveKey("new", nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(newKey.Salt, oldKey.Salt) {
		t.Fatal("a password change must pick a new salt")
	}
	if err := SaveStoreWithKey(path, v, newKey); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if _, err := DecryptWithKey(data, oldKey); !errors.Is(err, ErrSaltMismatch) {
		t.Fatalf("old key: expected ErrSaltMismatch, got %v", err)
	}
	if _, err := Decrypt(data, "old"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("old password: expected ErrWrongPassword, got %v", err)
	}
	if _, err := Decrypt(data, "new"); err != nil {
		t.Fatalf("new password: %v", err)
	}
}

func TestDecryptWithKeyRejectsTamperedData(t *testing.T) {
	key, _ := DeriveKey("pass", nil)
	ct, _ := EncryptWithKey([]byte("x"), key)
	ct[len(ct)-1] ^= 1
	if _, err := DecryptWithKey(ct, key); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("expected ErrWrongPassword, got %v", err)
	}
	if _, err := DecryptWithKey(ct[:10], key); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("expected ErrInvalidCiphertext, got %v", err)
	}
}

// ---------- cross-check with core (TypeScript) ----------
//
// testdata/salt-reuse-go.json is written here and read by core's
// vault-key.test.ts; core/testdata/salt-reuse-ts.json the other way round.
// Regenerate with LOCALPASS_WRITE_FIXTURES=1.

type saltFixture struct {
	Password string   `json:"password"`
	Blobs    []string `json:"blobs"`
}

func TestWriteGoSaltReuseFixture(t *testing.T) {
	if os.Getenv("LOCALPASS_WRITE_FIXTURES") != "1" {
		t.Skip("set LOCALPASS_WRITE_FIXTURES=1 to regenerate")
	}
	const pw = "correct horse battery staple"
	path := filepath.Join(t.TempDir(), "store.json")
	v := NewVault()
	v.AddEntry("github", Entry{Metadata: map[string]string{"username": "alice", "password": "s3cret"}})
	if err := SaveStore(path, v, pw); err != nil {
		t.Fatal(err)
	}
	fx := saltFixture{Password: pw}
	v, key, err := LoadStoreWithKey(path, pw)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"s3cret", "changed"} {
		e, _ := v.GetEntry("github")
		e.Metadata["password"] = p
		v.AddEntry("github", e)
		if err := SaveStoreWithKey(path, v, key); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(path)
		fx.Blobs = append(fx.Blobs, base64.StdEncoding.EncodeToString(data))
	}
	out, _ := json.MarshalIndent(fx, "", "  ")
	if err := os.WriteFile(filepath.Join("testdata", "salt-reuse-go.json"), append(out, '\n'), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestReadsCoreSaltReuseFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "core", "testdata", "salt-reuse-ts.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx saltFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.Blobs) < 2 {
		t.Fatal("fixture needs at least two saves")
	}
	var blobs [][]byte
	for _, b := range fx.Blobs {
		data, err := base64.StdEncoding.DecodeString(b)
		if err != nil {
			t.Fatal(err)
		}
		blobs = append(blobs, data)
	}
	for i, data := range blobs {
		if !bytes.Equal(data[:saltLen], blobs[0][:saltLen]) {
			t.Fatalf("blob %d: salt differs; the extension must reuse it", i)
		}
		if i > 0 && bytes.Equal(data[saltLen:saltLen+nonceLen], blobs[i-1][saltLen:saltLen+nonceLen]) {
			t.Fatalf("blob %d reuses the previous nonce", i)
		}
		// From scratch with the password, exactly as an older CLI does it.
		plain, err := Decrypt(data, fx.Password)
		if err != nil {
			t.Fatalf("blob %d: %v", i, err)
		}
		var v Vault
		if err := json.Unmarshal(plain, &v); err != nil {
			t.Fatalf("blob %d: %v", i, err)
		}
		if e, ok := v.GetEntry("github"); !ok || e.ID == "" {
			t.Fatalf("blob %d: entry or id missing: %s", i, plain)
		}
	}
	last, _ := Decrypt(blobs[len(blobs)-1], fx.Password)
	var v Vault
	json.Unmarshal(last, &v)
	if e, _ := v.GetEntry("github"); e.Metadata["password"] != "changed" {
		t.Fatalf("unexpected content: %s", last)
	}
}
