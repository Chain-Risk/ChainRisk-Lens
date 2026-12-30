package auth

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestStoreSetGetListDeleteAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "creds")
	path := filepath.Join(dir, "credentials.json")
	store := NewStore(path)

	if _, err := store.Get("claude"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := store.Set("claude", "ant-secret-1"); err != nil {
		t.Fatalf("Set(claude) error = %v", err)
	}
	if err := store.Set("openai", "sk-secret-2"); err != nil {
		t.Fatalf("Set(openai) error = %v", err)
	}

	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if dirInfo.Mode().Perm() != 0o700 {
			t.Errorf("dir perm = %#o, want 0700", dirInfo.Mode().Perm())
		}
		fileInfo, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fileInfo.Mode().Perm() != 0o600 {
			t.Errorf("file perm = %#o, want 0600", fileInfo.Mode().Perm())
		}
	}

	got, err := store.Get("CLAUDE")
	if err != nil || got != "ant-secret-1" {
		t.Fatalf("Get(CLAUDE) = %q, %v", got, err)
	}

	list, err := store.ListProviders()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(list, []string{"claude", "openai"}) {
		t.Fatalf("ListProviders() = %v, want [claude openai]", list)
	}

	if err := store.Delete("claude"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get("claude"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}

	if err := store.Delete("openai"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected empty store file to be removed, stat err = %v", err)
	}
}

func TestStoreRefusesInsecurePermissionsAndSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits and symlinks are tested on non-Windows")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "credentials.json")
	if err := os.WriteFile(path, []byte(`{"schemaVersion":"v1","providers":{"claude":"secret"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	store := NewStore(path)
	if _, err := store.Get("claude"); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions for 0644 file, got %v", err)
	}

	realFile := filepath.Join(dir, "real.json")
	if err := os.WriteFile(realFile, []byte(`{"schemaVersion":"v1","providers":{"claude":"secret"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatal(err)
	}
	linkStore := NewStore(linkPath)
	if _, err := linkStore.Get("claude"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink refusal on read, got %v", err)
	}
	if err := linkStore.Set("openai", "secret"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink refusal on write, got %v", err)
	}
}

func TestStoreRejectsInvalidSecrets(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "credentials.json"))
	for _, bad := range []string{"", "   ", "abc\ndef", "abc\x00def"} {
		if err := store.Set("claude", bad); err == nil {
			t.Errorf("expected error for invalid secret %q", bad)
		}
	}
}
