package safeout

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWriteFileEdgeCasesAndRootConfinement(t *testing.T) {
	root := t.TempDir()

	if err := WriteFile("", []byte("x"), WriteOptions{}); err == nil {
		t.Error("expected error for empty path")
	}
	if err := WriteFile(filepath.Join(root, "badperm.txt"), []byte("x"), WriteOptions{Perm: 0o666}); err == nil {
		t.Error("expected error for unsupported file mode 0666")
	}
	if err := WriteFile(filepath.Join(root, "abs.txt"), []byte("x"), WriteOptions{RootDir: root}); err == nil {
		t.Error("expected error for absolute path when RootDir is set")
	}
	if err := WriteFile(".", []byte("x"), WriteOptions{RootDir: root}); err == nil {
		t.Error("expected error for '.' target inside RootDir")
	}
	if err := WriteFile("missing/out.txt", []byte("x"), WriteOptions{RootDir: root}); err == nil {
		t.Error("expected error when parent dir inside RootDir is missing")
	}

	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(filepath.Join("sub", "report.json"), []byte(`{"v":1}`), WriteOptions{RootDir: root, Perm: 0o644}); err != nil {
		t.Fatalf("WriteFile nested RootDir error = %v", err)
	}
	if err := WriteFile(filepath.Join("sub", "report.json"), []byte(`{"v":2}`), WriteOptions{RootDir: root, Perm: 0o600}); err != nil {
		t.Fatalf("WriteFile overwrite RootDir error = %v", err)
	}
	data, err := os.ReadFile(filepath.Join(sub, "report.json"))
	if err != nil || string(data) != `{"v":2}` {
		t.Fatalf("unexpected file content: %q, err=%v", data, err)
	}

	if err := WriteFile(sub, []byte("x"), WriteOptions{}); err == nil {
		t.Error("expected error refusing to overwrite directory")
	}
	if err := WriteFile(filepath.Join("sub"), []byte("x"), WriteOptions{RootDir: root}); err == nil {
		t.Error("expected error refusing to overwrite directory inside RootDir")
	}

	if runtime.GOOS != "windows" {
		outside := t.TempDir()
		linkDir := filepath.Join(root, "linkdir")
		if err := os.Symlink(outside, linkDir); err != nil {
			t.Fatal(err)
		}
		if err := WriteFile(filepath.Join("linkdir", "escape.txt"), []byte("no"), WriteOptions{RootDir: root}); err == nil {
			t.Error("expected error refusing symlink parent directory in RootDir")
		}
		linkFile := filepath.Join(root, "linkfile")
		if err := os.Symlink(filepath.Join(sub, "report.json"), linkFile); err != nil {
			t.Fatal(err)
		}
		if err := WriteFile("linkfile", []byte("no"), WriteOptions{RootDir: root}); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("expected symlink refusal in RootDir, got %v", err)
		}
	}

	if err := WriteFile("ok.txt", []byte("x"), WriteOptions{RootDir: filepath.Join(root, "nonexistent")}); err == nil {
		t.Error("expected error when RootDir does not exist")
	}
}
