package safeout

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteFileAtomicAndSymlinkRefusal(t *testing.T) {
	root := t.TempDir()
	out := filepath.Join(root, "out.json")
	if err := WriteFile(out, []byte(`{"ok":true}`), WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile("sub.json", []byte("x"), WriteOptions{RootDir: root}); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile("../escape.json", []byte("x"), WriteOptions{RootDir: root}); err == nil {
		t.Error("expected .. escape refusal")
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(root, "sym.json")
		if err := os.Symlink(out, link); err != nil {
			t.Fatal(err)
		}
		if err := WriteFile(link, []byte("no"), WriteOptions{}); err == nil {
			t.Error("expected symlink refusal")
		}
	}
}
