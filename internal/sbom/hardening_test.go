package sbom

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseHardeningAndLimits(t *testing.T) {
	deep := `{"bomFormat":"CycloneDX","extra":` + strings.Repeat("[", 70) + strings.Repeat("]", 70) + `}`
	for _, tc := range []struct {
		name      string
		data      []byte
		wantLimit bool
	}{
		{"deep nesting", []byte(deep), true},
		{"duplicate root key", []byte(`{"bomFormat":"CycloneDX","bomFormat":"CycloneDX"}`), false},
		{"duplicate component key", []byte(`{"bomFormat":"CycloneDX","components":[{"bom-ref":"a","bom-ref":"b"}]}`), false},
		{"invalid UTF-8", []byte("{\"bomFormat\":\"CycloneDX\",\"x\":\"\xff\"}"), false},
		{"trailing garbage", []byte(`{"bomFormat":"CycloneDX"} extra`), false},
		{"XML rejected", []byte(`<?xml version="1.0"?><bom/>`), false},
		{"null root", []byte(`null`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(tc.data)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if tc.wantLimit && !errors.Is(err, ErrLimitExceeded) {
				t.Fatalf("expected ErrLimitExceeded, got %v", err)
			}
		})
	}

	// Nested components extracted recursively.
	nested := `{"bomFormat":"CycloneDX","components":[{"bom-ref":"p","name":"p","components":[{"bom-ref":"c","name":"c"}]}]}`
	got, err := Parse([]byte(nested))
	if err != nil || len(got.Components) != 2 {
		t.Fatalf("nested components failed: got=%+v err=%v", got, err)
	}

	// Large metadata allowed, identity cap enforced.
	largeMeta := `{"bomFormat":"CycloneDX","metadata":{"notes":"` + strings.Repeat("M", 64<<10) + `"},"components":[]}`
	if _, err := Parse([]byte(largeMeta)); err != nil {
		t.Fatalf("expected large metadata allowed, got %v", err)
	}
	opts := DefaultParseOptions()
	opts.MaxIdentityStringLen = 5
	if _, err := ParseWithOptions([]byte(`{"bomFormat":"CycloneDX","components":[{"bom-ref":"toolong","name":"a"}]}`), opts); !errors.Is(err, ErrLimitExceeded) {
		t.Errorf("expected ErrLimitExceeded on identity string, got %v", err)
	}

	// File safety: dir, size, RootDir, NoFollow, and stdin reader.
	dir := t.TempDir()
	path := filepath.Join(dir, "bom.json")
	valid := []byte(`{"bomFormat":"CycloneDX","components":[{"bom-ref":"a","name":"a"}]}`)
	if err := os.WriteFile(path, valid, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseFile(dir, DefaultParseOptions()); err == nil {
		t.Error("expected directory error")
	}
	if _, err := ParseFile("bom.json", ParseOptions{RootDir: dir}); err != nil {
		t.Errorf("RootDir read failed: %v", err)
	}
	if _, err := ParseFile("../escape.json", ParseOptions{RootDir: dir}); err == nil {
		t.Error("expected RootDir traversal refusal")
	}
	if _, err := ParseReader(strings.NewReader(string(valid)), ParseOptions{MaxFileBytes: 10}); !errors.Is(err, ErrLimitExceeded) {
		t.Errorf("expected ErrLimitExceeded on ParseReader, got %v", err)
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		if _, err := ParseFile(link, ParseOptions{NoFollow: true}); err == nil {
			t.Error("expected NoFollow symlink refusal")
		}
	}
}
