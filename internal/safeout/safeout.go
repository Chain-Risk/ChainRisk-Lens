package safeout

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// WriteOptions controls safe atomic file output.
type WriteOptions struct {
	RootDir string
	Perm    fs.FileMode // Must be 0600 or 0644 (0 defaults to 0600).
}

// WriteFile atomically writes data to path via a temp file + rename in the
// destination directory, refusing to overwrite symlinks or non-regular files.
// When opts.RootDir is set, path must be relative and confined inside it.
func WriteFile(path string, data []byte, opts WriteOptions) error {
	if path == "" {
		return errors.New("output path must not be empty")
	}

	perm := opts.Perm
	if perm == 0 {
		perm = 0o600
	}
	if perm != 0o600 && perm != 0o644 {
		return fmt.Errorf("unsupported file mode %#o (allowed: 0600, 0644)", perm)
	}

	targetPath := path
	if opts.RootDir != "" {
		if filepath.IsAbs(path) {
			return fmt.Errorf("output path %q must be relative when --root-dir is set", path)
		}
		cleanRel := filepath.Clean(path)
		if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("output path %q escapes root directory", path)
		}

		root, err := os.OpenRoot(opts.RootDir)
		if err != nil {
			return fmt.Errorf("open root dir: %w", err)
		}
		defer func() { _ = root.Close() }()

		if info, statErr := root.Lstat(cleanRel); statErr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing to overwrite symlink %q", path)
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("refusing to overwrite non-regular file %q", path)
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}

		absRoot, err := filepath.Abs(opts.RootDir)
		if err != nil {
			return err
		}
		realRoot, err := filepath.EvalSymlinks(absRoot)
		if err != nil {
			return err
		}
		parentRel := filepath.Dir(cleanRel)
		if parentRel != "." {
			pinfo, statErr := root.Lstat(parentRel)
			if statErr != nil {
				return statErr
			}
			if pinfo.Mode()&os.ModeSymlink != 0 || !pinfo.IsDir() {
				return fmt.Errorf("output parent %q must be a real directory within root", parentRel)
			}
		}
		realParent, err := filepath.EvalSymlinks(filepath.Join(realRoot, parentRel))
		if err != nil {
			return err
		}
		relCheck, err := filepath.Rel(realRoot, realParent)
		if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("output directory escapes root %q", opts.RootDir)
		}
		targetPath = filepath.Join(realParent, filepath.Base(cleanRel))
	} else {
		if info, err := os.Lstat(targetPath); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing to overwrite symlink %q", path)
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("refusing to overwrite non-regular file %q", path)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".chainrisk-lens-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if info, err := os.Lstat(targetPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %q", path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file %q", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
