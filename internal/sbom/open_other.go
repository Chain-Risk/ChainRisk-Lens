//go:build !unix

package sbom

import (
	"errors"
	"os"
)

// openFileRead opens path for reading on non-Unix platforms (e.g. Windows).
// Because O_NOFOLLOW is unavailable on non-Unix targets, noFollow performs a
// best-effort Lstat symlink check prior to Open (note: non-atomic outside os.Root).
func openFileRead(path string, noFollow bool, root *os.Root) (*os.File, error) {
	if noFollow {
		var (
			info os.FileInfo
			err  error
		)
		if root != nil {
			info, err = root.Lstat(path)
		} else {
			info, err = os.Lstat(path)
		}
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("refusing to follow symlink")
		}
	}
	if root != nil {
		return root.Open(path)
	}
	return os.Open(path)
}
