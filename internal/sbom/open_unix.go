//go:build unix

package sbom

import (
	"os"
	"syscall"
)

func openFileRead(path string, noFollow bool, root *os.Root) (*os.File, error) {
	flags := os.O_RDONLY
	if noFollow {
		flags |= syscall.O_NOFOLLOW
	}
	if root != nil {
		return root.OpenFile(path, flags, 0)
	}
	return os.OpenFile(path, flags, 0) //nolint:gosec // G304: caller-supplied SBOM input path; O_NOFOLLOW is enforced when requested
}
