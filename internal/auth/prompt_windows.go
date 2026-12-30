//go:build windows

package auth

import (
	"errors"
	"io"
	"os"
)

// IsTTY reports whether f is connected to an interactive terminal character device.
func IsTTY(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

// ReadSecret instructs Windows users to provide secrets via environment
// variables or piped --from-stdin to avoid echoing secrets in plain text.
func ReadSecret(_ *os.File, _ io.Writer, _ string) (string, error) {
	return "", errors.New("hidden interactive echo suppression is not supported on Windows in zero-dependency builds; set the provider API key environment variable or pipe via 'chainrisk-lens auth login --provider <name> --from-stdin'")
}
