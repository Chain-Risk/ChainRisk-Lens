//go:build !windows

package auth

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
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

// ReadSecret writes prompt to out and reads a line from in with terminal echo
// disabled via stty (pure Go stdlib, zero external dependencies). Echo is
// restored both on return and on interrupt signals.
func ReadSecret(in *os.File, out io.Writer, prompt string) (string, error) {
	if in == nil {
		return "", errors.New("input stream is nil")
	}
	if !IsTTY(in) {
		return "", errors.New("interactive credential prompt requires a terminal (use an environment variable or --from-stdin)")
	}
	sttyPath, err := exec.LookPath("stty")
	if err != nil {
		return "", errors.New("cannot disable terminal echo (stty not found); set the provider API key environment variable instead")
	}

	if out != nil && prompt != "" {
		_, _ = io.WriteString(out, prompt)
	}

	var ttyMu sync.Mutex
	setEcho := func(enable bool) error {
		ttyMu.Lock()
		defer ttyMu.Unlock()
		flag := "-echo"
		if enable {
			flag = "echo"
		}
		cmd := exec.Command(sttyPath, flag)
		cmd.Stdin = in
		return cmd.Run()
	}

	if err := setEcho(false); err != nil {
		return "", fmt.Errorf("disable terminal echo: %w", err)
	}
	restore := func() {
		_ = setEcho(true)
	}
	defer restore()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		select {
		case <-sigCh:
			restore()
			if out != nil {
				_, _ = io.WriteString(out, "\n")
			}
		case <-done:
		}
	}()
	defer func() {
		signal.Stop(sigCh)
		close(done)
		wg.Wait()
	}()

	reader := bufio.NewReader(in)
	line, readErr := reader.ReadString('\n')
	if out != nil {
		_, _ = io.WriteString(out, "\n")
	}
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return "", fmt.Errorf("read credential: %w", readErr)
	}
	secret := strings.TrimSpace(line)
	if secret == "" {
		return "", errors.New("credential must not be empty")
	}
	return secret, nil
}
