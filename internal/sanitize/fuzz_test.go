package sanitize

import (
	"strings"
	"testing"
)

func FuzzTerminal(f *testing.F) {
	f.Add("lib@1.0.0")
	f.Add("\x1b[31mred\x1b[0m\x1b]0;title\x07")
	f.Add("\x1bP1$r\x1b\\\x9b31m\u202e\r\n")
	f.Add("\x1b(B\x90str\x9c\xff")

	f.Fuzz(func(t *testing.T, input string) {
		out := Terminal(input)
		if strings.ContainsAny(out, "\x00\x07\r\n\x1b\x7f") {
			t.Fatalf("Terminal(%q) leaked control character: %q", input, out)
		}
	})
}
