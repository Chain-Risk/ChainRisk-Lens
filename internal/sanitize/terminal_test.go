package sanitize

import "testing"

func TestTerminal(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"plain and unicode", "lib@1.0 ✓", "lib@1.0 ✓"},
		{"CSI and OSC", "\x1b[31mred\x1b[0m\x1b]0;t\x07ok", "redok"},
		{"8-bit CSI and C1", "a\u009b31mb\x9b0mc\u0085d", "abcd"},
		{"CRLF and bidi", "x\r\n\u202e\u200b\u2066y\u2069\ufeffz", "xyz"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Terminal(tc.in); got != tc.want {
				t.Errorf("Terminal(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
