package sanitize

import "testing"

func TestTerminalAdditionalSequences(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"trailing ESC", "abc\x1b", "abc"},
		{"ESC single char", "a\x1bcZ", "acZ"},
		{"ISO-2022 intermediate", "a\x1b(Bb\x1b)0c", "abc"},
		{"DCS with ST terminator", "a\x1bP1$rfoo\x1b\\b", "ab"},
		{"OSC with C1 ST", "a\x1b]0;title\u009cb", "ab"},
		{"OSC with raw 0x9c byte", "a\x1b]0;title\x9cb", "ab"},
		{"unterminated string seq", "a\x1b]0;neverends", "a"},
		{"raw 0x9b CSI", "a\x9b1;31mb", "ab"},
		{"raw C1 DCS", "a\x90dcs\x9cb", "ab"},
		{"unicode C1 introducer", "a\u009dosc\u009cb", "ab"},
		{"invalid raw byte", "a\xffb", "ab"},
		{"C0 and DEL controls", "a\x00\x01\x08\x0b\x0c\x1f\x7fb", "ab"},
		{"CSI with intermediate bytes", "a\x1b[?25l b\x1b[0 q", "a b"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Terminal(tc.in); got != tc.want {
				t.Errorf("Terminal(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
