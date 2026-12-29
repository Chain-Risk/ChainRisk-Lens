package sanitize

import (
	"strings"
	"unicode/utf8"
)

// Terminal strips ANSI/ECMA-48 escape sequences (7-bit and 8-bit CSI, OSC, DCS,
// APC, PM, SOS, and ISO-2022 intermediate escapes), C0/C1 control characters
// (including \r and \n), invalid raw bytes, zero-width characters, BOM, and
// Unicode bidirectional override/isolate characters so untrusted strings are
// safe to print on a single line in terminals and CI logs.
func Terminal(s string) string {
	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			if i+1 >= len(s) {
				break
			}
			switch next := s[i+1]; next {
			case '[':
				i = skipCSI(s, i+2)
				continue
			case ']', 'P', 'X', '^', '_':
				i = skipStringSeq(s, i+2)
				continue
			default:
				if next >= 0x20 && next <= 0x2f {
					j := i + 2
					for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
						j++
					}
					if j < len(s) && s[j] >= 0x30 && s[j] <= 0x7e {
						j++
					}
					i = j
					continue
				}
				i++
				continue
			}
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			raw := s[i]
			if raw == 0x9b {
				i = skipCSI(s, i+1)
				continue
			}
			if isC1StringIntroducer(rune(raw)) {
				i = skipStringSeq(s, i+1)
				continue
			}
			i++
			continue
		}
		if r == 0x009b {
			i = skipCSI(s, i+size)
			continue
		}
		if isC1StringIntroducer(r) {
			i = skipStringSeq(s, i+size)
			continue
		}
		if isStrippedRune(r) {
			i += size
			continue
		}
		b.WriteRune(r)
		i += size
	}
	return b.String()
}

func skipCSI(s string, i int) int {
	for i < len(s) && s[i] >= 0x30 && s[i] <= 0x3f {
		i++
	}
	for i < len(s) && s[i] >= 0x20 && s[i] <= 0x2f {
		i++
	}
	if i < len(s) && s[i] >= 0x40 && s[i] <= 0x7e {
		i++
	}
	return i
}

func skipStringSeq(s string, i int) int {
	for i < len(s) {
		if s[i] == 0x07 {
			return i + 1
		}
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
			return i + 2
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x009c {
			return i + size
		}
		if r == utf8.RuneError && size == 1 && s[i] == 0x9c {
			return i + 1
		}
		i += size
	}
	return i
}

func isC1StringIntroducer(r rune) bool {
	switch r {
	case 0x0090, 0x0098, 0x009d, 0x009e, 0x009f:
		return true
	default:
		return false
	}
}

func isStrippedRune(r rune) bool {
	switch {
	case r <= 0x1f || r == 0x7f:
		return true
	case r >= 0x80 && r <= 0x9f:
		return true
	case r >= 0x200b && r <= 0x200f:
		return true
	case r >= 0x202a && r <= 0x202e:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r == 0xfeff:
		return true
	default:
		return false
	}
}
