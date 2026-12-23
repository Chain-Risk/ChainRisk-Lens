package sbom

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"
)

// Default parsing bounds aligned with chainrisk CLI.
const (
	DefaultMaxFileBytes         int64 = 64 << 20 // 64 MiB
	DefaultMaxDepth             int   = 64
	DefaultMaxComponents        int   = 250_000
	DefaultMaxDependencies      int   = 1_000_000
	DefaultMaxIdentityStringLen int   = 4096
	DefaultMaxMetadataStringLen int   = 1 << 20 // 1 MiB
)

// ErrLimitExceeded is returned (wrapped) when input exceeds configured limits.
var ErrLimitExceeded = errors.New("limit exceeded")

// ParseOptions configures bounded, strict CycloneDX JSON reading and decoding.
type ParseOptions struct {
	MaxFileBytes         int64
	MaxDepth             int
	MaxComponents        int
	MaxDependencies      int
	MaxIdentityStringLen int
	MaxMetadataStringLen int
	RootDir              string
	NoFollow             bool
}

// DefaultParseOptions returns conservative default parsing limits.
func DefaultParseOptions() ParseOptions {
	return ParseOptions{
		MaxFileBytes:         DefaultMaxFileBytes,
		MaxDepth:             DefaultMaxDepth,
		MaxComponents:        DefaultMaxComponents,
		MaxDependencies:      DefaultMaxDependencies,
		MaxIdentityStringLen: DefaultMaxIdentityStringLen,
		MaxMetadataStringLen: DefaultMaxMetadataStringLen,
	}
}

func (o ParseOptions) withDefaults() ParseOptions {
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = DefaultMaxFileBytes
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = DefaultMaxDepth
	}
	if o.MaxComponents <= 0 {
		o.MaxComponents = DefaultMaxComponents
	}
	if o.MaxDependencies <= 0 {
		o.MaxDependencies = DefaultMaxDependencies
	}
	if o.MaxIdentityStringLen <= 0 {
		o.MaxIdentityStringLen = DefaultMaxIdentityStringLen
	}
	if o.MaxMetadataStringLen <= 0 {
		o.MaxMetadataStringLen = DefaultMaxMetadataStringLen
	}
	return o
}

func limitError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrLimitExceeded, fmt.Sprintf(format, args...))
}

// SBOM contains the component and dependency data extracted from a CycloneDX document.
type SBOM struct {
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies"`
}

// Component identifies a software component in the SBOM.
type Component struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	BOMRef  string `json:"bom-ref"`
}

// Dependency lists the component references directly required by Ref.
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// ParseFile safely opens path (optional RootDir and NoFollow), verifies it is
// a regular file on the open descriptor, reads at most opts.MaxFileBytes, and
// parses strictly as CycloneDX JSON.
func ParseFile(path string, opts ParseOptions) (SBOM, error) {
	opts = opts.withDefaults()

	var root *os.Root
	if opts.RootDir != "" {
		r, err := os.OpenRoot(opts.RootDir)
		if err != nil {
			return SBOM{}, fmt.Errorf("open root dir: %w", err)
		}
		defer func() { _ = r.Close() }()
		root = r
	}

	f, err := openFileRead(path, opts.NoFollow, root)
	if err != nil {
		return SBOM{}, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return SBOM{}, err
	}
	if !info.Mode().IsRegular() {
		return SBOM{}, fmt.Errorf("input %q is not a regular file", path)
	}
	if info.Size() > opts.MaxFileBytes {
		return SBOM{}, limitError("file size %d bytes exceeds max %d bytes", info.Size(), opts.MaxFileBytes)
	}

	data, err := readBounded(f, opts.MaxFileBytes)
	if err != nil {
		return SBOM{}, err
	}
	return ParseWithOptions(data, opts)
}

// ParseReader reads a bounded CycloneDX JSON stream (e.g. stdin "-").
func ParseReader(r io.Reader, opts ParseOptions) (SBOM, error) {
	opts = opts.withDefaults()
	data, err := readBounded(r, opts.MaxFileBytes)
	if err != nil {
		return SBOM{}, err
	}
	return ParseWithOptions(data, opts)
}

func readBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, limitError("input exceeds max %d bytes", maxBytes)
	}
	return data, nil
}

// Parse extracts components and dependency relationships from CycloneDX JSON
// using conservative default bounds.
func Parse(data []byte) (SBOM, error) {
	return ParseWithOptions(data, DefaultParseOptions())
}

// ParseWithOptions validates UTF-8, rejects XML, enforces depth/count/string
// bounds, rejects duplicate JSON keys at all levels, and extracts CycloneDX
// components (including nested components[]) and dependencies using exact
// case-sensitive key matching.
func ParseWithOptions(data []byte, opts ParseOptions) (SBOM, error) {
	opts = opts.withDefaults()
	if int64(len(data)) > opts.MaxFileBytes {
		return SBOM{}, limitError("input exceeds max %d bytes", opts.MaxFileBytes)
	}
	if !utf8.Valid(data) {
		return SBOM{}, errors.New("invalid UTF-8 in SBOM input")
	}

	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmed) == 0 {
		return SBOM{}, errors.New("empty SBOM input")
	}
	if trimmed[0] == '<' {
		return SBOM{}, errors.New("XML SBOM input is not supported; please provide CycloneDX JSON")
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return SBOM{}, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return SBOM{}, errors.New("CycloneDX JSON root must be an object")
	}

	var bomFormat string
	var result SBOM
	depCount := 0
	seen := make(map[string]struct{})

	for dec.More() {
		key, err := nextObjectKey(dec, seen)
		if err != nil {
			return SBOM{}, err
		}
		switch key {
		case "bomFormat":
			s, err := readString(dec, opts.MaxIdentityStringLen, "bomFormat")
			if err != nil {
				return SBOM{}, err
			}
			bomFormat = s
		case "components":
			if err := readComponents(dec, opts, 2, &result.Components); err != nil {
				return SBOM{}, err
			}
		case "dependencies":
			deps, added, err := readDependencies(dec, opts, 2, depCount)
			if err != nil {
				return SBOM{}, err
			}
			result.Dependencies = deps
			depCount = added
		default:
			if err := skipValue(dec, opts, 2); err != nil {
				return SBOM{}, err
			}
		}
	}

	if err := expectDelim(dec, '}'); err != nil {
		return SBOM{}, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return SBOM{}, fmt.Errorf("invalid trailing JSON: %w", err)
		}
		return SBOM{}, fmt.Errorf("unexpected trailing JSON token: %v", tok)
	}
	if bomFormat == "" {
		return SBOM{}, errors.New("missing CycloneDX bomFormat")
	}
	if bomFormat != "CycloneDX" {
		return SBOM{}, fmt.Errorf("unsupported bomFormat %q: expected CycloneDX", bomFormat)
	}
	return result, nil
}

func readComponents(dec *json.Decoder, opts ParseOptions, depth int, out *[]Component) error {
	if depth > opts.MaxDepth {
		return limitError("JSON nesting depth exceeds max %d", opts.MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return errors.New("CycloneDX 'components' must be an array")
	}

	for dec.More() {
		if depth+1 > opts.MaxDepth {
			return limitError("JSON nesting depth exceeds max %d", opts.MaxDepth)
		}
		if err := expectDelim(dec, '{'); err != nil {
			return err
		}
		if len(*out) >= opts.MaxComponents {
			return limitError("component count exceeds max %d", opts.MaxComponents)
		}
		idx := len(*out)
		*out = append(*out, Component{})

		var comp Component
		seen := make(map[string]struct{})
		for dec.More() {
			key, err := nextObjectKey(dec, seen)
			if err != nil {
				return err
			}
			switch key {
			case "bom-ref":
				s, err := readString(dec, opts.MaxIdentityStringLen, "bom-ref")
				if err != nil {
					return err
				}
				comp.BOMRef = s
			case "name":
				s, err := readString(dec, opts.MaxIdentityStringLen, "name")
				if err != nil {
					return err
				}
				comp.Name = s
			case "version":
				s, err := readString(dec, opts.MaxIdentityStringLen, "version")
				if err != nil {
					return err
				}
				comp.Version = s
			case "components":
				if err := readComponents(dec, opts, depth+2, out); err != nil {
					return err
				}
			default:
				if err := skipValue(dec, opts, depth+2); err != nil {
					return err
				}
			}
		}
		if err := expectDelim(dec, '}'); err != nil {
			return err
		}
		(*out)[idx] = comp
	}
	return expectDelim(dec, ']')
}

func readDependencies(dec *json.Decoder, opts ParseOptions, depth int, depCount int) ([]Dependency, int, error) {
	if depth > opts.MaxDepth {
		return nil, depCount, limitError("JSON nesting depth exceeds max %d", opts.MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, depCount, err
	}
	if tok == nil {
		return nil, depCount, nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, depCount, errors.New("CycloneDX 'dependencies' must be an array")
	}

	var deps []Dependency
	for dec.More() {
		if depth+1 > opts.MaxDepth {
			return nil, depCount, limitError("JSON nesting depth exceeds max %d", opts.MaxDepth)
		}
		if err := expectDelim(dec, '{'); err != nil {
			return nil, depCount, err
		}
		var dep Dependency
		seen := make(map[string]struct{})
		for dec.More() {
			key, err := nextObjectKey(dec, seen)
			if err != nil {
				return nil, depCount, err
			}
			switch key {
			case "ref":
				s, err := readString(dec, opts.MaxIdentityStringLen, "ref")
				if err != nil {
					return nil, depCount, err
				}
				dep.Ref = s
			case "dependsOn":
				list, nextCount, err := readStringSlice(dec, opts, depth+2, "dependsOn", depCount)
				if err != nil {
					return nil, depCount, err
				}
				dep.DependsOn = list
				depCount = nextCount
			default:
				if err := skipValue(dec, opts, depth+2); err != nil {
					return nil, depCount, err
				}
			}
		}
		if err := expectDelim(dec, '}'); err != nil {
			return nil, depCount, err
		}
		deps = append(deps, dep)
	}
	if err := expectDelim(dec, ']'); err != nil {
		return nil, depCount, err
	}
	return deps, depCount, nil
}

func readStringSlice(dec *json.Decoder, opts ParseOptions, depth int, field string, depCount int) ([]string, int, error) {
	if depth > opts.MaxDepth {
		return nil, depCount, limitError("JSON nesting depth exceeds max %d", opts.MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, depCount, err
	}
	if tok == nil {
		return nil, depCount, nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, depCount, fmt.Errorf("field %q must be an array", field)
	}
	var out []string
	for dec.More() {
		if depCount >= opts.MaxDependencies {
			return nil, depCount, limitError("dependency count exceeds max %d", opts.MaxDependencies)
		}
		s, err := readString(dec, opts.MaxIdentityStringLen, field)
		if err != nil {
			return nil, depCount, err
		}
		out = append(out, s)
		depCount++
	}
	if err := expectDelim(dec, ']'); err != nil {
		return nil, depCount, err
	}
	return out, depCount, nil
}

func nextObjectKey(dec *json.Decoder, seen map[string]struct{}) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", err
	}
	key, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("expected JSON object key, got %T", tok)
	}
	if _, dup := seen[key]; dup {
		return "", fmt.Errorf("duplicate JSON key %q", key)
	}
	seen[key] = struct{}{}
	return key, nil
}

func readString(dec *json.Decoder, maxLen int, field string) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", err
	}
	s, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("field %q must be a string", field)
	}
	if len(s) > maxLen {
		return "", limitError("field %q length %d exceeds max %d", field, len(s), maxLen)
	}
	return s, nil
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	got, ok := tok.(json.Delim)
	if !ok || got != want {
		return fmt.Errorf("expected JSON delimiter %q, got %v", want, tok)
	}
	return nil
}

func skipValue(dec *json.Decoder, opts ParseOptions, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch v := tok.(type) {
	case string:
		if len(v) > opts.MaxMetadataStringLen {
			return limitError("metadata string length %d exceeds max %d", len(v), opts.MaxMetadataStringLen)
		}
		return nil
	case json.Delim:
		if depth > opts.MaxDepth {
			return limitError("JSON nesting depth exceeds max %d", opts.MaxDepth)
		}
		switch v {
		case '{':
			seen := make(map[string]struct{})
			for dec.More() {
				if _, err := nextObjectKey(dec, seen); err != nil {
					return err
				}
				if err := skipValue(dec, opts, depth+1); err != nil {
					return err
				}
			}
			return expectDelim(dec, '}')
		case '[':
			for dec.More() {
				if err := skipValue(dec, opts, depth+1); err != nil {
					return err
				}
			}
			return expectDelim(dec, ']')
		default:
			return fmt.Errorf("unexpected JSON delimiter %q", v)
		}
	default:
		return nil
	}
}
