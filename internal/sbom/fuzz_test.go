package sbom

import "testing"

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"bomFormat":"CycloneDX","components":[{"bom-ref":"a","name":"lib","version":"1.0"}],"dependencies":[]}`))
	f.Add([]byte(`{"bomFormat":"CycloneDX","metadata":{"component":{"bom-ref":"r","name":"app"}},"vulnerabilities":[{"id":"CVE-2026-0001","ratings":[{"severity":"high"}],"affects":[{"ref":"r"}]}]}`))
	f.Add([]byte(`<?xml version="1.0"?><bom/>`))
	f.Add([]byte(`{`))
	f.Add([]byte(``))

	opts := DefaultParseOptions()
	opts.MaxFileBytes = 64 << 10
	opts.MaxComponents = 500
	opts.MaxDependencies = 1000

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = ParseWithOptions(data, opts)
	})
}
